//! Native durable control-plane primitives.
//!
//! The control plane owns intent, fencing, idempotency, and durable metadata.
//! Node agents execute [`NodeCommand`] values and report [`NodeEvent`] values.
//! This crate deliberately has no dependency on Firecracker, Kubernetes, or a
//! particular transport so the same state machine can run in a cloud service
//! or in the single-node mode.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub use mabox_core::{
    AntiAffinityEnforcement, AntiAffinityPolicy, ConnectionParkingConfig, ConnectionParkingMode,
    DEFAULT_IDLE_PARK_TIMEOUT_MS, DEFAULT_MAX_DISTILL_ASSETS_BYTES,
    DEFAULT_MAX_DISTILL_BUNDLE_BYTES, DEFAULT_MAX_WAKE_BUFFER_BYTES, DEFAULT_OUTPUT_MANIFEST_PATH,
    DEFAULT_RESUME_SESSION_HEADER, DEFAULT_SMOKE_CHECK_TIMEOUT_MS, DistilledIsolateArtifact,
    IsolationClass, IsolationRequirement, IsolationUpgradePolicy, MAX_ALLOWED_WAKE_BUFFER_BYTES,
    MAX_CPU_MILLICORES, MAX_SMOKE_CHECK_TIMEOUT_MS, MIN_CPU_MILLICORES, MIN_SMOKE_CHECK_TIMEOUT_MS,
    ManifestValidationError, NvmeCacheDomain, NvmeCachePoolState, OutputManifest, OutputRuntime,
    PromoteMode, PromotePlanError, PromoteRoute, PromoteRouteTarget, RuntimeCapability,
    SharedNvmeCacheBudget, SmokeCheckMode, SmokeCheckReport, TopologyDomain,
    compute_promote_traffic_split, default_micro_vm_capabilities, driver_version_satisfies,
    effective_cpu_millicores, fsm, hrw_chunk_score, hrw_score, normalize_isolation_classes,
    normalize_runtime_capabilities, parse_allowed_cloud_isolation_classes,
    parse_output_manifest_json, rank_cache_nodes_hrw, validate_manifest_path,
};
use mabox_core::{SandboxId, SandboxSpec, SandboxState};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub mod attestation;
pub mod audit_store;
pub mod auth;
pub mod autoscaler;
pub mod checkpoints;
pub mod exchanges;
pub mod gang_jobs;
pub mod harness;
pub mod http_client;
pub mod http_server;
pub mod k8s_rollout;
pub mod live_relay;
mod lsm_store;
pub mod migrations;
pub mod networks;
mod normalized_ops;
mod normalized_postgres;
mod normalized_services;
pub mod observability;
pub mod pg_notify;
pub mod postgres_ha;
pub mod prewarm;
pub mod quotas;
pub mod releases;
pub mod repository;
pub mod services;
mod sqlite_store;
pub mod templates;
pub mod tenant_store;
pub mod tls;
pub mod vfs;
pub mod volumes;
pub use attestation::{
    ATTESTATION_ALGORITHM_ED25519, ATTESTATION_SCHEMA_VERSION, AttestationKeySet, AttestationKind,
    AttestationPublicKey, AttestationSigner, AttestationVerificationError,
    ExecutionAttestationPayload, MABOX_ATTESTATION_SIGNING_KEY_FILE_ENV,
    SignedExecutionAttestation, check_attestation_tenant_access, compute_command_digest,
    compute_sha256_hex, normalize_egress_hosts, sanitize_egress_hostname,
    scope_attestation_for_tenant, verify_execution_attestation,
};
pub use audit_store::{
    AuditStore, AuditStoreMode, ControlRepoAuditAdapter, DisabledAuditStore, PostgresAuditStore,
    SqliteAuditStore,
};
pub use auth::{
    API_KEY_TOKEN_PREFIX, ApiKeyPublicView, ApiKeyRecord, AuthError, AuthPrincipal,
    BootstrapApiKeySpec, CreatedApiKey, JwtClaims, JwtConfig, Role, authorize_route,
    constant_time_eq, generate_api_key, hash_api_key_token, parse_bootstrap_api_keys,
    sign_jwt_hs256, validate_api_key_id, validate_api_key_record, verify_api_key_against_records,
    verify_jwt_hs256,
};
pub use checkpoints::{
    CheckpointDeleteEvent, CheckpointDurability, CheckpointDurabilityEvent, CheckpointRecord,
    CheckpointRemoteState, CheckpointStatus, MAX_CHECKPOINT_METADATA_ENTRIES,
    MAX_CHECKPOINT_METADATA_KEY_BYTES, MAX_CHECKPOINT_METADATA_VALUE_BYTES,
    NodeCheckpointDeleteDispatch, check_checkpoint_delete_safety,
    check_checkpoint_delete_safety_for_tenant, resolve_checkpoint_gpu_compat,
    resolve_checkpoint_remote_state, resolve_checkpoint_snapshot_kind,
    resolve_sandbox_checkpoint_in_state, validate_checkpoint_id, validate_checkpoint_metadata,
};
pub use exchanges::{
    CommitBarrierRequest, CreateExchangeRequest, DEFAULT_EXCHANGE_POOL, ExchangeDurabilityMode,
    ExchangePackItem, ExchangePackPartition, ExchangePackRecord, ExchangePartitionRangeEntry,
    ExchangePartitionScheme, ExchangeRangeEntry, ExchangeRangeQuery, ExchangeRangesResponse,
    ExchangeRecord, SealPackRequest, active_exchange_pack_digests, apply_commit_barrier,
    apply_create_exchange, apply_seal_pack, build_exchange_ranges_response, normalize_hex_sha256,
    resolve_pack_peer_hints, resolve_pack_peer_hints_in_az, validate_exchange_id,
    validate_pack_or_barrier_id,
};
pub use gang_jobs::{
    GangCoupledFailureOutcome, GangJobHub, GangScheduleOutcome, GangShardCommitOutcome,
    SpotJobEvacuationPlan,
};
pub use harness::{
    DEFAULT_HARNESS_BIN_REL_PATH, DEFAULT_HARNESS_MOUNT_PATH, HarnessCatalog, HarnessManifest,
    ResolvedHarnessSpec, default_harness_arch, validate_harness_id, validate_harness_ref,
    validate_harness_version,
};
pub use live_relay::{
    CachedSandboxRoute, DataRpcResultPayload, DirectExecHub, DirectExecSnapshot, ExecSignalEvent,
    NodeDataRpcDispatch, NodeExecSignalDispatch, SandboxDataRpcKind, SandboxRouteCache,
};
pub use lsm_store::{LsmDurability, LsmStore};
pub use mabox_core::CheckpointKind;
pub use mabox_core::fsm::node::{
    HostSurplusPosture, HostSurplusTelemetry, SurplusOverflowReason, SurplusPlacementDecision,
};
pub use mabox_protocol::{
    CacheNodeInfo, DirEntry, ExecSignal, HostZramStatus, NodeRole, OutputStream, PgBaselineRef,
    PgCompactorSpec, PgCowForkSpec, PgDurableClusterSpec, PgPitrTarget, PgPromotionPlan,
    PgPromotionReceipt, PgWalArchiveConfig, availability_zones_compatible_for_peer_cache,
    normalize_availability_zone,
};
pub use migrations::{
    AppliedMigration, CURRENT_SCHEMA_VERSION, MAX_SUPPORTED_SCHEMA_VERSION,
    MIN_SUPPORTED_SCHEMA_VERSION, MigrationPhase, MigrationStatusReport, SchemaMigration,
    apply_postgres_migrations, apply_sqlite_migrations, check_postgres_migrations,
    check_sqlite_migrations, migration_catalog, validate_migration_catalog,
};
pub use networks::{
    ClonePrivateNetworkRequest, CreatePrivateNetworkRequest, MAX_PRIVATE_NETWORK_L4_RULES,
    NodePrivateNetworkSync, PRIVATE_MESH_DNS_SUFFIX, PrivateMeshProtocol, PrivateNetworkEndpoint,
    PrivateNetworkEndpointKind, PrivateNetworkEndpointState, PrivateNetworkL4Rule,
    PrivateNetworkPolicyMode, PrivateNetworkRecord, PrivateNetworkRuleAction,
    allocate_ipv4_mesh_cidr, allocate_ipv6_ula_prefix, apply_clone_private_network,
    apply_create_private_network, build_node_private_network_syncs,
    build_private_network_endpoints, derive_endpoint_ips, ensure_private_network_deletable,
    normalize_ipv4_mesh_cidr, normalize_ipv6_ula_prefix, sanitize_dns_label,
    validate_private_dns_label, validate_private_l4_rule, validate_private_network_id,
};
pub use normalized_postgres::{NormalizedPostgresStore, PersistedEdge};
pub use pg_notify::{
    DEFAULT_RECONNECT_BASE_MS, DEFAULT_RECONNECT_MAX_MS, DecodedPgNotifyBatch,
    MAX_PG_NOTIFY_PAYLOAD_BYTES, MAX_RECONNECT_BACKOFF_ATTEMPT, PG_NOTIFY_CHANNEL_CKPT,
    PG_NOTIFY_CHANNEL_NODE, PG_NOTIFY_CHANNEL_OP, PG_NOTIFY_CHANNEL_TPL, PG_NOTIFY_CHANNELS,
    PgNotifyBusEffect, PgNotifyBusError, PgNotifyBusEvent, PgNotifyBusFsm, PgNotifyBusState,
    PgNotifyChannel, PgNotifyConnPhase, PgNotifyListenerConfig, PgNotifyListenerHandle, PgWakeItem,
    WakeupSink, compute_reconnect_backoff_ms, decode_pg_notify_payload, dispatch_decoded_batch,
    encode_coalesced_payloads, spawn_pg_notify_listener,
};
pub use prewarm::{
    ArtifactPrewarmHub, BatchPrewarmItem, BatchPrewarmItemPlan, BatchPrewarmItemReport,
    BatchPrewarmRequest, BatchPrewarmResponse, InFlightAffinityHub, TemplateHeatTracker,
    TemplatePrewarmPlan, TemplatePrewarmRequest, TemplatePrewarmResponse,
    desired_auto_prewarm_replicas, plan_batch_prewarm_item, plan_template_prewarm,
};
pub use quotas::{
    DEFAULT_EGRESS_QUOTA_WINDOW_MS, RateLimitExceeded, TenantQuotaLimits, TenantQuotaUsage,
    TenantQuotaView, TenantRateLimiter, compute_tenant_quota_usage,
};
pub use releases::{
    DEFAULT_WAVE_PERCENTS, ReleaseArtifacts, ReleaseCompatSpec, ReleaseImages, ReleaseManifest,
    RolloutActionOutcome, RolloutPhase, RolloutRecord, RolloutRollbackOutcome, RolloutStatus,
    RolloutStrategy, RolloutWave, SloEvaluationReport, SloGuardrails, StartRolloutRequest,
    VerifiedArtifactRef, evaluate_rollout_slo, pause_rollout, promote_rollout,
    resolve_effective_strategy, resume_rollout, rollback_rollout, select_wave_drain_nodes,
    start_rollout,
};
pub use repository::{
    ControlRepository, ControlStoreRepository, OperationLookup, PendingNodeDispatches, RepoFuture,
};
pub use services::{
    DEFAULT_EDGE_DEMAND_TTL_MS, DEFAULT_REPLICA_DRAIN_GRACE_MS,
    DEFAULT_SCALE_DOWN_STABILIZATION_MS, DEFAULT_SERVICE_PORT, DEFAULT_UNHEALTHY_REPLICA_GC_MS,
    EdgeScaleDemand, MAX_DOMAINS_PER_SERVICE, MAX_TRAFFIC_TARGETS, ReplicaDestroyAction,
    ReplicaDrainAction, ReplicaHealthState, ReplicaProvisionAction, ScaleReconcileDecision,
    ScaleToZeroMode, ServiceAuthMode, ServiceDemandAggregator, ServiceHealthCheck,
    ServiceReconcilePlan, ServiceReconcileReport, ServiceRecord, ServiceRegistryHub,
    ServiceReplica, ServiceReplicaEndpoint, ServiceRevision, ServiceRevisionRoute,
    ServiceRevisionStatus, ServiceRouteSnapshot, ServiceScalingPolicy, ServiceStoreState,
    TrafficTarget, build_service_route_snapshot, normalize_service_domain,
    sanitize_policy_for_service_promotion, validate_revision_id, validate_service_id,
    validate_traffic_targets,
};
pub use sqlite_store::{SqliteDurability, SqliteStore};
pub use templates::{
    ClaimedTemplateBuild, CreateTemplateBuildInput, DEFAULT_BUILD_ORPHAN_TTL_MS,
    DEFAULT_BUILD_WORKER_LEASE_MS, DockerfileBuildSpec, MAX_RETAINED_TEMPLATE_BUILDS,
    NodeArtifactPrewarmDispatch, NodeTemplateBuildDispatch, ResolvedParentTemplate,
    TemplateBuildEvent, TemplateBuildRecord, TemplateBuildStep, TemplateOciMetadata,
    TemplateRecord, TemplateSpec, TemplateStatus, allocate_template_build_on_record,
    apply_template_build_event, cancel_template_build_on_record, check_template_delete_safety,
    claim_queued_template_build_on_record, fail_active_builds_for_node_on_record,
    normalize_template_record_with_parent, reap_expired_template_builds_on_record,
    resolve_and_validate_incremental_parent, start_template_build_on_record, validate_build_id,
    validate_template_id,
};
pub use tenant_store::{
    ControlRepoTenantAdapter, DisabledTenantStore, PostgresTenantStore, SqliteTenantStore,
    TenantStore, TenantStoreMode,
};
pub use tls::{
    PeerTlsIdentity, TlsClientOptions, TlsServerOptions, build_rustls_client_config,
    build_rustls_server_config, extract_peer_identity, install_rustls_crypto_provider,
};
pub use vfs::{
    DEFAULT_OCI_MAX_UNPACKED_BYTES, DEFAULT_VFS_CACHE_TTL_MS, DEFAULT_VFS_MAX_DELETES_PER_FLUSH,
    DEFAULT_VFS_MAX_DIRTY_FILES, DEFAULT_VFS_MAX_INODES, DEFAULT_VFS_MAX_PENDING_UPLOADS,
    DEFAULT_VFS_MAX_STAGING_BYTES, FORBIDDEN_VFS_MOUNT_PATHS, MAX_OBJECT_KEY_BYTES,
    ObjectStoreAddressingStyle, ObjectStoreMountConfig, ObjectStorePermissions,
    OciImageMountConfig, VfsCommitGuard, VfsDiffEntry, VfsDiffKind, VfsDiffReport, VfsFlushReport,
    VfsInvalidateReport, VfsMountQuotas, VfsRollbackReport, VfsSyncMode, VirtualFsMountConfig,
    normalize_posix_mount_path, validate_object_store_mount_config,
    validate_oci_image_mount_config, validate_vfs_mount_path, validate_virtual_fs_mount_config,
};
pub use volumes::{
    AttachVolumeRequest, CreateVolumeRequest, DEFAULT_VOLUME_SIZE_MIB, DetachVolumeRequest,
    MAX_VOLUME_SIZE_MIB, MIN_VOLUME_SIZE_MIB, NodeVolumeDeleteDispatch, SharedPosixVolumeConfig,
    VolumeAccessMode, VolumeAttachment, VolumeDriverKind, VolumeFsmError, VolumeMountConfig,
    VolumePhase, VolumeRecord, apply_attach_volume, apply_create_volume,
    apply_detach_sandbox_from_volume, apply_detach_volume, ensure_volume_deletable,
    map_volume_fsm_error, validate_volume_id, validate_volume_size_mib,
    volume_mount_config_from_record,
};

/// Minimum configurable sandbox rootfs size in MiB.
pub const MIN_DISK_SIZE_MIB: u32 = 64;
/// Maximum configurable sandbox rootfs size in MiB (1 TiB).
pub const MAX_DISK_SIZE_MIB: u32 = 1_048_576;

/// Validates a requested per-sandbox writable rootfs size in MiB (`64..=1_048_576`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `size_mib` is out of bounds.
pub fn validate_disk_size_mib(size_mib: u32) -> Result<(), ControlError> {
    if !(MIN_DISK_SIZE_MIB..=MAX_DISK_SIZE_MIB).contains(&size_mib) {
        return Err(ControlError::InvalidSpec(format!(
            "disk_size_mib {size_mib} must be between {MIN_DISK_SIZE_MIB} and {MAX_DISK_SIZE_MIB}"
        )));
    }
    Ok(())
}

/// Computes total allocated sandbox rootfs disk MiB for `tenant` across all
/// non-`Stopped` sandboxes (using `policy.disk_size_mib`).
#[must_use]
pub fn tenant_allocated_disk_mib(state: &ControlState, tenant: &str) -> u64 {
    state
        .sandboxes
        .iter()
        .filter(|sb| sb.tenant == tenant && sb.observed != SandboxStateWire::Stopped)
        .map(|sb| u64::from(sb.policy.disk_size_mib.unwrap_or(0)))
        .sum()
}

pub const METERING_STATE_TRANSITION_ACTION: &str = "metering.state_transition";
pub const METERING_TELEMETRY_ACTION: &str = "metering.telemetry";
pub const DEFRAG_MIGRATION_PLANNED_ACTION: &str = "defrag.migration.planned";
pub const MIGRATION_COMPLETED_ACTION: &str = "migration.completed";
pub const MIGRATION_ROLLED_BACK_ACTION: &str = "migration.rolled_back";
pub const PREEMPTION_PARKED_ACTION: &str = "preemption.sandbox.parked";

const STATE_VERSION: u32 = 1;

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Generates a globally unique, cryptographically unpredictable, DNS-label-safe
/// sandbox identifier (`sb-<24 lowercase hex chars>`, 96 bits of OS CSPRNG entropy).
///
/// Using server-generated unpredictable IDs prevents cross-tenant name collisions
/// and existence-probing side channels across shared clusters and preview URLs.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] if the OS CSPRNG fails.
pub fn generate_sandbox_id() -> Result<String, ControlError> {
    let mut bytes = [0_u8; 12];
    openssl::rand::rand_bytes(&mut bytes)
        .map_err(|err| ControlError::InvalidSpec(format!("CSPRNG failed: {err}")))?;
    let mut out = String::with_capacity(3 + bytes.len() * 2);
    out.push_str("sb-");
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Tenant-scoped sandbox identity.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SandboxKey {
    pub tenant: String,
    pub sandbox: SandboxId,
}

impl SandboxKey {
    /// Creates a tenant-scoped key.
    ///
    /// # Errors
    ///
    /// Returns an error when the tenant is empty.
    pub fn new(tenant: impl Into<String>, sandbox: SandboxId) -> Result<Self, ControlError> {
        let tenant = tenant.into();
        if tenant.trim().is_empty() {
            return Err(ControlError::InvalidIdentity(
                "tenant must not be empty".into(),
            ));
        }
        Ok(Self { tenant, sandbox })
    }
}

/// Opaque node identity.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct NodeId(String);

impl NodeId {
    /// Creates a node identity.
    ///
    /// # Errors
    ///
    /// Returns an error when the node id is empty.
    pub fn new(value: impl Into<String>) -> Result<Self, ControlError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(ControlError::InvalidIdentity(
                "node id must not be empty".into(),
            ));
        }
        Ok(Self(value))
    }

    /// Returns the node identifier as a string slice without allocating.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Client-generated key used to make mutations safe to retry.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// Creates an idempotency key.
    ///
    /// # Errors
    ///
    /// Returns an error when the key is empty.
    pub fn new(value: impl Into<String>) -> Result<Self, ControlError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(ControlError::InvalidIdentity(
                "idempotency key must not be empty".into(),
            ));
        }
        Ok(Self(value))
    }

    /// Returns the idempotency key as a string slice without allocating.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Durable reference to a checkpoint manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CheckpointRef {
    pub source_sandbox: String,
    pub checkpoint_id: String,
}

/// State desired by a caller. Observed state is reported by a node.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DesiredState {
    Running,
    Paused,
    Stopped,
}

/// Durable operation phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OperationPhase {
    Pending,
    Running,
    Succeeded,
    Failed,
}

/// Native operation kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OperationKind {
    Create,
    Start,
    Pause,
    Resume,
    Snapshot,
    /// Zero-pause, zero-egress-fence live disk-only snapshot via `ublk`
    /// generation overlay roll (or backend `CoW` disk staging).
    LiveDiskSnapshot,
    Restore,
    Fork,
    Destroy,
    RenewLease,
    Exec,
}

/// Label stamping the source sandbox ID on a child produced by O(1) `Dormant`
/// fork (`op: "fork"` on a `Dormant` sandbox, ADR-020 Stage C).
pub const DORMANT_FORK_SOURCE_LABEL: &str = "mabox.dormant_fork_source";

/// Label stamping the source sandbox's observed `fence_token` at `Dormant` fork time.
pub const DORMANT_FORK_SOURCE_FENCE_LABEL: &str = "mabox.dormant_fork_source_fence";

/// Label stamping the source sandbox's assigned worker node ID so auto-scheduling
/// prefers the same node for instant local O(1) `CoW` `reflink` of `dormant_upper/`.
pub const DORMANT_FORK_SOURCE_NODE_LABEL: &str = "mabox.dormant_fork_source_node";

/// Label carrying an optional CAS SHA-256 digest of the exported `dormant_upper/`
/// tar archive for cross-node `Dormant` fork hydration.
pub const DORMANT_FORK_UPPER_DIGEST_LABEL: &str = "mabox.dormant_fork_upper_digest";

/// Control-to-node command kind.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NodeCommandKind {
    Start,
    Pause,
    Resume,
    Snapshot {
        checkpoint_id: String,
    },
    /// Capture a crash-consistent live disk-only checkpoint while keeping the
    /// sandbox continuously `Running` (zero pause, zero egress fence).
    LiveDiskSnapshot {
        checkpoint_id: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        metadata: BTreeMap<String, String>,
    },
    Restore {
        checkpoint: CheckpointRef,
    },
    Destroy,
}

/// A command carries both runtime generation and assignment fencing.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeCommand {
    pub operation_id: String,
    pub sandbox: String,
    pub generation: u64,
    pub fence_token: u64,
    pub kind: NodeCommandKind,
}

/// One live sandbox instance reported in a worker's periodic inventory snapshot
/// for post-PITR reverse orphan-VM reconciliation (Issue #196, `INV-S39`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LiveSandboxInventoryEntry {
    pub sandbox: String,
    pub generation: u64,
    pub fence_token: u64,
    /// True while the worker has an active lifecycle command in flight for this sandbox.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_flight: bool,
}

/// Control-to-node directive instructing a worker to cleanly destroy an orphaned
/// microVM whose DB row was rolled back (e.g., via PostgreSQL PITR) iff its local
/// `(generation, fence_token)` still matches and no lifecycle op is in flight (`INV-S39`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeOrphanReapDirective {
    pub sandbox: String,
    pub generation: u64,
    pub fence_token: u64,
    pub reason: String,
}

/// A guest command requested through the native control API.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecRequest {
    pub request_id: u64,
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// A fenced guest command delivered to a node agent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeExecRequest {
    pub operation_id: String,
    pub sandbox: String,
    pub generation: u64,
    pub fence_token: u64,
    pub request: ExecRequest,
}

/// Result returned by a node after executing a guest command.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeExecResult {
    pub operation_id: String,
    pub sandbox: String,
    pub generation: u64,
    pub fence_token: u64,
    pub request_id: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
    pub error: Option<String>,
    /// Optional host-signed execution attestation receipt (RFC-0003 §11.1 #3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<SignedExecutionAttestation>,
}

/// Durable result view returned by the control API.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecRecord {
    pub operation_id: String,
    pub request_id: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
    /// Optional host-signed execution attestation receipt (RFC-0003 §11.1 #3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<SignedExecutionAttestation>,
}

/// Runtime specification carried with a node command.
///
/// Durations are represented in milliseconds so this wire type remains
/// stable across JSONL, framed streams, and future RPC adapters.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeSpec {
    pub image_ref: String,
    pub vcpu_count: u8,
    pub memory_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_size_mib: Option<u32>,
    pub hard_ttl_ms: Option<u64>,
    pub lease_ttl_ms: Option<u64>,
    pub renewal_window_ms: u64,
    #[serde(default)]
    pub policy: SandboxPolicy,
}

impl NodeSpec {
    /// Converts a public sandbox specification to the node wire form.
    #[must_use]
    pub fn from_spec(spec: &SandboxSpec) -> Self {
        Self::from_spec_and_policy(spec, SandboxPolicy::default())
    }

    /// Converts a public sandbox specification and policy to node wire form.
    #[must_use]
    pub fn from_spec_and_policy(spec: &SandboxSpec, policy: SandboxPolicy) -> Self {
        Self {
            image_ref: spec.image_ref.clone(),
            vcpu_count: spec.vcpu_count,
            memory_mib: spec.memory_mib,
            disk_size_mib: policy.disk_size_mib,
            hard_ttl_ms: spec.hard_ttl.map(duration_ms),
            lease_ttl_ms: spec.lease_ttl.map(duration_ms),
            renewal_window_ms: duration_ms(spec.renewal_window),
            policy,
        }
    }

    /// Converts and validates a node wire specification.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when the specification is invalid.
    pub fn to_spec(&self) -> Result<SandboxSpec, ControlError> {
        let spec = SandboxSpec {
            image_ref: self.image_ref.clone(),
            vcpu_count: self.vcpu_count,
            memory_mib: self.memory_mib,
            hard_ttl: self.hard_ttl_ms.map(std::time::Duration::from_millis),
            lease_ttl: self.lease_ttl_ms.map(std::time::Duration::from_millis),
            renewal_window: std::time::Duration::from_millis(self.renewal_window_ms),
        };
        spec.validate()
            .map_err(|error| ControlError::InvalidSpec(error.to_string()))?;
        Ok(spec)
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

/// Host-side secret binding injected into guest env as a non-secret placeholder
/// and substituted only by the egress proxy on allowlisted hosts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SecretBinding {
    pub env_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub placeholder: String,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    pub secret_ref: String,
}

/// Default tenant namespace when single-tenant callers omit `tenant`.
pub const DEFAULT_TENANT: &str = "default";

/// Default worker pool identifier when no explicit cloud/region pool is specified.
pub const DEFAULT_POOL_ID: &str = "default";

/// Returns a canonical non-empty worker pool identifier (`"default"` when blank).
#[must_use]
pub fn normalize_pool_id(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        DEFAULT_POOL_ID
    } else {
        trimmed
    }
}

fn default_pool_id() -> String {
    DEFAULT_POOL_ID.to_owned()
}

fn is_default_pool_id(value: &str) -> bool {
    normalize_pool_id(value) == DEFAULT_POOL_ID
}

/// Validates a worker pool identifier (`[a-z0-9_-]`, 1..=63 ASCII chars, single DNS label).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the pool name is empty, too long,
/// or contains disallowed characters.
pub fn validate_pool_name(name: &str) -> Result<(), ControlError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 63
        || trimmed.starts_with('-')
        || trimmed.ends_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(ControlError::InvalidSpec(format!(
            "invalid worker pool name {name:?}: expected 1..=63 ASCII [a-z0-9_-] DNS label"
        )));
    }
    Ok(())
}

/// Parses a comma-separated list of allowed rootfs directory prefixes (e.g.
/// `MABOX_ALLOWED_ROOTFS_DIRS=/mnt/shared/images,/artifacts/rootfs`).
///
/// Each entry must be an absolute path with no NUL bytes or `..` traversal
/// components. Existing directories are stored in lexically normalized form
/// and symlink-checked at match time via [`is_path_in_allowed_rootfs_dirs`].
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when an entry is relative, contains
/// NUL bytes, includes parent-directory (`..`) components, or tries to
/// allowlist `/`.
pub fn parse_allowed_rootfs_dirs(raw: Option<&str>) -> Result<Vec<PathBuf>, ControlError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut dirs = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains('\0') {
            return Err(ControlError::InvalidSpec(format!(
                "invalid MABOX_ALLOWED_ROOTFS_DIRS entry {trimmed:?}: NUL byte forbidden"
            )));
        }
        let path = Path::new(trimmed);
        if !is_absolute_rootfs_path(trimmed, path) {
            return Err(ControlError::InvalidSpec(format!(
                "invalid MABOX_ALLOWED_ROOTFS_DIRS entry {trimmed:?}: must be an absolute path"
            )));
        }
        let mut normalized = PathBuf::new();
        for component in path.components() {
            match component {
                std::path::Component::ParentDir => {
                    return Err(ControlError::InvalidSpec(format!(
                        "invalid MABOX_ALLOWED_ROOTFS_DIRS entry {trimmed:?}: parent traversal (..) forbidden"
                    )));
                }
                std::path::Component::CurDir => {}
                other => normalized.push(other.as_os_str()),
            }
        }
        if normalized.parent().is_none() {
            return Err(ControlError::InvalidSpec(format!(
                "invalid MABOX_ALLOWED_ROOTFS_DIRS entry {trimmed:?}: root directory cannot be allowlisted"
            )));
        }
        if !dirs.contains(&normalized) {
            dirs.push(normalized);
        }
    }
    Ok(dirs)
}

/// Validates whether `image_ref` is a safe file path strictly inside one of
/// `allowed_dirs`.
///
/// Enforces both lexical validation (absolute path, no NUL bytes, no `..`
/// components, strict child of an allowlisted directory) and filesystem
/// canonicalization whenever the target or an existing ancestor is present on
/// disk, preventing symlink escapes out of the allowlisted directory tree.
#[must_use]
pub fn is_path_in_allowed_rootfs_dirs(image_ref: &str, allowed_dirs: &[PathBuf]) -> bool {
    if allowed_dirs.is_empty() || image_ref.is_empty() || image_ref.contains('\0') {
        return false;
    }
    let path = Path::new(image_ref);
    if !is_absolute_rootfs_path(image_ref, path) {
        return false;
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => return false,
            std::path::Component::CurDir => {}
            other => normalized.push(other.as_os_str()),
        }
    }
    for dir in allowed_dirs {
        if !normalized.starts_with(dir) || normalized == *dir {
            continue;
        }
        if let Ok(canonical_dir) = std::fs::canonicalize(dir) {
            if let Ok(canonical_target) = std::fs::canonicalize(&normalized) {
                if canonical_target.starts_with(&canonical_dir) && canonical_target != canonical_dir
                {
                    return true;
                }
                continue;
            }
            let mut probe = normalized.as_path();
            let mut escaped = false;
            while let Some(parent) = probe.parent() {
                if parent == dir.as_path() {
                    break;
                }
                if let Ok(canonical_parent) = std::fs::canonicalize(parent) {
                    if !canonical_parent.starts_with(&canonical_dir) {
                        escaped = true;
                    }
                    break;
                }
                probe = parent;
            }
            if !escaped {
                return true;
            }
        } else {
            return true;
        }
    }
    false
}

#[inline]
fn is_absolute_rootfs_path(raw: &str, path: &Path) -> bool {
    path.is_absolute() || raw.starts_with('/')
}

/// Controls how checkpoint `restore` and `fork` handle VM memory snapshots vs
/// disk-only cold-boot fallback across heterogeneous hosts or VM shape resizes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreMode {
    /// Strict memory + disk restore (default). Fails closed if the target host
    /// cannot load the checkpoint's `vm_state` / memory snapshot (`virtualization_tier`,
    /// CPU template, architecture, kernel, or VM shape mismatch). Never silently
    /// drops running guest processes.
    #[default]
    Memory,
    /// Disk-only restore: mounts the checkpoint's rootfs (`base_layer` +
    /// `writable_delta`, via `ublk` lazy `CoW` when available) without fetching
    /// `vm_state` or guest memory, and cold-boots a fresh Linux kernel with the
    /// sandbox's requested `vcpu_count`, `memory_mib`, and `disk_size_mib`.
    /// Portable across L0/L1 virtualization tiers, CPU generations/vendors, and
    /// VM shape resizes.
    Disk,
    /// Try full memory + disk restore first; if the target host's virtualization
    /// tier, CPU template, or requested VM shape is incompatible with the
    /// checkpoint's `vm_state`, automatically fall back to [`Self::Disk`] and
    /// explicitly report [`RestoreOutcome`] with `fallback_reason`.
    Auto,
}

impl RestoreMode {
    /// Returns `true` when this mode is [`Self::Memory`] (used by serde to omit
    /// the default value on the wire).
    #[must_use]
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub const fn is_memory(&self) -> bool {
        matches!(self, Self::Memory)
    }

    /// Stable lowercase wire representation (`"memory"`, `"disk"`, or `"auto"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Disk => "disk",
            Self::Auto => "auto",
        }
    }

    /// Parses a case-insensitive restore mode string (`memory`, `disk`, `auto`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "memory" | "strict" | "stateful" => Some(Self::Memory),
            "disk" | "disk_only" | "disk-only" | "cold" => Some(Self::Disk),
            "auto" | "memory_or_disk" | "memory-or-disk" => Some(Self::Auto),
            _ => None,
        }
    }
}

impl fmt::Display for RestoreMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit observability record reporting how the worker actually restored a
/// checkpoint (`memory` vs `disk`) and why a fallback occurred when applicable.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RestoreOutcome {
    /// Actual restore path executed by the worker (`memory` or `disk`).
    pub mode: RestoreMode,
    /// Non-empty when `mode` is [`RestoreMode::Disk`], explaining whether
    /// disk-only restore was explicitly requested (`"requested_disk_only"`) or
    /// triggered by automatic compatibility fallback under [`RestoreMode::Auto`]
    /// (e.g. `"virtualization_tier_mismatch"`, `"vcpu_mismatch"`,
    /// `"memory_mismatch"`, `"cpu_template_mismatch"`, `"disk_size_changed"`,
    /// `"memory_restore_failed"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
}

impl RestoreOutcome {
    /// Outcome for a full stateful memory + disk restore.
    #[must_use]
    pub const fn memory() -> Self {
        Self {
            mode: RestoreMode::Memory,
            fallback_reason: None,
        }
    }

    /// Outcome for a disk-only cold-boot restore with an explicit reason.
    #[must_use]
    pub fn disk(reason: impl Into<String>) -> Self {
        Self {
            mode: RestoreMode::Disk,
            fallback_reason: Some(reason.into()),
        }
    }
}

/// Optional per-request overrides applied when restoring or forking a
/// checkpoint (`op: "restore"` / `op: "fork"`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RestoreOptions {
    /// Override the sandbox's [`RestoreMode`] (`memory`, `disk`, or `auto`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_mode: Option<RestoreMode>,
    /// Optional resized vCPU count (requires `disk` or `auto` restore mode when
    /// differing from the checkpoint's recorded shape).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpu_count: Option<u8>,
    /// Optional resized guest memory in MiB (requires `disk` or `auto` restore
    /// mode when differing from the checkpoint's recorded shape).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    /// Optional resized writable rootfs target capacity in MiB
    /// (`64..=1_048_576`, requires `disk` or `auto` restore mode when changed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_size_mib: Option<u32>,
    /// Optional replacement policy applied during restore (ADR-020).
    ///
    /// Host-side policy updates (`network`, `secrets`, `autopause`, `labels`)
    /// apply cleanly to both memory and disk restores. Structural guest changes
    /// (`harness`/`resolved_harness`, `mounts`, `disk_size_mib`) require
    /// `restore_mode = "disk"` or `"auto"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_override: Option<Box<SandboxPolicy>>,
}

impl RestoreOptions {
    /// Returns `true` when no restore mode, VM shape, or policy overrides are present.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.restore_mode.is_none()
            && self.vcpu_count.is_none()
            && self.memory_mib.is_none()
            && self.disk_size_mib.is_none()
            && self.policy_override.is_none()
    }

    /// Returns the effective [`RestoreMode`] combining this override with the
    /// sandbox's persisted policy.
    #[must_use]
    pub fn effective_restore_mode(&self, policy: &SandboxPolicy) -> RestoreMode {
        if let Some(mode) = self.restore_mode {
            return mode;
        }
        if let Some(override_policy) = self.policy_override.as_deref()
            && !override_policy.restore_mode.is_memory()
        {
            return override_policy.restore_mode;
        }
        policy.restore_mode
    }

    /// Returns `true` when any requested shape field differs from the sandbox's
    /// current spec/policy.
    #[must_use]
    pub fn has_shape_resize(&self, spec: &PersistedSpec, policy: &SandboxPolicy) -> bool {
        self.vcpu_count.is_some_and(|v| v != spec.vcpu_count)
            || self.memory_mib.is_some_and(|m| m != spec.memory_mib)
            || self
                .disk_size_mib
                .is_some_and(|d| Some(d) != policy.disk_size_mib)
    }

    /// Returns `true` when `policy_override` introduces a structural guest-mount
    /// or rootfs-layout change incompatible with resuming a frozen VM RAM snapshot.
    #[must_use]
    pub fn has_structural_policy_change(&self, policy: &SandboxPolicy) -> bool {
        let Some(override_policy) = self.policy_override.as_deref() else {
            return false;
        };
        override_policy.harness != policy.harness
            || override_policy.resolved_harness != policy.resolved_harness
            || override_policy.mounts != policy.mounts
            || (self.disk_size_mib.is_none()
                && override_policy.disk_size_mib.is_some()
                && override_policy.disk_size_mib != policy.disk_size_mib)
    }

    /// Validates and applies these overrides onto `(spec, policy)` in place.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when `vcpu_count`/`memory_mib`/
    /// `disk_size_mib` or `policy_override` bounds are invalid, or
    /// [`ControlError::InvalidNodeState`] when a shape resize or structural
    /// guest policy change is requested under strict [`RestoreMode::Memory`].
    #[allow(clippy::too_many_lines)]
    pub fn validate_and_apply(
        &self,
        spec: &mut PersistedSpec,
        policy: &mut SandboxPolicy,
    ) -> Result<(), ControlError> {
        let effective_mode = self.effective_restore_mode(policy);
        if let Some(vcpu) = self.vcpu_count
            && vcpu == 0
        {
            return Err(ControlError::InvalidSpec(
                "restore vcpu_count must be at least 1".into(),
            ));
        }
        if let Some(mem) = self.memory_mib
            && mem < 128
        {
            return Err(ControlError::InvalidSpec(
                "restore memory_mib must be at least 128".into(),
            ));
        }
        if let Some(disk_mib) = self.disk_size_mib
            && !(64..=1_048_576).contains(&disk_mib)
        {
            return Err(ControlError::InvalidSpec(
                "restore disk_size_mib must be between 64 and 1048576 MiB".into(),
            ));
        }
        let shape_resized = self.has_shape_resize(spec, policy);
        let structural_policy_changed = self.has_structural_policy_change(policy);
        if (shape_resized || structural_policy_changed) && effective_mode == RestoreMode::Memory {
            return Err(ControlError::InvalidNodeState(
                "memory restore cannot resize VM shape or change harness/mounts; set restore_mode=\"disk\" or \"auto\""
                    .into(),
            ));
        }
        if let Some(override_policy) = self.policy_override.as_deref() {
            let mut merged = override_policy.clone();
            // Preserve pool, template launch metadata, and base disk size when omitted.
            if merged.pool.trim().is_empty() || is_default_pool_id(&merged.pool) {
                merged.pool.clone_from(&policy.pool);
            }
            if merged.template.is_none() {
                merged.template.clone_from(&policy.template);
            }
            if merged.template_snapshot.is_none() {
                merged
                    .template_snapshot
                    .clone_from(&policy.template_snapshot);
            }
            if merged.template_workdir.is_none() {
                merged.template_workdir.clone_from(&policy.template_workdir);
            }
            if merged.template_init_path.is_none() {
                merged
                    .template_init_path
                    .clone_from(&policy.template_init_path);
            }
            if merged.template_erofs_digest.is_none() {
                merged
                    .template_erofs_digest
                    .clone_from(&policy.template_erofs_digest);
            }
            if merged.disk_size_mib.is_none() {
                merged.disk_size_mib = policy.disk_size_mib;
            }
            if merged.anti_affinity.is_none() {
                merged.anti_affinity.clone_from(&policy.anti_affinity);
            }
            // Carry over template_env entries while stripping unchanged defaults
            // belonging solely to the previous resolved harness so upgrades refresh cleanly.
            if !policy.template_env.is_empty() {
                let mut carried = policy.template_env.clone();
                if let Some(prev_harness) = &policy.resolved_harness {
                    for (key, prev_val) in &prev_harness.env_defaults {
                        if carried.get(key) == Some(prev_val) {
                            carried.remove(key);
                        }
                    }
                }
                for (key, value) in merged.template_env {
                    carried.insert(key, value);
                }
                merged.template_env = carried;
            }
            if let Some(resolved) = merged.resolved_harness.clone() {
                resolved.apply_env_defaults(&mut merged.template_env);
            }
            merged.ensure_secret_placeholders();
            *policy = merged;
        }
        policy.restore_mode = effective_mode;
        if let Some(vcpu) = self.vcpu_count {
            spec.vcpu_count = vcpu;
            // Re-align fractional CPU budget when caller explicitly resizes vCPUs.
            if policy
                .cpu_millicores
                .is_some_and(|mc| mc > u32::from(vcpu) * 1000)
            {
                policy.cpu_millicores = None;
            }
        }
        if let Some(mem) = self.memory_mib {
            spec.memory_mib = mem;
        }
        if let Some(disk_mib) = self.disk_size_mib {
            policy.disk_size_mib = Some(disk_mib);
        }
        if effective_mode == RestoreMode::Disk || shape_resized || structural_policy_changed {
            policy.required_compat_class = None;
        }
        policy.validate()?;
        Ok(())
    }

    /// Validates and applies `RestoreOptions`, automatically promoting
    /// [`RestoreMode::Disk`] (and clearing `required_compat_class`) when
    /// `snapshot_kind` is [`CheckpointKind::DiskOnly`].
    ///
    /// Fails closed if the caller explicitly requests [`RestoreMode::Memory`]
    /// on a `DiskOnly` checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidNodeState`] when `restore_mode` is
    /// explicitly [`RestoreMode::Memory`] for a `DiskOnly` checkpoint, or
    /// propagates [`Self::validate_and_apply`] errors.
    pub fn validate_and_apply_for_snapshot_kind(
        &self,
        spec: &mut PersistedSpec,
        policy: &mut SandboxPolicy,
        snapshot_kind: CheckpointKind,
    ) -> Result<(), ControlError> {
        if snapshot_kind.is_disk_only() {
            if self.restore_mode == Some(RestoreMode::Memory) {
                return Err(ControlError::InvalidNodeState(
                    "disk_only checkpoint has no memory snapshot; omit restore_mode or set restore_mode=\"disk\""
                        .into(),
                ));
            }
            policy.restore_mode = RestoreMode::Disk;
            policy.required_compat_class = None;
        }
        if !self.is_empty() {
            self.validate_and_apply(spec, policy)?;
        }
        if snapshot_kind.is_disk_only() {
            policy.restore_mode = RestoreMode::Disk;
            policy.required_compat_class = None;
        }
        Ok(())
    }
}

/// Validates whether `image_ref` is a safe **remote** OCI registry reference
/// permitted in `cloud_only` mode for OCI-capable isolation tiers (`Isolate`,
/// `Container`, `UserKernel`).
///
/// Rejects local filesystem paths (`/…`, `./…`, `../…`, `oci-layout://…`,
/// `file://…`), CAS refs (`cas://…`), plaintext `http://`, whitespace/control
/// characters, and loopback/private/link-local/cloud-IMDS registry hosts
/// (`localhost`, `127.0.0.1`, `169.254.169.254`, `metadata.google.internal`,
/// `*.local`, `*.internal`, RFC1918/CGNAT/ULA IPs) to prevent worker-side SSRF.
#[must_use]
pub fn is_valid_cloud_remote_oci_image_ref(image_ref: &str) -> bool {
    if image_ref.is_empty() || image_ref.len() > 512 || image_ref != image_ref.trim() {
        return false;
    }
    if image_ref.bytes().any(|b| {
        b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'\\' | b'?' | b'#' | b'\0')
    }) {
        return false;
    }

    let s = if let Some(rest) = image_ref.strip_prefix("oci://") {
        rest
    } else if let Some(rest) = image_ref.strip_prefix("docker://") {
        rest
    } else if let Some(rest) = image_ref.strip_prefix("https://") {
        rest
    } else if image_ref.contains("://") {
        // Explicitly reject `http://`, `oci-layout://`, `file://`, `cas://`, `macos://`, etc.
        return false;
    } else {
        image_ref
    };

    if s.is_empty()
        || s.starts_with('/')
        || s.starts_with('.')
        || s.starts_with('~')
        || s.contains("..")
    {
        return false;
    }

    // Split optional `@sha256:<64-hex>` digest (at most one `@`).
    let (before_digest, has_digest) = match s.split_once('@') {
        Some((left, right)) => {
            if right.contains('@') {
                return false;
            }
            let Some(hex) = right.strip_prefix("sha256:") else {
                return false;
            };
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return false;
            }
            (left, true)
        }
        None => (s, false),
    };

    // Split optional `:tag` ONLY after the last `/` so registry `:port` stays intact.
    let last_slash = before_digest.rfind('/');
    let tag_split = before_digest
        .rfind(':')
        .filter(|&colon| last_slash.is_none_or(|slash| colon > slash));
    let (name_part, has_tag) = match tag_split {
        Some(pos) => {
            let tag = &before_digest[pos + 1..];
            if !is_valid_oci_tag(tag) {
                return false;
            }
            (&before_digest[..pos], true)
        }
        None => (before_digest, false),
    };

    if name_part.is_empty() || name_part.starts_with('/') || name_part.ends_with('/') {
        return false;
    }

    let (registry_opt, repo) = match name_part.split_once('/') {
        Some((first, rest))
            if first.contains('.')
                || first.contains(':')
                || first.eq_ignore_ascii_case("localhost") =>
        {
            (Some(first), rest)
        }
        _ => (None, name_part),
    };

    if let Some(registry) = registry_opt
        && !is_safe_public_oci_registry(registry)
    {
        return false;
    }

    if repo.is_empty() || repo.contains(':') {
        return false;
    }

    // Reject bare local disk-image filenames like `custom.ext4` when neither
    // a registry/namespace slash nor an explicit tag/digest is present.
    if registry_opt.is_none()
        && !repo.contains('/')
        && !has_tag
        && !has_digest
        && Path::new(repo)
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|ext| {
                matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "ext4" | "img" | "raw" | "qcow2" | "wasm" | "cwasm" | "js" | "mjs"
                )
            })
    {
        return false;
    }

    is_valid_oci_repo_segments(repo)
}

fn is_valid_oci_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && tag
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_valid_oci_repo_segments(repo: &str) -> bool {
    for seg in repo.split('/') {
        if seg.is_empty() || seg.len() > 128 || seg.contains("..") {
            return false;
        }
        let bytes = seg.as_bytes();
        let valid_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !bytes.first().copied().is_some_and(valid_edge)
            || !bytes.last().copied().is_some_and(valid_edge)
        {
            return false;
        }
        if !bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        }) {
            return false;
        }
    }
    true
}

fn is_safe_public_oci_registry(registry: &str) -> bool {
    if registry.is_empty() || registry.len() > 253 {
        return false;
    }
    let (host, port_opt) = if let Some(rest) = registry.strip_prefix('[') {
        let Some((ipv6_host, tail)) = rest.split_once(']') else {
            return false;
        };
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return false;
        };
        (ipv6_host, port)
    } else if let Some((h, p)) = registry.rsplit_once(':') {
        (h, Some(p))
    } else {
        (registry, None)
    };

    if let Some(port) = port_opt
        && (port == "0" || port.parse::<u16>().is_err())
    {
        return false;
    }

    let lower = host.to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.strip_suffix(".localhost").is_some()
        || lower.strip_suffix(".local").is_some()
        || lower.strip_suffix(".internal").is_some()
        || lower == "metadata"
        || lower == "metadata.goog"
        || lower.strip_suffix(".metadata.goog").is_some()
    {
        return false;
    }

    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                let octets = v4.octets();
                let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
                !(v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_documentation()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || octets[0] == 0
                    || is_cgnat)
            }
            std::net::IpAddr::V6(v6) => {
                let seg0 = v6.segments()[0];
                let is_ula = (seg0 & 0xfe00) == 0xfc00;
                let is_link_local = (seg0 & 0xffc0) == 0xfe80;
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || is_ula
                    || is_link_local)
            }
        };
    }

    if !lower.contains('.')
        || lower.starts_with('.')
        || lower.ends_with('.')
        || lower.contains("..")
    {
        return false;
    }
    lower.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Formats a canonical CHBL placement affinity key (`oci:<image_ref>`) for a
/// validated remote OCI image reference.
#[must_use]
pub fn format_oci_image_affinity_key(image_ref: &str) -> Option<String> {
    let trimmed = image_ref.trim();
    if !is_valid_cloud_remote_oci_image_ref(trimmed) {
        return None;
    }
    Some(format!("oci:{trimmed}"))
}

/// Controller-owned semantic policy attached to a sandbox.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    /// Optional named workload trimming profile resolved against the active
    /// [`ProfileCatalog`] (e.g. `micro-tool`, `coding-agent`, `browser-agent`,
    /// `data-sandbox`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Optional pluggable agent harness selector resolved against the active
    /// [`HarnessCatalog`] (`id`, `id@version`, `cas://<sha256>`, or `oci://...`, ADR-020).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// Concrete read-only harness mount specification resolved by the control
    /// plane at admission/restore time (ADR-020).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_harness: Option<ResolvedHarnessSpec>,
    /// Target worker pool co-locating KVM hosts with their same-region object
    /// storage bucket and edge ingress proxy (default `"default"`).
    #[serde(
        default = "default_pool_id",
        skip_serializing_if = "is_default_pool_id"
    )]
    pub pool: String,
    /// Optional ordered spillover worker pools permitted when the primary
    /// [`Self::pool`] has no healthy headroom (e.g. a fast-boot VM pool
    /// absorbing `0 -> N` bursts or Spot preemption surges while bare-metal
    /// hosts provision). Scheduling always prefers [`Self::pool`] first, and
    /// `HybridTierPolicy` smoothly drains spilled sandboxes back once
    /// [`Self::pool`] becomes healthy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_pools: Vec<String>,
    #[serde(default)]
    pub autopause: AutopausePolicy,
    /// Optional protocol-aware connection parking policy (WebSocket Hibernation
    /// or PostgreSQL v3 idle-session hold) enforced by `mabox-edge-proxy`.
    #[serde(default, skip_serializing_if = "ConnectionParkingConfig::is_default")]
    pub connection_parking: ConnectionParkingConfig,
    #[serde(default)]
    pub network: NetworkPolicy,
    #[serde(default)]
    pub vaults: Vec<VaultRef>,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretBinding>,
    /// Optional dynamic template identifier/alias resolved from the control
    /// plane's durable template registry at sandbox creation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// Optional Golden Snapshot checkpoint resolved from a dynamic template for
    /// sub-50ms clone launches (decoupled from build-time network policy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_snapshot: Option<GoldenSnapshotRef>,
    /// Default guest environment variables inherited from the template's OCI
    /// Image Config and `Env` build steps (overridden by per-exec env & proxy).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub template_env: BTreeMap<String, String>,
    /// Default working directory inherited from the template's OCI Image Config
    /// or `Workdir` build step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_workdir: Option<String>,
    /// Optional guest PID 1 init binary path inside rootfs (e.g.
    /// `"/sbin/mabox-init"` for OCI-converted rootfs images).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_init_path: Option<String>,
    /// Optional content-addressed SHA-256 hex digest of a read-only `.erofs`
    /// rootfs image in CAS published by the resolved template (consumed by
    /// L2 `gVisor` native Sentry EROFS and L1 `crun` kernel EROFS+`fscache`,
    /// ignored by L3 Firecracker / Apple VZ).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_erofs_digest: Option<String>,
    /// Optional per-sandbox writable rootfs target capacity in MiB (`64..=1_048_576`).
    /// When larger than the base ext4 image, the runtime sparse-expands the writable
    /// disk and grows the ext4 filesystem before or during boot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_size_mib: Option<u32>,
    /// Release-drain disruption policy governing how planned node upgrades
    /// handle this sandbox (ADR-012).
    #[serde(default)]
    pub disruption: DisruptionPolicy,
    /// Marks this sandbox as disposable/ephemeral (e.g. RL rollouts, batch evals):
    /// forces local-only checkpoints (zero remote PUTs), skips autoscaler
    /// rebalance/defrag migrations, and defaults disruption to `DestroyOnShutdown`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ephemeral: bool,
    /// Desired checkpoint durability (`remote` default vs `local_only` `NVMe` CAS).
    #[serde(default, skip_serializing_if = "CheckpointDurability::is_remote")]
    pub checkpoint_durability: CheckpointDurability,
    /// Default checkpoint restore mode (`memory` strict default, `disk`
    /// portable cold-boot, or `auto` memory-first with explicit disk fallback).
    #[serde(default, skip_serializing_if = "RestoreMode::is_memory")]
    pub restore_mode: RestoreMode,
    /// Optional runtime compatibility class required when scheduling/restoring
    /// this sandbox onto a worker node (ADR-012).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_compat_class: Option<String>,
    /// Declarative isolation tier, auto-upgrade policy, and required runtime
    /// capabilities for fail-closed placement (ADR-014).
    #[serde(default, skip_serializing_if = "IsolationRequirement::is_default")]
    pub isolation: IsolationRequirement,
    /// Optional fractional CPU budget in millicores (`50..=256_000`; defaults to
    /// `vcpu_count * 1000`). Values below `1000` automatically require `SubCoreCpu`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_millicores: Option<u32>,
    /// Optional burstable guest vCPU ceiling (`vcpu_count..=64`). When greater than
    /// `vcpu_count`, places the sandbox in `Burstable` `QoS`: exposes `cpu_burst_vcpus`
    /// guest vCPUs, enforces proportional Linux `cgroup v2` `cpu.weight` tied to
    /// baseline `vcpu_count` (`cpu_millicores`) under host contention, caps peak
    /// execution at `cpu_burst_vcpus` via `cpu.max`, and meters actual active CPU
    /// consumption (`consumed_cpu_ms`) from `cpu.stat`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_burst_vcpus: Option<u8>,
    /// Optional number of NVIDIA GPUs required by this sandbox (`0` = CPU-only).
    /// Non-zero values automatically require [`RuntimeCapability::GpuNvidia`].
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub gpu_count: u8,
    /// Optional fractional per-GPU VRAM budget in MiB (Issue #273).
    /// When omitted (`None`), `gpu_count` reserves whole physical GPUs exclusively.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_vram_mib: Option<u32>,
    /// Scheduling priority class for GPU workloads (`interactive` default vs
    /// preemptible `backfill`, Issue #273).
    #[serde(
        default,
        skip_serializing_if = "mabox_core::fsm::node::GpuSchedulingClass::is_interactive"
    )]
    pub gpu_scheduling_class: mabox_core::fsm::node::GpuSchedulingClass,
    /// Optional CUDA MPS co-location opt-in for fractional GPU sharing (Issue #273).
    #[serde(default, skip_serializing_if = "is_false")]
    pub gpu_mps: bool,
    /// Optional GPU model constraint (e.g. `"nvidia-l4"`, `"nvidia-h100"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_model: Option<String>,
    /// Optional minimum host NVIDIA driver version (e.g. `"535.129"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_cuda_driver: Option<String>,
    /// Optional `/dev/shm` tmpfs capacity in bytes for PyTorch/NCCL/vLLM
    /// shared-memory IPC on L1 `crun` (#233).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_size_bytes: Option<u64>,
    /// Optional `RLIMIT_NOFILE` open file descriptor cap override for HPC/GPU
    /// workloads (e.g. `1_048_576`, #233).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rlimit_nofile: Option<u64>,
    /// Optional cgroup `pids.max` override for thread-heavy Ray/PyTorch/NCCL
    /// workers (#233).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_limit: Option<u64>,
    /// When `true`, mounts `/tmp` without `noexec` so JIT compilers
    /// (Triton/TorchInductor/`nvcc`) can execute generated artifacts (#233).
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_tmp_exec: bool,
    /// When `true` on a dedicated/trusted L1 `crun` pool, omits Linux CFS
    /// `cpu.quota` throttling while keeping `cpuset.cpus` + `cpuset.mems` NUMA
    /// pinning intact (#233).
    #[serde(default, skip_serializing_if = "is_false")]
    pub omit_cfs_cpu_quota: bool,
    /// When `true`, sandbox creation enters [`SandboxStateWire::Dormant`] with
    /// `0` vCPU and `0` guest RAM allocated, serving whole-rootfs file reads
    /// and writes on the host until the first `exec` wakes compute (ADR-014).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lazy_compute: bool,
    /// Optional idle duration in milliseconds after which a `Running` sandbox
    /// with no active processes or ingress may transition to
    /// [`SandboxStateWire::Dormant`] (minimum `1_000` ms when set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dormant_idle_ms: Option<u64>,
    /// Optional task/batch placement affinity key (e.g., RL `task_id` or
    /// dataset shard) routed via bounded-load consistent hashing (CHBL) so
    /// concurrent rollouts for the same task converge onto warm node(s) within
    /// physical capacity bounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affinity_key: Option<String>,
    /// Optional cross-node or cross-AZ anti-affinity placement policy preventing
    /// HA database replicas or multi-replica services from co-locating in the
    /// same failure domain (Issue #90).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anti_affinity: Option<AntiAffinityPolicy>,
    /// Optional user-defined metadata labels for filtering via
    /// `GET /v1/sandboxes?label=key=value` (max 32 labels).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) const fn is_zero_u8(value: &u8) -> bool {
    *value == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

/// Cluster-level fail-closed isolation admission policy applied by the
/// control-plane scheduler (ADR-014).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudIsolationPolicy {
    /// Isolation classes permitted on cloud worker nodes
    /// (`MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES`, default `[IsolationClass::MicroVm]`).
    pub allowed_classes: Vec<IsolationClass>,
    /// Explicitly authorizes `IsolationClass::Container` across tenants on
    /// single-organization trusted internal clusters (`MABOX_TRUSTED_INTERNAL_CLUSTER`).
    #[serde(default)]
    pub trusted_internal_cluster: bool,
}

impl Default for CloudIsolationPolicy {
    fn default() -> Self {
        Self {
            allowed_classes: vec![IsolationClass::MicroVm],
            trusted_internal_cluster: false,
        }
    }
}

impl CloudIsolationPolicy {
    /// Parses cloud isolation settings from process environment variables.
    ///
    /// # Errors
    ///
    /// Returns an error if `MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES` contains an
    /// unrecognized isolation class.
    pub fn from_env() -> Result<Self, String> {
        let allowed_classes = parse_allowed_cloud_isolation_classes(
            env::var("MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES")
                .ok()
                .as_deref(),
        )?;
        let trusted_internal_cluster =
            env::var("MABOX_TRUSTED_INTERNAL_CLUSTER").is_ok_and(|raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
        Ok(Self {
            allowed_classes,
            trusted_internal_cluster,
        })
    }

    /// Permissive local-dev policy used when `MABOX_CLOUD_ONLY` is false (`mabox dev`).
    #[must_use]
    pub fn permissive_local() -> Self {
        Self {
            allowed_classes: vec![
                IsolationClass::Isolate,
                IsolationClass::Container,
                IsolationClass::UserKernel,
                IsolationClass::MicroVm,
                IsolationClass::DedicatedVm,
            ],
            trusted_internal_cluster: true,
        }
    }
}

/// Complete fail-closed scheduling constraints evaluated against each candidate
/// worker node (ADR-014).
#[derive(Clone, Debug)]
pub struct SchedulingRequirements<'a> {
    pub tenant: &'a str,
    pub cpu_millicores: u32,
    pub memory_mib: u64,
    pub gpu_count: u32,
    pub gpu_vram_mib: Option<u32>,
    pub gpu_scheduling_class: mabox_core::fsm::node::GpuSchedulingClass,
    pub gpu_model: Option<&'a str>,
    pub min_cuda_driver: Option<&'a str>,
    pub isolation: IsolationRequirement,
    pub required_compat_class: Option<&'a str>,
    pub gpu_checkpoint_compat: Option<&'a mabox_core::fsm::node::GpuCheckpointCompatSpec>,
    pub cloud_policy: Option<&'a CloudIsolationPolicy>,
    pub anti_affinity: Option<&'a AntiAffinityPolicy>,
    pub exclude_sandbox: Option<&'a str>,
}

impl<'a> SchedulingRequirements<'a> {
    /// Builds scheduling requirements directly from a persisted sandbox record.
    #[must_use]
    pub fn from_sandbox(
        sandbox: &'a PersistedSandbox,
        cloud_policy: Option<&'a CloudIsolationPolicy>,
    ) -> Self {
        Self {
            tenant: &sandbox.tenant,
            cpu_millicores: sandbox.effective_cpu_millicores(),
            memory_mib: u64::from(sandbox.spec.memory_mib),
            gpu_count: u32::from(sandbox.policy.gpu_count),
            gpu_vram_mib: sandbox.policy.gpu_vram_mib,
            gpu_scheduling_class: sandbox.policy.gpu_scheduling_class,
            gpu_model: sandbox.policy.gpu_model.as_deref(),
            min_cuda_driver: sandbox.policy.min_cuda_driver.as_deref(),
            isolation: sandbox.policy.effective_isolation_requirement(),
            required_compat_class: sandbox.policy.required_compat_class.as_deref(),
            gpu_checkpoint_compat: None,
            cloud_policy,
            anti_affinity: sandbox.policy.anti_affinity.as_ref(),
            exclude_sandbox: Some(sandbox.sandbox.as_str()),
        }
    }
}

/// First-class native worker node lifecycle state for zero-downtime releases
/// and maintenance independent of Kubernetes (ADR-012).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeLifecycleState {
    /// Healthy and eligible for new sandbox creates, restores, and builds.
    #[default]
    Active,
    /// Cordoned: no new creates/restores; existing sandboxes keep running.
    Cordoned,
    /// Actively draining sandboxes to compatible peer workers.
    Draining,
    /// Zero active sandboxes/operations; safe to upgrade or terminate.
    Drained,
    /// Retired tombstone awaiting cleanup.
    Retired,
}

impl NodeLifecycleState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Cordoned => "cordoned",
            Self::Draining => "draining",
            Self::Drained => "drained",
            Self::Retired => "retired",
        }
    }

    /// Parses a wire/SQL string into [`NodeLifecycleState`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] on unrecognized values.
    pub fn parse(raw: &str) -> Result<Self, ControlError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "active" => Ok(Self::Active),
            "cordoned" => Ok(Self::Cordoned),
            "draining" => Ok(Self::Draining),
            "drained" => Ok(Self::Drained),
            "retired" => Ok(Self::Retired),
            other => Err(ControlError::InvalidSpec(format!(
                "invalid node lifecycle state: {other:?}"
            ))),
        }
    }

    #[must_use]
    pub const fn is_schedulable(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Per-sandbox disruption policy enforced during planned release drains (ADR-012).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisruptionPolicy {
    /// Migrate cleanly as soon as no exec or ingress stream is active; if still
    /// busy past the node's drain deadline, checkpoint-migrate after warning.
    #[default]
    MigrateWhenIdle,
    /// Never forcefully pause during planned release drains; wait for natural
    /// pause/stop or lease expiry (still evacuated on unplanned Spot preemption).
    WaitUntilExpiry,
    /// Eligible for immediate checkpoint+migrate during drains even if busy.
    ImmediateCheckpoint,
    /// Disposable sandbox: skip checkpointing and remote uploads on planned
    /// release drains, `SIGTERM`, and Spot preemption — destroy immediately.
    DestroyOnShutdown,
}

/// Fenced emergency checkpoint submitted by a worker during unplanned host
/// preemption / `SIGTERM` shutdown so paused state is never orphaned (ADR-012).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EmergencyCheckpointReport {
    pub tenant: String,
    pub sandbox: String,
    pub node_id: String,
    pub generation: u64,
    pub fence_token: u64,
    pub checkpoint: CheckpointRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compat_class_id: Option<String>,
    /// When `true`, this checkpoint was committed locally (`LocalOnly`) during
    /// a `drain_strategy=peer` graceful drain so the control plane immediately
    /// dispatches an eager peer handoff restore to a healthy same-pool peer
    /// while the draining source node keeps its Peer CAS server online.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_only_peer_handoff: bool,
    pub at_unix_ms: u64,
}

/// Live sandbox verified by `mabox-node-agent` via `mabox-vm-shim` UDS
/// handshake during zero-pause Track A hot restart (ADR-012).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReattachedSandbox {
    pub tenant: String,
    pub sandbox: String,
    pub generation: u64,
    pub fence_token: u64,
    pub observed: SandboxStateWire,
}

/// Result summary from [`ControlPlane::reconcile_node_reattach`] and
/// [`ControlRepository::reconcile_node_reattach`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReattachReconciliationReport {
    /// Active sandboxes on the node whose `(generation, fence_token)` matched
    /// a verified live `mabox-vm-shim` and therefore remained untouched.
    pub preserved_count: u64,
    /// Sandboxes on the node missing from the verified reattach list (or with
    /// mismatched fence) that failed closed safely.
    pub failed_closed_count: u64,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            profile: None,
            harness: None,
            resolved_harness: None,
            pool: default_pool_id(),
            fallback_pools: Vec::new(),
            autopause: AutopausePolicy::default(),
            connection_parking: ConnectionParkingConfig::default(),
            network: NetworkPolicy::default(),
            vaults: Vec::new(),
            mounts: Vec::new(),
            secrets: Vec::new(),
            template: None,
            template_snapshot: None,
            template_env: BTreeMap::new(),
            template_workdir: None,
            template_init_path: None,
            template_erofs_digest: None,
            disk_size_mib: None,
            disruption: DisruptionPolicy::default(),
            ephemeral: false,
            checkpoint_durability: CheckpointDurability::Remote,
            restore_mode: RestoreMode::Memory,
            required_compat_class: None,
            isolation: IsolationRequirement::default(),
            cpu_millicores: None,
            cpu_burst_vcpus: None,
            gpu_count: 0,
            gpu_vram_mib: None,
            gpu_scheduling_class: mabox_core::fsm::node::GpuSchedulingClass::Interactive,
            gpu_mps: false,
            gpu_model: None,
            min_cuda_driver: None,
            shm_size_bytes: None,
            rlimit_nofile: None,
            pids_limit: None,
            allow_tmp_exec: false,
            omit_cfs_cpu_quota: false,
            lazy_compute: false,
            dormant_idle_ms: None,
            affinity_key: None,
            anti_affinity: None,
            labels: BTreeMap::new(),
        }
    }
}

/// Maximum number of metadata labels allowed per sandbox.
pub const MAX_SANDBOX_LABELS: usize = 32;

/// Validates sandbox metadata labels (`[a-zA-Z0-9._/-]`, 1..=63 char keys, <=255 char non-control values).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when any label key or value violates constraints.
pub fn validate_sandbox_labels(labels: &BTreeMap<String, String>) -> Result<(), ControlError> {
    if labels.len() > MAX_SANDBOX_LABELS {
        return Err(ControlError::InvalidSpec(format!(
            "sandbox labels count {} exceeds maximum {MAX_SANDBOX_LABELS}",
            labels.len()
        )));
    }
    for (key, value) in labels {
        if key.is_empty()
            || key.len() > 63
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
        {
            return Err(ControlError::InvalidSpec(format!(
                "invalid sandbox label key {key:?}: expected 1..=63 ASCII [a-zA-Z0-9._/-]"
            )));
        }
        if value.len() > 255 || value.chars().any(char::is_control) {
            return Err(ControlError::InvalidSpec(format!(
                "invalid sandbox label value for {key:?}: must be <= 255 non-control characters"
            )));
        }
    }
    Ok(())
}

/// Validates a workload runtime profile name (`[a-z0-9_-]`, 1..=64 ASCII chars).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the profile name is empty,
/// too long, or contains disallowed characters.
pub fn validate_profile_name(name: &str) -> Result<(), ControlError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(ControlError::InvalidSpec(format!(
            "invalid runtime profile name {name:?}: expected 1..=64 ASCII [a-z0-9_-]"
        )));
    }
    Ok(())
}

fn is_valid_host_pattern(pattern: &str) -> bool {
    if pattern.is_empty()
        || pattern.len() > 253
        || pattern.contains("://")
        || pattern.contains('/')
        || pattern
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return false;
    }
    let host = pattern.strip_prefix("*.").unwrap_or(pattern);
    if host.is_empty() || host.contains('*') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn validate_host_pattern(field: &str, pattern: &str) -> Result<(), ControlError> {
    if !is_valid_host_pattern(pattern) {
        return Err(ControlError::InvalidSpec(format!(
            "invalid {field} host pattern {pattern:?}: expected hostname or *.domain"
        )));
    }
    Ok(())
}

fn is_valid_posix_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn sha256_hex(input: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = openssl::sha::sha256(input);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn deterministic_secret_placeholder(env_name: &str, secret_ref: &str) -> String {
    let mut material = Vec::with_capacity(32 + env_name.len() + secret_ref.len());
    material.extend_from_slice(b"mabox-secret-placeholder-v1\0");
    material.extend_from_slice(env_name.as_bytes());
    material.push(0);
    material.extend_from_slice(secret_ref.as_bytes());
    let digest = sha256_hex(&material);
    format!("mabox_secret_{}", &digest[..24])
}

impl SandboxPolicy {
    /// Returns `true` when checkpoints created by this sandbox must stay
    /// strictly local to the worker's `NVMe` CAS (skipping remote object-store
    /// uploads and upload queues).
    #[must_use]
    pub const fn is_local_only_checkpoints(&self) -> bool {
        self.ephemeral || matches!(self.checkpoint_durability, CheckpointDurability::LocalOnly)
    }

    /// Returns `true` if a node belonging to `node_pool` is permitted to host
    /// this sandbox — matching either its primary [`Self::pool`] or any
    /// configured [`Self::fallback_pools`] spillover pool.
    #[must_use]
    pub fn allows_pool(&self, node_pool: &str) -> bool {
        let normalized_target = normalize_pool_id(node_pool);
        if normalize_pool_id(&self.pool) == normalized_target {
            return true;
        }
        self.fallback_pools
            .iter()
            .any(|fallback| normalize_pool_id(fallback) == normalized_target)
    }

    /// Fills any empty [`SecretBinding::placeholder`] fields with deterministic,
    /// non-secret tokens so guests never receive empty placeholders or raw secrets.
    pub fn ensure_secret_placeholders(&mut self) {
        for secret in &mut self.secrets {
            if secret.placeholder.is_empty() {
                secret.placeholder =
                    deterministic_secret_placeholder(&secret.env_name, &secret.secret_ref);
            }
        }
    }

    /// Validates controller-owned policy fields before persistence.
    ///
    /// # Errors
    ///
    /// Returns an error when a policy field is invalid.
    #[allow(clippy::too_many_lines)]
    pub fn validate(&self) -> Result<(), ControlError> {
        if let Some(profile) = &self.profile {
            validate_profile_name(profile)?;
        }
        if let Some(harness) = &self.harness {
            validate_harness_ref(harness)?;
        }
        if let Some(resolved_harness) = &self.resolved_harness {
            resolved_harness.validate()?;
        }
        if let Some(template) = &self.template {
            validate_template_id(template)?;
        }
        if let Some(raw_affinity) = &self.affinity_key {
            let trimmed = raw_affinity.trim();
            if trimmed.is_empty()
                || trimmed.len() > 200
                || trimmed.bytes().any(|b| b.is_ascii_control())
            {
                return Err(ControlError::InvalidSpec(
                    "policy.affinity_key must be non-empty, <= 200 bytes, and contain no control characters"
                        .to_owned(),
                ));
            }
        }
        if let Some(anti_affinity) = &self.anti_affinity {
            anti_affinity
                .validate()
                .map_err(ControlError::InvalidSpec)?;
        }
        if let Some(golden) = &self.template_snapshot
            && (golden.source_sandbox.trim().is_empty()
                || golden.checkpoint_id.trim().is_empty()
                || golden.source_sandbox.contains('/')
                || golden.source_sandbox.contains("..")
                || golden.checkpoint_id.contains('/')
                || golden.checkpoint_id.contains(".."))
        {
            return Err(ControlError::InvalidSpec(
                "policy template_snapshot reference is invalid".into(),
            ));
        }
        if let Some(workdir) = &self.template_workdir
            && (!workdir.starts_with('/') || workdir.contains('\0'))
        {
            return Err(ControlError::InvalidSpec(format!(
                "policy template_workdir must be an absolute path: {workdir:?}"
            )));
        }
        if let Some(init_path) = &self.template_init_path
            && (!init_path.starts_with('/')
                || init_path.contains("..")
                || init_path.contains('\0')
                || init_path.chars().any(char::is_whitespace))
        {
            return Err(ControlError::InvalidSpec(format!(
                "policy template_init_path must be a clean absolute path: {init_path:?}"
            )));
        }
        if let Some(erofs_digest) = &self.template_erofs_digest {
            let trimmed = erofs_digest.strip_prefix("cas://").unwrap_or(erofs_digest);
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ControlError::InvalidSpec(format!(
                    "policy template_erofs_digest must be a 64-char hex SHA-256 digest: {erofs_digest:?}"
                )));
            }
        }
        if !self.pool.trim().is_empty() {
            validate_pool_name(&self.pool)?;
        }
        for fallback in &self.fallback_pools {
            if !fallback.trim().is_empty() {
                validate_pool_name(fallback)?;
            }
        }
        if let Some(disk_size_mib) = self.disk_size_mib {
            validate_disk_size_mib(disk_size_mib)?;
        }
        self.isolation
            .validate()
            .map_err(ControlError::InvalidSpec)?;
        self.connection_parking
            .validate()
            .map_err(|msg| ControlError::InvalidSpec(msg.to_owned()))?;
        if let Some(millicores) = self.cpu_millicores
            && !(MIN_CPU_MILLICORES..=MAX_CPU_MILLICORES).contains(&millicores)
        {
            return Err(ControlError::InvalidSpec(format!(
                "policy cpu_millicores {millicores} must be within {MIN_CPU_MILLICORES}..={MAX_CPU_MILLICORES}"
            )));
        }
        if let Some(burst) = self.cpu_burst_vcpus
            && (burst == 0 || burst > mabox_core::fsm::node::MAX_BURST_VCPUS)
        {
            return Err(ControlError::InvalidSpec(format!(
                "policy cpu_burst_vcpus {burst} must be within 1..={}",
                mabox_core::fsm::node::MAX_BURST_VCPUS
            )));
        }
        if let Some(vram) = self.gpu_vram_mib {
            if vram == 0 {
                return Err(ControlError::InvalidSpec(
                    "policy gpu_vram_mib must be > 0 when specified".into(),
                ));
            }
            if self.gpu_count == 0 {
                return Err(ControlError::InvalidSpec(
                    "policy gpu_vram_mib requires gpu_count > 0".into(),
                ));
            }
        }
        if self.gpu_mps && self.gpu_count == 0 {
            return Err(ControlError::InvalidSpec(
                "policy gpu_mps requires gpu_count > 0".into(),
            ));
        }
        if let Some(model) = &self.gpu_model {
            let trimmed = model.trim();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || trimmed
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())
            {
                return Err(ControlError::InvalidSpec(format!(
                    "policy gpu_model {model:?} must be 1..=64 non-whitespace ASCII characters"
                )));
            }
            if self.gpu_count == 0 {
                return Err(ControlError::InvalidSpec(
                    "policy gpu_model requires gpu_count > 0".into(),
                ));
            }
        }
        if let Some(driver) = &self.min_cuda_driver {
            if !driver_version_satisfies(driver, "0") {
                return Err(ControlError::InvalidSpec(format!(
                    "policy min_cuda_driver {driver:?} must be a dotted numeric version (e.g. \"535.129\")"
                )));
            }
            if self.gpu_count == 0 {
                return Err(ControlError::InvalidSpec(
                    "policy min_cuda_driver requires gpu_count > 0".into(),
                ));
            }
        }
        if self.gpu_count != 0
            && (self.isolation.max_class == Some(IsolationClass::Isolate)
                || (self.isolation.min_class == IsolationClass::Isolate
                    && self.isolation.upgrade_policy == IsolationUpgradePolicy::PinExact))
        {
            return Err(ControlError::InvalidSpec(
                "L0 isolate tier does not support GPU passthrough (gpu_count > 0); use L1 container (crun), L2 user_kernel (gVisor), or L3 micro_vm"
                    .into(),
            ));
        }
        if self.shm_size_bytes == Some(0) {
            return Err(ControlError::InvalidSpec(
                "policy shm_size_bytes must be > 0 when specified".into(),
            ));
        }
        if self.rlimit_nofile == Some(0) {
            return Err(ControlError::InvalidSpec(
                "policy rlimit_nofile must be > 0 when specified".into(),
            ));
        }
        if self.pids_limit == Some(0) {
            return Err(ControlError::InvalidSpec(
                "policy pids_limit must be > 0 when specified".into(),
            ));
        }
        if let Some(dormant_idle_ms) = self.dormant_idle_ms
            && dormant_idle_ms < 1_000
        {
            return Err(ControlError::InvalidSpec(format!(
                "policy dormant_idle_ms {dormant_idle_ms} must be at least 1000 ms"
            )));
        }
        validate_sandbox_labels(&self.labels)?;
        if self.autopause.enabled && self.autopause.idle_ttl_ms == 0 {
            return Err(ControlError::InvalidSpec(
                "autopause idle_ttl_ms must be greater than zero".into(),
            ));
        }
        validate_network_policy(&self.network)?;
        validate_secret_bindings(&self.secrets)?;
        validate_mount_specs(&self.mounts)?;
        for vault in &self.vaults {
            if vault.name.trim().is_empty() || !vault.mount_path.starts_with('/') {
                return Err(ControlError::InvalidSpec(
                    "vault name must be set and mount_path must be absolute".into(),
                ));
            }
            if vault.secret_ref.trim().is_empty() {
                return Err(ControlError::InvalidSpec(
                    "vault secret_ref must not be empty".into(),
                ));
            }
        }
        Ok(())
    }

    /// Ensures forked children receive isolated sticky upstream-proxy sessions
    /// when inheriting a parent's [`NetworkPolicy::upstream_proxy`] without an
    /// explicit caller `policy_override`.
    ///
    /// - When the parent used an explicit `session_key`, the child automatically
    ///   receives a distinct, deterministic child-scoped session key so concurrent
    ///   `fork N` browsers never collide on the parent's sticky residential IP.
    /// - When the parent omitted `session_key` (defaulting to `{sandbox_id}`), the
    ///   child inherits `None` and automatically interpolates its own `child_sandbox`
    ///   ID at runtime.
    /// - `pause`/`resume` never calls this helper, preserving the sandbox's sticky
    ///   session key across pause/resume transitions.
    pub fn prepare_for_fork(
        &mut self,
        child_sandbox: &str,
        child_generation: u64,
        has_policy_override: bool,
    ) {
        if has_policy_override {
            return;
        }
        if let Some(upstream) = self.network.upstream_proxy.as_mut()
            && let Some(parent_key) = upstream.session_key.as_deref()
        {
            upstream.session_key = Some(derive_fork_session_key(
                parent_key,
                child_sandbox,
                child_generation,
            ));
        }
    }

    /// Returns the effective [`IsolationRequirement`] including implicit
    /// hardware/resource capabilities (`GpuNvidia` when `gpu_count > 0`,
    /// `SubCoreCpu` when `cpu_millicores < 1000`).
    #[must_use]
    pub fn effective_isolation_requirement(&self) -> IsolationRequirement {
        let mut req = self.isolation.clone();
        if self.gpu_count > 0
            && !req
                .required_capabilities
                .contains(&RuntimeCapability::GpuNvidia)
        {
            req.required_capabilities.push(RuntimeCapability::GpuNvidia);
        }
        if self.cpu_millicores.is_some_and(|m| m < 1_000)
            && !req
                .required_capabilities
                .contains(&RuntimeCapability::SubCoreCpu)
        {
            req.required_capabilities
                .push(RuntimeCapability::SubCoreCpu);
        }
        req
    }
}

fn validate_secret_bindings(secrets: &[SecretBinding]) -> Result<(), ControlError> {
    let mut seen_secret_envs = HashSet::with_capacity(secrets.len());
    for secret in secrets {
        if !is_valid_posix_env_name(&secret.env_name) {
            return Err(ControlError::InvalidSpec(format!(
                "invalid secret env_name {:?}: expected POSIX [A-Za-z_][A-Za-z0-9_]*",
                secret.env_name
            )));
        }
        if !seen_secret_envs.insert(secret.env_name.as_str()) {
            return Err(ControlError::InvalidSpec(format!(
                "duplicate secret env_name {:?}",
                secret.env_name
            )));
        }
        if secret.secret_ref.trim().is_empty() {
            return Err(ControlError::InvalidSpec(format!(
                "secret {} secret_ref must not be empty",
                secret.env_name
            )));
        }
        if secret.allowed_hosts.is_empty() {
            return Err(ControlError::InvalidSpec(format!(
                "secret {} allowed_hosts must not be empty",
                secret.env_name
            )));
        }
        for host in &secret.allowed_hosts {
            validate_host_pattern("secret.allowed_hosts", host)?;
        }
        if secret
            .placeholder
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(ControlError::InvalidSpec(format!(
                "secret {} placeholder must not contain control characters or whitespace",
                secret.env_name
            )));
        }
    }
    Ok(())
}

/// Validates a slice of [`MountSpec`] entries, enforcing unique names/paths,
/// forbidden system paths for VFS mounts, and backend-specific configs.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when any mount entry is malformed.
pub fn validate_mount_specs(mounts: &[MountSpec]) -> Result<(), ControlError> {
    let mut seen_names: HashSet<&str> = HashSet::with_capacity(mounts.len());
    let mut seen_paths: HashSet<String> = HashSet::with_capacity(mounts.len());
    for mount in mounts {
        let name = mount.name.trim();
        if name.is_empty()
            || name.contains('/')
            || name.chars().any(|c| c.is_control() || c.is_whitespace())
            || !mount.mount_path.starts_with('/')
        {
            return Err(ControlError::InvalidSpec(
                "mount name must be set (no `/` or whitespace) and mount_path must be absolute"
                    .into(),
            ));
        }
        if !seen_names.insert(name) {
            return Err(ControlError::InvalidSpec(format!(
                "duplicate mount name {name:?}"
            )));
        }
        let normalized_path = normalize_posix_mount_path(&mount.mount_path);
        if !seen_paths.insert(normalized_path) {
            return Err(ControlError::InvalidSpec(format!(
                "duplicate mount_path {:?}",
                mount.mount_path
            )));
        }
        match mount.kind {
            MountKind::Memory => {}
            MountKind::ObjectStore => {
                validate_vfs_mount_path(&mount.mount_path)?;
                let cfg = mount.object_store.as_ref().ok_or_else(|| {
                    ControlError::InvalidSpec(format!(
                        "mount {name:?} of kind object_store requires `object_store` configuration"
                    ))
                })?;
                validate_object_store_mount_config(cfg)?;
            }
            MountKind::OciImage => {
                validate_vfs_mount_path(&mount.mount_path)?;
                let cfg = mount.oci_image.as_ref().ok_or_else(|| {
                    ControlError::InvalidSpec(format!(
                        "mount {name:?} of kind oci_image requires `oci_image` configuration"
                    ))
                })?;
                validate_oci_image_mount_config(cfg)?;
            }
            MountKind::VirtualFs => {
                validate_vfs_mount_path(&mount.mount_path)?;
                let cfg = mount.virtual_fs.as_ref().ok_or_else(|| {
                    ControlError::InvalidSpec(format!(
                        "mount {name:?} of kind virtual_fs requires `virtual_fs` configuration"
                    ))
                })?;
                validate_virtual_fs_mount_config(cfg)?;
            }
            MountKind::Volume => {
                validate_vfs_mount_path(&mount.mount_path)?;
                let cfg = mount.volume.as_ref().ok_or_else(|| {
                    ControlError::InvalidSpec(format!(
                        "mount {name:?} of kind volume requires `volume` configuration"
                    ))
                })?;
                validate_volume_id(&cfg.volume_id)?;
                if cfg.size_mib > 0 {
                    validate_volume_size_mib(cfg.size_mib)?;
                }
            }
            MountKind::HostPath | MountKind::Shadow | MountKind::Block => {
                if mount.source.trim().is_empty() {
                    return Err(ControlError::InvalidSpec(
                        "mount source must not be empty".into(),
                    ));
                }
            }
        }
        for hidden in &mount.hide_paths {
            if hidden.trim().is_empty()
                || hidden.chars().any(char::is_control)
                || hidden.split('/').any(|part| part == "..")
            {
                return Err(ControlError::InvalidSpec(format!(
                    "invalid mount hide_path {hidden:?}"
                )));
            }
        }
    }
    Ok(())
}

const fn default_autopause_grace_period_ms() -> u64 {
    30_000
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AutopausePolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub idle_ttl_ms: u64,
    #[serde(default = "default_autopause_grace_period_ms")]
    pub grace_period_ms: u64,
}

impl Default for AutopausePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            idle_ttl_ms: 0,
            grace_period_ms: 30_000,
        }
    }
}

/// Validates a single L3 [`NetworkRule`] (IPv4/IPv6 CIDR syntax, protocol, and port range).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the CIDR, protocol, or port range is invalid.
pub fn validate_network_rule(rule: &NetworkRule) -> Result<(), ControlError> {
    let cidr = rule.cidr.trim();
    if cidr.is_empty() || cidr.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(ControlError::InvalidSpec(format!(
            "network rule cidr {cidr:?} must be a valid IPv4/IPv6 CIDR"
        )));
    }
    let (ip_str, prefix_opt) = match cidr.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None => (cidr, None),
    };
    let ip: std::net::IpAddr = ip_str.parse().map_err(|_| {
        ControlError::InvalidSpec(format!(
            "network rule cidr {cidr:?} contains invalid IP address {ip_str:?}"
        ))
    })?;
    if let Some(prefix_raw) = prefix_opt {
        let prefix: u8 = prefix_raw.parse().map_err(|_| {
            ControlError::InvalidSpec(format!(
                "network rule cidr {cidr:?} contains invalid prefix length {prefix_raw:?}"
            ))
        })?;
        let max_prefix = match ip {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(ControlError::InvalidSpec(format!(
                "network rule cidr {cidr:?} prefix /{prefix} exceeds /{max_prefix}"
            )));
        }
    }
    if rule.port_start > rule.port_end {
        return Err(ControlError::InvalidSpec(
            "network rule port_start must not exceed port_end".into(),
        ));
    }
    let proto = rule.protocol.trim().to_ascii_lowercase();
    if !matches!(
        proto.as_str(),
        "" | "any" | "all" | "tcp" | "udp" | "icmp" | "icmpv6"
    ) {
        return Err(ControlError::InvalidSpec(format!(
            "unsupported network rule protocol {:?}; use tcp, udp, icmp, icmpv6, or any",
            rule.protocol
        )));
    }
    if matches!(proto.as_str(), "icmp" | "icmpv6") && (rule.port_start != 0 || rule.port_end != 0) {
        return Err(ControlError::InvalidSpec(format!(
            "network rule protocol {proto} does not support port range {}..={}",
            rule.port_start, rule.port_end
        )));
    }
    Ok(())
}

/// Guest network transport mode attached to a Firecracker microVM.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// Air-gapped zero-NIC mode (default): no guest NIC is attached; HTTP/HTTPS
    /// egress routes strictly through `mabox-proxy` over `virtio-vsock`.
    #[default]
    Airgapped,
    /// Built-in TAP + `virtio-net` L3 networking with native `nftables` CIDR/port
    /// firewalling, NAT masquerade, anti-SSRF private-IP blocking, and optional
    /// concurrent L7 `mabox-proxy` secret injection.
    Tap,
}

impl NetworkMode {
    /// Parses a network mode string (`airgapped` or `tap`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] on unrecognized values.
    pub fn parse(raw: &str) -> Result<Self, ControlError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "airgapped" | "none" | "vsock" => Ok(Self::Airgapped),
            "tap" | "virtio-net" | "virtio_net" | "l3" => Ok(Self::Tap),
            other => Err(ControlError::InvalidSpec(format!(
                "invalid network mode {other:?}; use airgapped or tap"
            ))),
        }
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_default_network_mode(mode: &NetworkMode) -> bool {
    matches!(mode, NetworkMode::Airgapped)
}

const fn default_network_ingress() -> NetworkAction {
    NetworkAction::Deny
}

const fn default_network_egress() -> NetworkAction {
    NetworkAction::Allow
}

/// Durable host-side upstream proxy chaining intent stored inside [`NetworkPolicy`].
///
/// Credentials (`username_secret_ref`, `password_secret_ref`,
/// `extra_header_secret_refs`, `client_key_secret_ref`) are stored strictly as
/// secret references (`env://...`, `file://...`, or node secret overrides) and
/// resolved only inside host-side `mabox-proxy` — never injected into guest
/// environments, guest config files, VM checkpoints, or audit logs.
#[derive(Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct UpstreamProxyPolicy {
    /// Upstream proxy endpoint (`http://host:port`, `https://host:port`, or
    /// `socks5h://host:port`). Embedded `user:pass@` userinfo is forbidden.
    pub endpoint: String,
    /// Optional logical route identifier recorded in audit telemetry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_id: Option<String>,
    /// Optional non-secret username template supporting `{sandbox_id}` and
    /// `{session_key}` interpolation (for example `cust-res-session-{session_key}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Optional host secret reference resolving the upstream proxy username template.
    /// When set, takes precedence over `username`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_secret_ref: Option<String>,
    /// Optional host secret reference resolving the upstream proxy password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_secret_ref: Option<String>,
    /// Optional non-secret extra HTTP headers sent only to `http://`/`https://`
    /// upstream proxies (values support `{sandbox_id}` and `{session_key}`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
    /// Optional host secret references for sensitive HTTP headers sent only to
    /// `http://`/`https://` upstream proxies (for example `Proxy-Authorization`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_header_secret_refs: BTreeMap<String, String>,
    /// Optional sticky session key interpolated into `{session_key}`. When omitted,
    /// defaults to the sandbox's ID. Preserved across `pause`/`resume` and
    /// automatically isolated per child on `fork`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_key: Option<String>,
    /// Destination host patterns (`example.com`, `*.internal.corp`, IPs) that
    /// bypass the upstream proxy and dial directly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass_hosts: Vec<String>,
    /// Optional extra root CA PEM bundle for verifying `https://` upstream proxy certs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_ca_pem: Option<String>,
    /// Optional mTLS client certificate chain PEM for `https://` upstream proxies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_pem: Option<String>,
    /// Optional host secret reference resolving the mTLS client private key PEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_secret_ref: Option<String>,
    /// Explicit operator allowlist of private/loopback upstream proxy hosts,
    /// `*.domain` wildcards, IP literals, or CIDRs (`10.0.0.0/8`, `127.0.0.1/32`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_private_upstreams: Vec<String>,
}

impl UpstreamProxyPolicy {
    /// Returns the effective sticky session key for `sandbox_id` (`session_key`
    /// when configured and non-empty, otherwise `sandbox_id`).
    #[must_use]
    pub fn effective_session_key<'a>(&'a self, sandbox_id: &'a str) -> &'a str {
        self.session_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(sandbox_id)
    }

    /// Returns a credential-free `scheme://host:port` string when `endpoint` is valid.
    #[must_use]
    pub fn anonymized_endpoint(&self) -> Option<String> {
        anonymize_upstream_proxy_endpoint(&self.endpoint)
    }
}

impl fmt::Debug for UpstreamProxyPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_endpoint = self
            .anonymized_endpoint()
            .unwrap_or_else(|| "[INVALID_ENDPOINT]".to_owned());
        let header_names: Vec<&str> = self.extra_headers.keys().map(String::as_str).collect();
        let secret_header_names: Vec<&str> = self
            .extra_header_secret_refs
            .keys()
            .map(String::as_str)
            .collect();
        formatter
            .debug_struct("UpstreamProxyPolicy")
            .field("endpoint", &safe_endpoint)
            .field("route_id", &self.route_id)
            .field("has_username", &self.username.is_some())
            .field("username_secret_ref", &self.username_secret_ref)
            .field("password_secret_ref", &self.password_secret_ref)
            .field("extra_header_names", &header_names)
            .field("extra_header_secret_ref_names", &secret_header_names)
            .field(
                "session_key",
                &self.session_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("bypass_hosts", &self.bypass_hosts)
            .field("has_extra_ca_pem", &self.extra_ca_pem.is_some())
            .field("has_client_cert_pem", &self.client_cert_pem.is_some())
            .field("client_key_secret_ref", &self.client_key_secret_ref)
            .field("allowed_private_upstreams", &self.allowed_private_upstreams)
            .finish()
    }
}

/// Derives a deterministic, fork-isolated sticky session key for `child_sandbox`
/// that is guaranteed distinct from `parent_key` and uses only `[A-Za-z0-9_-]`.
#[must_use]
pub fn derive_fork_session_key(
    parent_key: &str,
    child_sandbox: &str,
    child_generation: u64,
) -> String {
    let mut material = Vec::with_capacity(parent_key.len() + child_sandbox.len() + 24);
    material.extend_from_slice(b"mabox-fork-session-v1\0");
    material.extend_from_slice(parent_key.as_bytes());
    material.push(0);
    material.extend_from_slice(child_sandbox.as_bytes());
    material.push(0);
    material.extend_from_slice(&child_generation.to_be_bytes());
    let digest = openssl::sha::sha256(&material);
    let hex_suffix = format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    );

    let sanitized: String = child_sandbox
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    let prefix = if sanitized.is_empty() {
        "fork".to_owned()
    } else {
        sanitized
    };
    let mut candidate = format!("{prefix}-g{child_generation}-{hex_suffix}");
    if candidate == parent_key {
        candidate.push_str("-f");
    }
    candidate
}

/// Parses and returns a credential-free `scheme://host:port` representation of an
/// upstream proxy endpoint, rejecting embedded `user:pass@` credentials, paths, or
/// malformed authorities.
#[must_use]
pub fn anonymize_upstream_proxy_endpoint(raw: &str) -> Option<String> {
    parse_upstream_endpoint_parts(raw)
        .ok()
        .map(|(scheme, host, port)| {
            if host.contains(':') {
                format!("{scheme}://[{host}]:{port}")
            } else {
                format!("{scheme}://{host}:{port}")
            }
        })
}

fn parse_upstream_endpoint_parts(raw: &str) -> Result<(&'static str, String, u16), ControlError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ControlError::InvalidSpec(
            "network.upstream_proxy.endpoint must be non-empty and free of whitespace/control characters"
                .to_owned(),
        ));
    }
    let (scheme, default_port, rest) = if trimmed.len() >= 7
        && trimmed[..7].eq_ignore_ascii_case("http://")
    {
        ("http", 80_u16, &trimmed[7..])
    } else if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        ("https", 443_u16, &trimmed[8..])
    } else if trimmed.len() >= 10 && trimmed[..10].eq_ignore_ascii_case("socks5h://") {
        ("socks5h", 1080_u16, &trimmed[10..])
    } else if trimmed.len() >= 9 && trimmed[..9].eq_ignore_ascii_case("socks5://") {
        ("socks5h", 1080_u16, &trimmed[9..])
    } else {
        return Err(ControlError::InvalidSpec(
            "network.upstream_proxy.endpoint must use http://, https://, socks5h://, or socks5:// scheme"
                .to_owned(),
        ));
    };

    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains('@') {
        return Err(ControlError::InvalidSpec(
            "network.upstream_proxy.endpoint must not embed credentials (user:pass@); use username/password_secret_ref"
                .to_owned(),
        ));
    }
    if authority.is_empty() || authority.contains(['/', '?', '#']) {
        return Err(ControlError::InvalidSpec(
            "network.upstream_proxy.endpoint must contain only host[:port] without path, query, or fragment"
                .to_owned(),
        ));
    }

    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let Some(close) = inner.find(']') else {
            return Err(ControlError::InvalidSpec(
                "network.upstream_proxy.endpoint has unclosed IPv6 bracket".to_owned(),
            ));
        };
        let ipv6: std::net::Ipv6Addr = inner[..close].parse().map_err(|_| {
            ControlError::InvalidSpec(
                "network.upstream_proxy.endpoint has invalid IPv6 address".to_owned(),
            )
        })?;
        let tail = &inner[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p_str) = tail.strip_prefix(':') {
            parse_nonzero_upstream_port(p_str)?
        } else {
            return Err(ControlError::InvalidSpec(
                "network.upstream_proxy.endpoint has invalid IPv6 port suffix".to_owned(),
            ));
        };
        (ipv6.to_string(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(ControlError::InvalidSpec(
                "network.upstream_proxy.endpoint has invalid host:port authority".to_owned(),
            ));
        }
        (h.to_ascii_lowercase(), parse_nonzero_upstream_port(p_str)?)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };

    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(ControlError::InvalidSpec(
            "network.upstream_proxy.endpoint has invalid host".to_owned(),
        ));
    }
    Ok((scheme, host, port))
}

fn parse_nonzero_upstream_port(raw: &str) -> Result<u16, ControlError> {
    let port: u16 = raw.parse().map_err(|_| {
        ControlError::InvalidSpec(format!(
            "network.upstream_proxy.endpoint has invalid port {raw:?}"
        ))
    })?;
    if port == 0 {
        return Err(ControlError::InvalidSpec(
            "network.upstream_proxy.endpoint port must be non-zero".to_owned(),
        ));
    }
    Ok(port)
}

fn has_control_chars(value: &str) -> bool {
    value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
}

fn validate_upstream_header_name(field: &str, name: &str) -> Result<(), ControlError> {
    if name.is_empty()
        || !name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    {
        return Err(ControlError::InvalidSpec(format!(
            "{field} contains invalid HTTP header name {name:?}"
        )));
    }
    if name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
    {
        return Err(ControlError::InvalidSpec(format!(
            "{field} may not override HTTP framing header {name:?}"
        )));
    }
    Ok(())
}

/// Validates an [`UpstreamProxyPolicy`] before persisting or dispatching it.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] on malformed endpoints, embedded
/// credentials, invalid headers/secret refs, or unpaired mTLS credentials.
pub fn validate_upstream_proxy_policy(upstream: &UpstreamProxyPolicy) -> Result<(), ControlError> {
    let _ = parse_upstream_endpoint_parts(&upstream.endpoint)?;

    if let Some(route_id) = &upstream.route_id
        && (route_id.trim().is_empty() || route_id.len() > 128 || has_control_chars(route_id))
    {
        return Err(ControlError::InvalidSpec(
            "network.upstream_proxy.route_id must be 1..=128 bytes without control characters"
                .to_owned(),
        ));
    }
    if let Some(username) = &upstream.username
        && has_control_chars(username)
    {
        return Err(ControlError::InvalidSpec(
            "network.upstream_proxy.username contains forbidden control characters".to_owned(),
        ));
    }
    if let Some(session_key) = &upstream.session_key
        && (session_key.trim().is_empty()
            || session_key.len() > 128
            || has_control_chars(session_key))
    {
        return Err(ControlError::InvalidSpec(
            "network.upstream_proxy.session_key must be 1..=128 bytes without control characters"
                .to_owned(),
        ));
    }
    for (field, opt_ref) in [
        ("username_secret_ref", &upstream.username_secret_ref),
        ("password_secret_ref", &upstream.password_secret_ref),
        ("client_key_secret_ref", &upstream.client_key_secret_ref),
    ] {
        if let Some(secret_ref) = opt_ref
            && (secret_ref.trim().is_empty() || has_control_chars(secret_ref))
        {
            return Err(ControlError::InvalidSpec(format!(
                "network.upstream_proxy.{field} must be non-empty and free of control characters"
            )));
        }
    }
    for (name, value) in &upstream.extra_headers {
        validate_upstream_header_name("network.upstream_proxy.extra_headers", name)?;
        if has_control_chars(value) {
            return Err(ControlError::InvalidSpec(format!(
                "network.upstream_proxy.extra_headers[{name:?}] contains forbidden control characters"
            )));
        }
    }
    for (name, secret_ref) in &upstream.extra_header_secret_refs {
        validate_upstream_header_name("network.upstream_proxy.extra_header_secret_refs", name)?;
        if secret_ref.trim().is_empty() || has_control_chars(secret_ref) {
            return Err(ControlError::InvalidSpec(format!(
                "network.upstream_proxy.extra_header_secret_refs[{name:?}] must be non-empty"
            )));
        }
    }
    for host in &upstream.bypass_hosts {
        validate_host_pattern("network.upstream_proxy.bypass_hosts", host)?;
    }
    if upstream.client_cert_pem.is_some() != upstream.client_key_secret_ref.is_some() {
        return Err(ControlError::InvalidSpec(
            "network.upstream_proxy.client_cert_pem and client_key_secret_ref must both be set for mTLS"
                .to_owned(),
        ));
    }
    for entry in &upstream.allowed_private_upstreams {
        if entry.trim().is_empty()
            || entry
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(ControlError::InvalidSpec(format!(
                "network.upstream_proxy.allowed_private_upstreams contains invalid entry {entry:?}"
            )));
        }
    }
    Ok(())
}

/// Validates a complete [`NetworkPolicy`] (L3 rules, host allowlist/blocklist,
/// and optional host-side upstream proxy config).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when any field is invalid.
pub fn validate_network_policy(network: &NetworkPolicy) -> Result<(), ControlError> {
    for rule in &network.rules {
        validate_network_rule(rule)?;
    }
    for host in &network.allowed_hosts {
        validate_host_pattern("network.allowed_hosts", host)?;
    }
    for host in &network.blocked_hosts {
        validate_host_pattern("network.blocked_hosts", host)?;
    }
    if let Some(upstream) = &network.upstream_proxy {
        validate_upstream_proxy_policy(upstream)?;
    }
    if let Some(net_id) = &network.private_network_id {
        validate_private_network_id(net_id)?;
    }
    if let Some(dns_name) = &network.private_dns_name {
        validate_private_dns_label(dns_name)?;
        if network.private_network_id.is_none() {
            return Err(ControlError::InvalidSpec(
                "network.private_dns_name requires network.private_network_id to be set".into(),
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    #[serde(default = "default_network_ingress")]
    pub default_ingress: NetworkAction,
    #[serde(default = "default_network_egress")]
    pub default_egress: NetworkAction,
    #[serde(default)]
    pub rules: Vec<NetworkRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private_ips: bool,
    #[serde(default, skip_serializing_if = "is_default_network_mode")]
    pub mode: NetworkMode,
    /// Optional tenant-scoped East-West private mesh network ID (`#87`).
    /// When `None` (default), the sandbox remains completely detached from all
    /// private mesh networks (fail-closed air-gapped posture).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_network_id: Option<String>,
    /// Optional internal DNS label within `private_network_id` (defaults to the
    /// sandbox's DNS-safe name, e.g. `db` -> `db.<network>.internal` & `db.internal`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_dns_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_proxy: Option<UpstreamProxyPolicy>,
}

impl NetworkPolicy {
    /// Returns `true` when this policy requests a guest `virtio-net`/TAP
    /// interface (either explicitly via `mode = NetworkMode::Tap` or implicitly
    /// by specifying L3 CIDR [`NetworkRule`]s).
    #[must_use]
    pub fn uses_tap_networking(&self) -> bool {
        self.mode == NetworkMode::Tap || !self.rules.is_empty()
    }

    /// Returns `true` when this sandbox opts into a tenant-scoped private mesh network.
    #[must_use]
    pub const fn has_private_network(&self) -> bool {
        self.private_network_id.is_some()
    }
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            default_ingress: NetworkAction::Deny,
            default_egress: NetworkAction::Allow,
            rules: Vec::new(),
            allowed_hosts: Vec::new(),
            blocked_hosts: Vec::new(),
            allow_private_ips: false,
            mode: NetworkMode::Airgapped,
            private_network_id: None,
            private_dns_name: None,
            upstream_proxy: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NetworkAction {
    Allow,
    Deny,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkRule {
    pub direction: NetworkDirection,
    pub action: NetworkAction,
    pub cidr: String,
    pub port_start: u16,
    pub port_end: u16,
    pub protocol: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NetworkDirection {
    Ingress,
    Egress,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VaultRef {
    pub name: String,
    pub secret_ref: String,
    pub mount_path: String,
    pub read_only: bool,
}

/// Backing storage type for a sandbox mount.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountKind {
    #[default]
    HostPath,
    Memory,
    Shadow,
    /// Raw ext4 block disk image attached as an extra `virtio-blk` device
    /// (`/dev/vdb`) for O(1) `CoW` cloning and native Linux block I/O.
    Block,
    /// Host-managed cloud object storage mount (S3 / Aliyun OSS / R2 / GCS / `MinIO`;
    /// ADR-015). Credentials stay strictly on the host; in-place random writes are
    /// forbidden (`-EOPNOTSUPP`).
    ObjectStore,
    /// Host-managed OCI image or artifact mount backed by `mabox-oci` + CAS
    /// (default read-only or optional `ephemeral_cow`; ADR-015).
    OciImage,
    /// Host-managed virtual filesystem plugin mount (ADR-015).
    VirtualFs,
    /// First-class persistent volume managed by `/v1/volumes` (Issue #191;
    /// pluggable `BlockUblk` via `mabox-wal`/`mabox-ublk` or `SharedPosix`).
    Volume,
}

/// Write semantics enforced for a sandbox mount.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountWriteMode {
    #[default]
    ReadWrite,
    ReadOnly,
    Ephemeral,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MountSpec {
    pub name: String,
    #[serde(default)]
    pub source: String,
    pub mount_path: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub kind: MountKind,
    #[serde(default)]
    pub write_mode: MountWriteMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hide_paths: Vec<String>,
    /// Configuration for `MountKind::ObjectStore` (ADR-015).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_store: Option<ObjectStoreMountConfig>,
    /// Configuration for `MountKind::OciImage` (ADR-015).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_image: Option<OciImageMountConfig>,
    /// Configuration for `MountKind::VirtualFs` (ADR-015).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_fs: Option<VirtualFsMountConfig>,
    /// Configuration for `MountKind::Volume` (Issue #191).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<VolumeMountConfig>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_working_set_u64(value: &u64) -> bool {
    *value == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_working_set_u32(value: &u32) -> bool {
    *value == 0
}

/// Lightweight summary reference to pre-recorded working-set prefetch blobs
/// attached to a Golden Snapshot's checkpoint manifest (Issue #92).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkingSetRef {
    /// Content-addressed SHA-256 digest of the contiguous packed memory
    /// working-set CAS blob, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_blob_digest: Option<String>,
    /// Encoded wire size in bytes of the packed memory working-set blob.
    #[serde(default, skip_serializing_if = "is_zero_working_set_u64")]
    pub memory_blob_bytes: u64,
    /// Number of hot memory chunks captured in the working-set profile.
    #[serde(default, skip_serializing_if = "is_zero_working_set_u32")]
    pub memory_hot_chunks: u32,
    /// Content-addressed SHA-256 digest of the contiguous packed rootfs
    /// working-set CAS blob, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_blob_digest: Option<String>,
    /// Encoded wire size in bytes of the packed rootfs working-set blob.
    #[serde(default, skip_serializing_if = "is_zero_working_set_u64")]
    pub rootfs_blob_bytes: u64,
    /// Number of hot rootfs chunks captured in the working-set profile.
    #[serde(default, skip_serializing_if = "is_zero_working_set_u32")]
    pub rootfs_hot_chunks: u32,
}

impl WorkingSetRef {
    /// Returns `true` when neither memory nor rootfs working-set metadata is present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.memory_blob_digest.is_none()
            && self.memory_hot_chunks == 0
            && self.rootfs_blob_digest.is_none()
            && self.rootfs_hot_chunks == 0
    }
}

/// Checkpoint reference identifying a pre-warmed Golden Snapshot template
/// stored in the node/remote CAS for sub-50ms clone launches.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GoldenSnapshotRef {
    pub source_sandbox: String,
    pub checkpoint_id: String,
    /// Optional summary reference to pre-recorded working-set prefetch blobs
    /// stored alongside this Golden Snapshot's checkpoint manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_set: Option<WorkingSetRef>,
}

impl GoldenSnapshotRef {
    /// Creates a [`GoldenSnapshotRef`] with no working-set summary attached.
    #[must_use]
    pub fn new(source_sandbox: impl Into<String>, checkpoint_id: impl Into<String>) -> Self {
        Self {
            source_sandbox: source_sandbox.into(),
            checkpoint_id: checkpoint_id.into(),
            working_set: None,
        }
    }
}

const fn default_profile_vcpu() -> u8 {
    1
}

const fn default_profile_memory_mib() -> u32 {
    256
}

const fn default_profile_true() -> bool {
    true
}

/// Firecracker `virtio-blk` host I/O engine selected by a [`RuntimeProfile`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileDriveIoEngine {
    /// Synchronous blocking `pread`/`pwrite` backend (universal compatibility).
    Sync,
    /// Asynchronous Linux `io_uring` backend (higher 4K random IOPS for CI/build
    /// workloads; falls back cleanly to `sync` when the host disables `io_uring`).
    Async,
}

/// Firecracker `virtio-blk` host cache flushing policy for ephemeral rootfs and
/// ephemeral `CoW` cache drives selected by a [`RuntimeProfile`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileDriveCacheType {
    /// Honors guest flush barriers via host `fsync` (safe default).
    Writeback,
    /// Skips host `fsync` on disposable rootfs/CoW scratch drives for peak CI throughput.
    Unsafe,
}

/// Firecracker guest memory backing page size selected by a [`RuntimeProfile`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileHugePages {
    /// Standard 4 KiB pages (supports 4 KiB UFFD lazy restore and ballooning).
    None,
    /// 2 MiB `hugetlbfs` pages (reduces EPT TLB misses during compilation;
    /// incompatible with 4 KiB UFFD and `virtio-balloon`).
    #[serde(rename = "2m")]
    Size2M,
}

/// Workload-aware microVM trimming profile describing kernel/rootfs artifacts,
/// optional Golden Snapshot template, VMM feature flags, resource guardrails,
/// and required guest kernel capabilities for contract verification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct RuntimeProfile {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Optional allowlisted rootfs path for this profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_ref: Option<String>,
    /// Optional allowlisted guest kernel (`vmlinux`) path on the worker node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_ref: Option<String>,
    /// Optional pre-warmed Golden Snapshot checkpoint to clone on `launch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_snapshot: Option<GoldenSnapshotRef>,
    /// Optional trimmed kernel boot arguments for this workload class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_args: Option<String>,
    #[serde(default = "default_profile_vcpu")]
    pub default_vcpu_count: u8,
    /// Optional default burstable guest vCPU ceiling inherited by sandboxes using
    /// this profile when the caller omits `policy.cpu_burst_vcpus`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_cpu_burst_vcpus: Option<u8>,
    #[serde(default = "default_profile_memory_mib")]
    pub default_memory_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_vcpu_count: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_disk_size_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_disk_size_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_hard_ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_autopause_idle_ttl_ms: Option<u64>,
    /// Defaults sandboxes using this profile to ephemeral/local-only mode
    /// (zero remote checkpoint PUTs, autoscaler rebalance/defrag opt-out,
    /// fast `DestroyOnShutdown`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub default_ephemeral: bool,
    /// Enables KVM dirty-page logging for incremental Diff snapshots.
    #[serde(default = "default_profile_true")]
    pub track_dirty_pages: bool,
    /// Evicts Firecracker process & local ephemeral files after durable pause.
    #[serde(default = "default_profile_true")]
    pub evict_on_pause: bool,
    /// Prefers `userfaultfd` lazy-memory restore when the worker supports it.
    #[serde(default = "default_profile_true")]
    pub prefer_uffd: bool,
    /// Optional virtio-balloon target in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balloon_mib: Option<u32>,
    /// Optional default egress action applied when caller leaves default policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_network_egress: Option<NetworkAction>,
    /// Optional Firecracker guest SMT toggle (`None` defaults to `false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smt: Option<bool>,
    /// Optional Firecracker `virtio-blk` host I/O engine (`sync` or `async` / `io_uring`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_io_engine: Option<ProfileDriveIoEngine>,
    /// Optional Firecracker `virtio-blk` cache mode for ephemeral rootfs & `CoW` cache drives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_cache_type: Option<ProfileDriveCacheType>,
    /// Optional Firecracker guest memory backing page size (`none` or `2m`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub huge_pages: Option<ProfileHugePages>,
    /// Optional per-drive disk bandwidth cap in MiB/s (noisy-neighbor `NVMe` guardrail).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_bandwidth_mib_s: Option<u32>,
    /// Optional per-drive disk IOPS cap (noisy-neighbor `NVMe` guardrail).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_iops_limit: Option<u32>,
    /// Optional host physical-core CPU pinning (`tpc=1`). When `true`, each
    /// guest vCPU is pinned to a distinct physical host CPU core (eliminating
    /// `SMT` sibling contention) and guest `smt` is forced to `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_physical_cores: Option<bool>,
    /// Required guest kernel/runtime capabilities verified by profile probes.
    #[serde(default)]
    pub required_capabilities: Vec<String>,
}

impl RuntimeProfile {
    /// Validates every field of a runtime profile definition.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when any field violates safety or
    /// path invariants.
    #[allow(clippy::too_many_lines)]
    pub fn validate(&self) -> Result<(), ControlError> {
        validate_profile_name(&self.name)?;
        if self.default_vcpu_count == 0 {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} default_vcpu_count must be > 0",
                self.name
            )));
        }
        if self.default_memory_mib == 0 {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} default_memory_mib must be > 0",
                self.name
            )));
        }
        if let Some(max_vcpu) = self.max_vcpu_count
            && (max_vcpu == 0 || max_vcpu < self.default_vcpu_count)
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} max_vcpu_count must be >= default_vcpu_count",
                self.name
            )));
        }
        if let Some(burst) = self.default_cpu_burst_vcpus {
            if burst == 0 || burst > mabox_core::fsm::node::MAX_BURST_VCPUS {
                return Err(ControlError::InvalidSpec(format!(
                    "profile {} default_cpu_burst_vcpus {burst} must be within 1..={}",
                    self.name,
                    mabox_core::fsm::node::MAX_BURST_VCPUS
                )));
            }
            if burst < self.default_vcpu_count {
                return Err(ControlError::InvalidSpec(format!(
                    "profile {} default_cpu_burst_vcpus {burst} must be >= default_vcpu_count {}",
                    self.name, self.default_vcpu_count
                )));
            }
            if let Some(max_vcpu) = self.max_vcpu_count
                && burst > max_vcpu
            {
                return Err(ControlError::InvalidSpec(format!(
                    "profile {} default_cpu_burst_vcpus {burst} exceeds max_vcpu_count {max_vcpu}",
                    self.name
                )));
            }
        }
        if let Some(max_mem) = self.max_memory_mib
            && (max_mem == 0 || max_mem < self.default_memory_mib)
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} max_memory_mib must be >= default_memory_mib",
                self.name
            )));
        }
        if let Some(default_disk) = self.default_disk_size_mib {
            validate_disk_size_mib(default_disk)?;
        }
        if let Some(max_disk) = self.max_disk_size_mib {
            validate_disk_size_mib(max_disk)?;
            if let Some(default_disk) = self.default_disk_size_mib
                && max_disk < default_disk
            {
                return Err(ControlError::InvalidSpec(format!(
                    "profile {} max_disk_size_mib must be >= default_disk_size_mib",
                    self.name
                )));
            }
        }
        if let Some(rootfs) = &self.rootfs_ref
            && !is_safe_absolute_artifact_path(rootfs)
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} rootfs_ref must be a clean absolute path: {rootfs:?}",
                self.name
            )));
        }
        if let Some(kernel) = &self.kernel_ref
            && !is_safe_absolute_artifact_path(kernel)
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} kernel_ref must be a clean absolute path: {kernel:?}",
                self.name
            )));
        }
        if let Some(golden) = &self.golden_snapshot
            && (golden.source_sandbox.trim().is_empty()
                || golden.checkpoint_id.trim().is_empty()
                || golden.source_sandbox.contains('/')
                || golden.source_sandbox.contains("..")
                || golden.checkpoint_id.contains('/')
                || golden.checkpoint_id.contains(".."))
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} has invalid golden_snapshot reference",
                self.name
            )));
        }
        if let Some(ttl) = self.default_hard_ttl_ms
            && ttl == 0
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} default_hard_ttl_ms must be > 0",
                self.name
            )));
        }
        if let Some(idle) = self.default_autopause_idle_ttl_ms
            && idle == 0
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} default_autopause_idle_ttl_ms must be > 0",
                self.name
            )));
        }
        self.validate_vmm_tuning()
    }

    fn validate_vmm_tuning(&self) -> Result<(), ControlError> {
        if let Some(bw) = self.disk_bandwidth_mib_s
            && bw == 0
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} disk_bandwidth_mib_s must be > 0",
                self.name
            )));
        }
        if let Some(iops) = self.disk_iops_limit
            && iops == 0
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} disk_iops_limit must be > 0",
                self.name
            )));
        }
        if self.smt == Some(true)
            && self.default_vcpu_count > 1
            && !self.default_vcpu_count.is_multiple_of(2)
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} with smt=true requires default_vcpu_count to be 1 or even (got {})",
                self.name, self.default_vcpu_count
            )));
        }
        if self.huge_pages == Some(ProfileHugePages::Size2M) && self.balloon_mib.is_some() {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} cannot combine huge_pages=2m with virtio-balloon",
                self.name
            )));
        }
        if self.pin_physical_cores == Some(true) && self.smt == Some(true) {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} cannot combine pin_physical_cores=true with smt=true",
                self.name
            )));
        }
        Ok(())
    }
}

fn is_safe_absolute_artifact_path(path: &str) -> bool {
    !path.is_empty()
        && path.starts_with('/')
        && !path.chars().any(char::is_control)
        && !path.split('/').any(|part| part == "..")
}

/// Immutable, lock-free catalog of workload trimming profiles shared by the
/// control server (admission + guardrails + `/v1/profiles`) and node agent
/// (kernel/rootfs/VMM/Golden-Snapshot execution).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileCatalog {
    profiles: BTreeMap<String, RuntimeProfile>,
}

impl Default for ProfileCatalog {
    fn default() -> Self {
        Self::builtin()
    }
}

impl ProfileCatalog {
    /// Returns the 7 built-in workload trimming presets (`default`,
    /// `micro-tool`, `coding-agent`, `browser-agent`, `data-sandbox`,
    /// `ci-runner`, `rl`).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn builtin() -> Self {
        let presets = [
            RuntimeProfile {
                name: "default".to_owned(),
                description: "Balanced general-purpose microVM with incremental snapshots, pause eviction, and UFFD lazy restore.".to_owned(),
                rootfs_ref: None,
                kernel_ref: None,
                golden_snapshot: None,
                boot_args: None,
                default_vcpu_count: 1,
                default_cpu_burst_vcpus: None,
                default_memory_mib: 256,
                max_vcpu_count: None,
                max_memory_mib: None,
                default_disk_size_mib: None,
                max_disk_size_mib: None,
                default_hard_ttl_ms: None,
                default_autopause_idle_ttl_ms: None,
                default_ephemeral: false,
                track_dirty_pages: true,
                evict_on_pause: true,
                prefer_uffd: true,
                balloon_mib: None,
                default_network_egress: None,
                smt: None,
                drive_io_engine: None,
                rootfs_cache_type: None,
                huge_pages: None,
                disk_bandwidth_mib_s: None,
                disk_iops_limit: None,
                pin_physical_cores: None,
                required_capabilities: vec![
                    "vsock".to_owned(),
                    "urandom".to_owned(),
                    "fsync".to_owned(),
                    "posix_signals".to_owned(),
                ],
            },
            RuntimeProfile {
                name: "micro-tool".to_owned(),
                description: "Ultra-fast ephemeral tool/code execution profile: dirty-page tracking disabled, tight 5-minute hard TTL, network egress denied by default.".to_owned(),
                rootfs_ref: None,
                kernel_ref: None,
                golden_snapshot: None,
                boot_args: None,
                default_vcpu_count: 1,
                default_cpu_burst_vcpus: None,
                default_memory_mib: 256,
                max_vcpu_count: Some(2),
                max_memory_mib: Some(512),
                default_disk_size_mib: None,
                max_disk_size_mib: Some(2048),
                default_hard_ttl_ms: Some(300_000),
                default_autopause_idle_ttl_ms: None,
                default_ephemeral: false,
                track_dirty_pages: false,
                evict_on_pause: true,
                prefer_uffd: true,
                balloon_mib: None,
                default_network_egress: Some(NetworkAction::Deny),
                smt: None,
                drive_io_engine: None,
                rootfs_cache_type: None,
                huge_pages: None,
                disk_bandwidth_mib_s: None,
                disk_iops_limit: None,
                pin_physical_cores: None,
                required_capabilities: vec![
                    "vsock".to_owned(),
                    "urandom".to_owned(),
                    "posix_signals".to_owned(),
                ],
            },
            RuntimeProfile {
                name: "coding-agent".to_owned(),
                description: "Long-lived coding/SWE agent profile: incremental Diff snapshots, pause eviction, UFFD lazy restore, virtio-balloon memory reclamation, and opt-in idle autopause.".to_owned(),
                rootfs_ref: None,
                kernel_ref: None,
                golden_snapshot: None,
                boot_args: None,
                default_vcpu_count: 2,
                default_cpu_burst_vcpus: None,
                default_memory_mib: 2048,
                max_vcpu_count: Some(8),
                max_memory_mib: Some(16_384),
                default_disk_size_mib: None,
                max_disk_size_mib: Some(65_536),
                default_hard_ttl_ms: None,
                default_autopause_idle_ttl_ms: None,
                default_ephemeral: false,
                track_dirty_pages: true,
                evict_on_pause: true,
                prefer_uffd: true,
                balloon_mib: Some(512),
                default_network_egress: None,
                smt: None,
                drive_io_engine: None,
                rootfs_cache_type: None,
                huge_pages: None,
                disk_bandwidth_mib_s: None,
                disk_iops_limit: None,
                pin_physical_cores: None,
                required_capabilities: vec![
                    "vsock".to_owned(),
                    "urandom".to_owned(),
                    "fsync".to_owned(),
                    "posix_signals".to_owned(),
                    "mmap".to_owned(),
                    "inotify".to_owned(),
                    "loopback_tcp".to_owned(),
                ],
            },
            RuntimeProfile {
                name: "browser-agent".to_owned(),
                description: "Headless browser/automation profile: UFFD lazy restore, pause eviction, virtio-balloon with free-page reporting, and opt-in idle autopause.".to_owned(),
                rootfs_ref: None,
                kernel_ref: None,
                golden_snapshot: None,
                boot_args: None,
                default_vcpu_count: 2,
                default_cpu_burst_vcpus: None,
                default_memory_mib: 2048,
                max_vcpu_count: Some(4),
                max_memory_mib: Some(8192),
                default_disk_size_mib: None,
                max_disk_size_mib: Some(32_768),
                default_hard_ttl_ms: None,
                default_autopause_idle_ttl_ms: None,
                default_ephemeral: false,
                track_dirty_pages: true,
                evict_on_pause: true,
                prefer_uffd: true,
                balloon_mib: Some(512),
                default_network_egress: None,
                smt: None,
                drive_io_engine: None,
                rootfs_cache_type: None,
                huge_pages: None,
                disk_bandwidth_mib_s: None,
                disk_iops_limit: None,
                pin_physical_cores: None,
                required_capabilities: vec![
                    "vsock".to_owned(),
                    "urandom".to_owned(),
                    "fsync".to_owned(),
                    "posix_signals".to_owned(),
                    "mmap".to_owned(),
                    "shm".to_owned(),
                ],
            },
            RuntimeProfile {
                name: "data-sandbox".to_owned(),
                description: "High-memory batch analytics profile: higher vCPU/RAM ceilings, dirty-page tracking disabled to avoid bulk write-page overhead, and opt-in idle autopause.".to_owned(),
                rootfs_ref: None,
                kernel_ref: None,
                golden_snapshot: None,
                boot_args: None,
                default_vcpu_count: 4,
                default_cpu_burst_vcpus: None,
                default_memory_mib: 4096,
                max_vcpu_count: Some(16),
                max_memory_mib: Some(32_768),
                default_disk_size_mib: None,
                max_disk_size_mib: Some(131_072),
                default_hard_ttl_ms: None,
                default_autopause_idle_ttl_ms: None,
                default_ephemeral: false,
                track_dirty_pages: false,
                evict_on_pause: true,
                prefer_uffd: true,
                balloon_mib: None,
                default_network_egress: None,
                smt: None,
                drive_io_engine: None,
                rootfs_cache_type: None,
                huge_pages: None,
                disk_bandwidth_mib_s: None,
                disk_iops_limit: None,
                pin_physical_cores: None,
                required_capabilities: vec![
                    "vsock".to_owned(),
                    "urandom".to_owned(),
                    "fsync".to_owned(),
                    "posix_signals".to_owned(),
                    "mmap".to_owned(),
                ],
            },
            RuntimeProfile {
                name: "ci-runner".to_owned(),
                description: "High-throughput ephemeral CI runner profile: async io_uring block I/O, unsafe cache for disposable rootfs/CoW cache drives, dirty-page tracking disabled, no idle autopause, 6-hour job TTL, up to 32 vCPU / 64 GiB RAM / 256 GiB disk.".to_owned(),
                rootfs_ref: None,
                kernel_ref: None,
                golden_snapshot: None,
                boot_args: None,
                default_vcpu_count: 4,
                default_cpu_burst_vcpus: None,
                default_memory_mib: 8192,
                max_vcpu_count: Some(32),
                max_memory_mib: Some(65_536),
                default_disk_size_mib: None,
                max_disk_size_mib: Some(262_144),
                default_hard_ttl_ms: Some(21_600_000),
                default_autopause_idle_ttl_ms: None,
                default_ephemeral: false,
                track_dirty_pages: false,
                evict_on_pause: true,
                prefer_uffd: true,
                balloon_mib: None,
                default_network_egress: None,
                smt: None,
                drive_io_engine: Some(ProfileDriveIoEngine::Async),
                rootfs_cache_type: Some(ProfileDriveCacheType::Unsafe),
                huge_pages: None,
                disk_bandwidth_mib_s: None,
                disk_iops_limit: None,
                pin_physical_cores: None,
                required_capabilities: vec![
                    "vsock".to_owned(),
                    "urandom".to_owned(),
                    "fsync".to_owned(),
                    "posix_signals".to_owned(),
                    "mmap".to_owned(),
                    "inotify".to_owned(),
                    "loopback_tcp".to_owned(),
                    "shm".to_owned(),
                ],
            },
            RuntimeProfile {
                name: "rl".to_owned(),
                description: "Short-lived RL rollout and MCTS/GRPO branching profile: ephemeral local-only checkpoints (zero remote PUTs), autopause disabled, dirty-page tracking enabled for fast incremental branching, fast destroy on shutdown, async io_uring with unsafe rootfs cache.".to_owned(),
                rootfs_ref: None,
                kernel_ref: None,
                golden_snapshot: None,
                boot_args: None,
                default_vcpu_count: 2,
                default_cpu_burst_vcpus: None,
                default_memory_mib: 1024,
                max_vcpu_count: Some(16),
                max_memory_mib: Some(32_768),
                default_disk_size_mib: None,
                max_disk_size_mib: Some(65_536),
                default_hard_ttl_ms: Some(1_800_000),
                default_autopause_idle_ttl_ms: None,
                default_ephemeral: true,
                track_dirty_pages: true,
                evict_on_pause: true,
                prefer_uffd: true,
                balloon_mib: None,
                default_network_egress: None,
                smt: None,
                drive_io_engine: Some(ProfileDriveIoEngine::Async),
                rootfs_cache_type: Some(ProfileDriveCacheType::Unsafe),
                huge_pages: None,
                disk_bandwidth_mib_s: None,
                disk_iops_limit: None,
                pin_physical_cores: None,
                required_capabilities: vec![
                    "vsock".to_owned(),
                    "urandom".to_owned(),
                    "fsync".to_owned(),
                    "posix_signals".to_owned(),
                    "mmap".to_owned(),
                ],
            },
        ];
        let mut profiles = BTreeMap::new();
        for profile in presets {
            profiles.insert(profile.name.clone(), profile);
        }
        Self { profiles }
    }

    /// Parses a JSON array of [`RuntimeProfile`] entries and overlays them on
    /// top of [`ProfileCatalog::builtin`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when JSON parsing or profile
    /// validation fails.
    pub fn from_json_overlay(json: &str) -> Result<Self, ControlError> {
        let trimmed = json.trim();
        if trimmed.is_empty() {
            return Ok(Self::builtin());
        }
        let overrides: Vec<RuntimeProfile> = serde_json::from_str(trimmed).map_err(|error| {
            ControlError::InvalidSpec(format!("invalid MABOX_PROFILES_JSON: {error}"))
        })?;
        let mut catalog = Self::builtin();
        for profile in overrides {
            profile.validate()?;
            catalog.profiles.insert(profile.name.clone(), profile);
        }
        Ok(catalog)
    }

    /// Loads the catalog from `MABOX_PROFILES_JSON` if set, otherwise returns
    /// [`ProfileCatalog::builtin`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when `MABOX_PROFILES_JSON` is
    /// malformed or contains an invalid profile.
    pub fn from_env() -> Result<Self, ControlError> {
        match std::env::var("MABOX_PROFILES_JSON") {
            Ok(raw) if !raw.trim().is_empty() => Self::from_json_overlay(&raw),
            _ => Ok(Self::builtin()),
        }
    }

    /// Looks up one profile by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&RuntimeProfile> {
        self.profiles.get(name)
    }

    /// Inserts or replaces one validated profile in the catalog.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when validation fails.
    pub fn upsert(&mut self, profile: RuntimeProfile) -> Result<(), ControlError> {
        profile.validate()?;
        self.profiles.insert(profile.name.clone(), profile);
        Ok(())
    }

    /// Returns all active profiles sorted by name.
    #[must_use]
    pub fn list(&self) -> Vec<&RuntimeProfile> {
        self.profiles.values().collect()
    }

    /// Finds a Golden-Snapshot-backed profile whose baked `(vcpu_count, memory_mib)`
    /// shape matches `(vcpu_count, memory_mib)` and whose optional `rootfs_ref`
    /// matches `image_ref` when set.
    ///
    /// Prefers `"default"`, then `"ci-runner"`, then lexicographical profile order
    /// so multi-shape Golden Snapshot deployments (e.g. `2C/2G` + `8C/16G`)
    /// auto-promote matching shapes without requiring callers to name a profile.
    #[must_use]
    pub fn find_golden_for_shape(
        &self,
        vcpu_count: u8,
        memory_mib: u32,
        image_ref: Option<&str>,
    ) -> Option<&RuntimeProfile> {
        let matches = |profile: &RuntimeProfile| -> bool {
            let effective_vcpus = profile
                .default_cpu_burst_vcpus
                .map_or(profile.default_vcpu_count, |burst| {
                    burst.max(profile.default_vcpu_count)
                });
            profile.golden_snapshot.is_some()
                && effective_vcpus == vcpu_count
                && profile.default_memory_mib == memory_mib
                && profile
                    .rootfs_ref
                    .as_deref()
                    .is_none_or(|rootfs| image_ref.is_none_or(|img| img == rootfs))
        };
        for preferred in ["default", "ci-runner"] {
            if let Some(profile) = self.profiles.get(preferred)
                && matches(profile)
            {
                return Some(profile);
            }
        }
        self.profiles.values().find(|profile| matches(profile))
    }
}

/// One command request sent from a control plane to a node agent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeApplyRequest {
    pub command: NodeCommand,
    pub spec: NodeSpec,
    /// Healthy same-pool peer artifact server base URLs (`http(s)://host:port`)
    /// holding required `cp:` / `cas:` artifacts for peer-assisted cold start,
    /// restore, or fork (`Local NVMe -> Peer -> Remote`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_hints: Vec<String>,
    /// When `true` on a `Snapshot` / `Pause` command (e.g., peer migration),
    /// the worker commits a `LocalOnly` checkpoint onto local `NVMe` with zero
    /// remote object-store writes and holds a bounded-TTL local migration pin.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_only_checkpoint: bool,
    /// When `true` on a `Restore` command (e.g., draining/preempting source
    /// node), the target worker eagerly materializes all checkpoint blobs
    /// locally before reporting `Running` so the departing source can safely exit.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub eager_peer_handoff: bool,
}

/// Transport-neutral node wire message.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum NodeWireMessage {
    Apply(NodeApplyRequest),
    Event(NodeEvent),
    Error { message: String },
}

/// Maximum encoded node message accepted by the framed transport.
pub const MAX_NODE_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Version of the native node wire envelope.
pub const NODE_WIRE_VERSION: u16 = 1;

#[derive(Serialize, Deserialize)]
struct NodeWireEnvelope {
    version: u16,
    message: NodeWireMessage,
}

/// Errors raised by the length-delimited node wire framing.
#[derive(Debug)]
pub enum NodeWireError {
    Io(io::Error),
    Serialization(serde_json::Error),
    FrameTooLarge(usize),
    TruncatedFrame,
    UnsupportedVersion(u16),
}

impl fmt::Display for NodeWireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "node wire I/O failed: {error}"),
            Self::Serialization(error) => {
                write!(formatter, "node wire serialization failed: {error}")
            }
            Self::FrameTooLarge(size) => write!(formatter, "node wire frame is too large: {size}"),
            Self::TruncatedFrame => formatter.write_str("node wire frame is truncated"),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported node wire version: {version}")
            }
        }
    }
}

impl std::error::Error for NodeWireError {}

/// Writes one big-endian length-delimited node message.
///
/// # Errors
///
/// Returns [`NodeWireError`] when encoding or writing the frame fails.
pub fn write_node_frame<W: Write>(
    writer: &mut W,
    message: &NodeWireMessage,
) -> Result<(), NodeWireError> {
    let payload = serde_json::to_vec(&NodeWireEnvelope {
        version: NODE_WIRE_VERSION,
        message: message.clone(),
    })
    .map_err(NodeWireError::Serialization)?;
    if payload.len() > MAX_NODE_FRAME_BYTES {
        return Err(NodeWireError::FrameTooLarge(payload.len()));
    }
    let length =
        u32::try_from(payload.len()).map_err(|_| NodeWireError::FrameTooLarge(payload.len()))?;
    writer
        .write_all(&length.to_be_bytes())
        .map_err(NodeWireError::Io)?;
    writer.write_all(&payload).map_err(NodeWireError::Io)
}

/// Reads one big-endian length-delimited node message.
///
/// `Ok(None)` means clean EOF before another frame begins.
///
/// # Errors
///
/// Returns [`NodeWireError`] when the frame is malformed or cannot be read.
pub fn read_node_frame<R: Read>(reader: &mut R) -> Result<Option<NodeWireMessage>, NodeWireError> {
    let mut length_bytes = [0_u8; 4];
    match reader
        .read(&mut length_bytes[..1])
        .map_err(NodeWireError::Io)?
    {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!(),
    }
    reader.read_exact(&mut length_bytes[1..]).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            NodeWireError::TruncatedFrame
        } else {
            NodeWireError::Io(error)
        }
    })?;
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length > MAX_NODE_FRAME_BYTES {
        return Err(NodeWireError::FrameTooLarge(length));
    }
    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            NodeWireError::TruncatedFrame
        } else {
            NodeWireError::Io(error)
        }
    })?;
    let envelope: NodeWireEnvelope =
        serde_json::from_slice(&payload).map_err(NodeWireError::Serialization)?;
    if envelope.version != NODE_WIRE_VERSION {
        return Err(NodeWireError::UnsupportedVersion(envelope.version));
    }
    Ok(Some(envelope.message))
}

/// Node result or observation sent back to the control plane.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeEvent {
    pub operation_id: String,
    pub sandbox: String,
    pub generation: u64,
    pub fence_token: u64,
    pub observed: SandboxStateWire,
    pub checkpoint: Option<CheckpointRef>,
    pub error: Option<String>,
    /// Optional host-signed checkpoint attestation receipt (RFC-0003 §11.1 #3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<SignedExecutionAttestation>,
}

/// Default page size for paginated list APIs (`GET /v1/sandboxes`, `GET /v1/operations`).
pub const DEFAULT_LIST_PAGE_LIMIT: usize = 50;

/// Maximum page size for paginated list APIs (`GET /v1/sandboxes`, `GET /v1/operations`).
pub const MAX_LIST_PAGE_LIMIT: usize = 500;

/// Query filter for paginated sandbox listing (`GET /v1/sandboxes`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxListFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statuses: Vec<SandboxStateWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: usize,
}

impl SandboxListFilter {
    /// Clamps `limit` into `1..=MAX_LIST_PAGE_LIMIT`, defaulting `0` to [`DEFAULT_LIST_PAGE_LIMIT`].
    #[must_use]
    pub fn effective_limit(&self) -> usize {
        if self.limit == 0 {
            DEFAULT_LIST_PAGE_LIMIT
        } else {
            self.limit.min(MAX_LIST_PAGE_LIMIT)
        }
    }
}

/// One deterministic page of sandboxes with an optional keyset `next_cursor`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxListPage {
    pub sandboxes: Vec<PersistedSandbox>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Query filter for paginated operation listing (`GET /v1/operations`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationListFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<OperationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<OperationPhase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: usize,
}

impl OperationListFilter {
    /// Clamps `limit` into `1..=MAX_LIST_PAGE_LIMIT`, defaulting `0` to [`DEFAULT_LIST_PAGE_LIMIT`].
    #[must_use]
    pub fn effective_limit(&self) -> usize {
        if self.limit == 0 {
            DEFAULT_LIST_PAGE_LIMIT
        } else {
            self.limit.min(MAX_LIST_PAGE_LIMIT)
        }
    }
}

/// One deterministic newest-first page of durable operations with an optional `next_cursor`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperationListPage {
    pub operations: Vec<PersistedOperation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Outcome of selective restart reconciliation on a restarted worker node.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeRestartReconcileReport {
    /// Count of sandboxes failed closed because the worker could not reattach them.
    pub failed_sandboxes: u64,
    /// Sandbox IDs successfully preserved across the rolling worker restart.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved_sandboxes: Vec<String>,
}

/// Encodes an unambiguous keyset cursor for `(tenant, sandbox)` pagination.
#[must_use]
pub fn encode_sandbox_cursor(tenant: &str, sandbox: &str) -> String {
    format!("{}:{tenant}:{sandbox}", tenant.len())
}

/// Decodes a keyset cursor produced by [`encode_sandbox_cursor`].
#[must_use]
pub fn decode_sandbox_cursor(cursor: &str) -> Option<(&str, &str)> {
    let (len_str, rest) = cursor.split_once(':')?;
    let tenant_len = len_str.parse::<usize>().ok()?;
    if rest.len() < tenant_len + 1 || !rest.is_char_boundary(tenant_len) {
        return None;
    }
    let tenant = &rest[..tenant_len];
    let after = rest.get(tenant_len..)?;
    let sandbox = after.strip_prefix(':')?;
    Some((tenant, sandbox))
}

/// Encodes an unambiguous newest-first keyset cursor for `(order_seq, operation_id)`.
#[must_use]
pub fn encode_operation_cursor(order_seq: u64, operation_id: &str) -> String {
    format!("{order_seq}:{operation_id}")
}

/// Decodes a keyset cursor produced by [`encode_operation_cursor`].
#[must_use]
pub fn decode_operation_cursor(cursor: &str) -> Option<(u64, &str)> {
    let (order_str, op_id) = cursor.split_once(':')?;
    let order = order_str.parse::<u64>().ok()?;
    if op_id.is_empty() {
        return None;
    }
    Some((order, op_id))
}

/// Returns `true` when `sandbox` matches all non-cursor predicates in `filter`.
#[must_use]
pub fn sandbox_matches_filter(sandbox: &PersistedSandbox, filter: &SandboxListFilter) -> bool {
    if let Some(tenant) = filter.tenant.as_deref()
        && sandbox.tenant != tenant
    {
        return false;
    }
    if !filter.statuses.is_empty() && !filter.statuses.contains(&sandbox.observed) {
        return false;
    }
    if let Some(node_id) = filter.node_id.as_deref()
        && sandbox.assigned_node.as_deref() != Some(node_id)
    {
        return false;
    }
    for (k, v) in &filter.labels {
        if sandbox.policy.labels.get(k) != Some(v) {
            return false;
        }
    }
    true
}

/// Returns `true` when `operation` matches all non-cursor predicates in `filter`.
#[must_use]
pub fn operation_matches_filter(
    operation: &PersistedOperation,
    filter: &OperationListFilter,
) -> bool {
    if let Some(tenant) = filter.tenant.as_deref()
        && operation.tenant != tenant
    {
        return false;
    }
    if let Some(sandbox) = filter.sandbox.as_deref()
        && operation.sandbox != sandbox
    {
        return false;
    }
    if let Some(kind) = filter.kind
        && operation.kind != kind
    {
        return false;
    }
    if let Some(phase) = filter.phase
        && operation.phase != phase
    {
        return false;
    }
    true
}

/// Parses a case-insensitive [`SandboxStateWire`] filter string.
///
/// # Errors
///
/// Returns a descriptive error string when `raw` does not match a known sandbox state.
pub fn parse_sandbox_state_wire(raw: &str) -> Result<SandboxStateWire, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "creating" => Ok(SandboxStateWire::Creating),
        "dormant" => Ok(SandboxStateWire::Dormant),
        "running" => Ok(SandboxStateWire::Running),
        "pausing" | "paused" => Ok(SandboxStateWire::Paused),
        "stopping" => Ok(SandboxStateWire::Stopping),
        "stopped" => Ok(SandboxStateWire::Stopped),
        "failed" => Ok(SandboxStateWire::Failed),
        other => Err(format!(
            "unknown sandbox status {other:?}; expected creating|dormant|running|paused|stopping|stopped|failed"
        )),
    }
}

/// Parses a case-insensitive [`OperationKind`] filter string.
///
/// # Errors
///
/// Returns a descriptive error string when `raw` does not match a known operation kind.
pub fn parse_operation_kind(raw: &str) -> Result<OperationKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "create" => Ok(OperationKind::Create),
        "start" | "assign" => Ok(OperationKind::Start),
        "pause" => Ok(OperationKind::Pause),
        "resume" => Ok(OperationKind::Resume),
        "snapshot" => Ok(OperationKind::Snapshot),
        "live_disk_snapshot" | "live-disk-snapshot" | "livedisksnapshot" => {
            Ok(OperationKind::LiveDiskSnapshot)
        }
        "restore" => Ok(OperationKind::Restore),
        "fork" => Ok(OperationKind::Fork),
        "destroy" => Ok(OperationKind::Destroy),
        "renew_lease" | "renewlease" => Ok(OperationKind::RenewLease),
        "exec" => Ok(OperationKind::Exec),
        other => Err(format!(
            "unknown operation kind {other:?}; expected create|start|pause|resume|snapshot|live_disk_snapshot|restore|fork|destroy|renew_lease|exec"
        )),
    }
}

/// Parses a case-insensitive [`OperationPhase`] filter string.
///
/// # Errors
///
/// Returns a descriptive error string when `raw` does not match a known operation phase.
pub fn parse_operation_phase(raw: &str) -> Result<OperationPhase, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pending" => Ok(OperationPhase::Pending),
        "running" => Ok(OperationPhase::Running),
        "succeeded" => Ok(OperationPhase::Succeeded),
        "failed" => Ok(OperationPhase::Failed),
        other => Err(format!(
            "unknown operation phase {other:?}; expected pending|running|succeeded|failed"
        )),
    }
}

/// Serializable representation of the core lifecycle state.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SandboxStateWire {
    Creating,
    Dormant,
    Running,
    Paused,
    Stopping,
    Stopped,
    Failed,
}

impl From<SandboxState> for SandboxStateWire {
    fn from(value: SandboxState) -> Self {
        match value {
            SandboxState::Creating => Self::Creating,
            SandboxState::Dormant => Self::Dormant,
            SandboxState::Running => Self::Running,
            SandboxState::Paused => Self::Paused,
            SandboxState::Stopping => Self::Stopping,
            SandboxState::Stopped => Self::Stopped,
            SandboxState::Failed => Self::Failed,
        }
    }
}

impl From<SandboxStateWire> for SandboxState {
    fn from(value: SandboxStateWire) -> Self {
        match value {
            SandboxStateWire::Creating => Self::Creating,
            SandboxStateWire::Dormant => Self::Dormant,
            SandboxStateWire::Running => Self::Running,
            SandboxStateWire::Paused => Self::Paused,
            SandboxStateWire::Stopping => Self::Stopping,
            SandboxStateWire::Stopped => Self::Stopped,
            SandboxStateWire::Failed => Self::Failed,
        }
    }
}

/// Lease information persisted by the control plane.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LeaseRecord {
    pub expires_at_unix_ms: Option<u64>,
    pub hard_deadline_unix_ms: Option<u64>,
    pub renewal_window_ms: u64,
}

impl LeaseRecord {
    fn from_spec(spec: &SandboxSpec, now: u64) -> Self {
        let hard_deadline = spec
            .hard_ttl
            .map(|ttl| now.saturating_add(duration_ms(ttl)));
        let expires = spec
            .lease_ttl
            .or(spec.hard_ttl)
            .map(|ttl| now.saturating_add(duration_ms(ttl)));
        Self {
            expires_at_unix_ms: expires,
            hard_deadline_unix_ms: hard_deadline,
            renewal_window_ms: duration_ms(spec.renewal_window),
        }
    }

    fn renew(&mut self, extension_ms: u64, now: u64) -> Result<(), ControlError> {
        if self
            .hard_deadline_unix_ms
            .is_some_and(|deadline| now >= deadline)
        {
            return Err(ControlError::LeaseHardExpired);
        }
        let current = self.expires_at_unix_ms.unwrap_or(now);
        let requested = current.max(now).saturating_add(extension_ms);
        self.expires_at_unix_ms = Some(match self.hard_deadline_unix_ms {
            Some(deadline) => requested.min(deadline),
            None => requested,
        });
        Ok(())
    }

    /// Returns whether the soft lease is expired at `now`.
    #[must_use]
    pub fn is_expired_at(&self, now: u64) -> bool {
        self.expires_at_unix_ms
            .is_some_and(|deadline| now >= deadline)
    }

    /// Returns whether the hard lease is expired at `now`.
    #[must_use]
    pub fn is_hard_expired_at(&self, now: u64) -> bool {
        self.hard_deadline_unix_ms
            .is_some_and(|deadline| now >= deadline)
    }
}

/// Durable public view of a sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxRecord {
    pub key: SandboxKey,
    pub spec: SandboxSpec,
    pub desired: DesiredState,
    pub observed: SandboxState,
    pub runtime_generation: u64,
    pub fence_token: u64,
    pub assigned_node: Option<NodeId>,
    pub checkpoint: Option<CheckpointRef>,
    pub lease: LeaseRecord,
    pub revision: u64,
    pub policy: SandboxPolicy,
    /// Last controller-observed activity timestamp used by autopause.
    pub last_activity_unix_ms: u64,
}

/// Durable operation view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation {
    pub id: String,
    pub kind: OperationKind,
    pub sandbox: SandboxKey,
    pub phase: OperationPhase,
    pub generation: u64,
    pub fence_token: u64,
    pub error: Option<String>,
}

/// Result returned by create and other asynchronous mutations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationRef {
    pub operation_id: String,
    pub sandbox: SandboxRecord,
    pub operation: Operation,
    pub command: Option<NodeCommand>,
    pub replayed: bool,
}

/// A command waiting for delivery to one registered node.
///
/// The control plane keeps the command in the durable operation log until a
/// matching [`NodeEvent`] is applied. A polling transport can therefore retry
/// delivery without creating a second operation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeDispatch {
    pub tenant: String,
    pub request: NodeApplyRequest,
}

/// A guest command waiting for delivery to a registered node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeExecDispatch {
    pub tenant: String,
    pub request: NodeExecRequest,
}

/// Result of requesting a guest command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecOperationRef {
    pub operation_id: String,
    pub sandbox: SandboxRecord,
    pub operation: Operation,
    pub request: NodeExecRequest,
    pub replayed: bool,
}

/// Input for creating a sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateRequest {
    pub key: SandboxKey,
    pub spec: SandboxSpec,
    pub idempotency_key: IdempotencyKey,
    pub now_unix_ms: u64,
}

/// Summary of aged historical rows reclaimed by a bounded retention prune pass.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PruneStats {
    pub audit_events_deleted: u64,
    pub operations_deleted: u64,
    pub exec_requests_deleted: u64,
    pub exec_results_deleted: u64,
    pub idempotency_keys_deleted: u64,
}

/// Durable metadata store boundary.
pub trait ControlStore {
    /// Loads the latest committed state.
    ///
    /// # Errors
    ///
    /// Returns a backend error when the state cannot be read or decoded.
    fn load(&self) -> Result<ControlState, StoreError>;

    /// Atomically commits a complete new state.
    ///
    /// # Errors
    ///
    /// Returns a backend error when the state cannot be encoded or committed.
    fn save(&mut self, state: &ControlState) -> Result<(), StoreError>;

    /// Atomically commits a state transition from `before` to `after`.
    ///
    /// Relational stores override this method to write only changed rows in a
    /// single optimistic transaction while keeping full compatibility with
    /// document stores that implement [`Self::save`].
    ///
    /// # Errors
    ///
    /// Returns a backend error or [`StoreError::Conflict`] when the transition
    /// cannot be committed.
    fn commit(&mut self, _before: &ControlState, after: &ControlState) -> Result<(), StoreError> {
        self.save(after)
    }

    /// Loads one sandbox record by tenant-scoped key.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn get_sandbox(&self, key: &SandboxKey) -> Result<Option<PersistedSandbox>, StoreError> {
        Ok(self
            .load()?
            .normalized()
            .sandboxes
            .into_iter()
            .find(|sandbox| {
                sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str()
            }))
    }

    /// Loads active sandboxes whose hard lease deadline has elapsed.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn expired_leases_due(&self, now_unix_ms: u64) -> Result<Vec<PersistedSandbox>, StoreError> {
        Ok(self
            .load()?
            .normalized()
            .sandboxes
            .into_iter()
            .filter(|sandbox| {
                sandbox.desired != DesiredState::Stopped
                    && !matches!(
                        sandbox.observed,
                        SandboxStateWire::Stopped | SandboxStateWire::Failed
                    )
                    && sandbox.lease.is_hard_expired_at(now_unix_ms)
            })
            .collect())
    }

    /// Loads running sandboxes whose autopause idle deadline has elapsed and
    /// whose hard lease deadline has not passed.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn autopause_due(&self, now_unix_ms: u64) -> Result<Vec<PersistedSandbox>, StoreError> {
        Ok(self
            .load()?
            .normalized()
            .sandboxes
            .into_iter()
            .filter(|sandbox| {
                sandbox.policy.autopause.enabled
                    && sandbox.desired == DesiredState::Running
                    && sandbox.observed == SandboxStateWire::Running
                    && now_unix_ms
                        >= sandbox
                            .last_activity_unix_ms
                            .saturating_add(sandbox.policy.autopause.idle_ttl_ms)
                    && !sandbox.lease.is_hard_expired_at(now_unix_ms)
            })
            .collect())
    }

    /// Loads durable audit events in append order.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn audit_events(&self) -> Result<Vec<AuditEvent>, StoreError> {
        Ok(self.load()?.normalized().audit_events)
    }

    /// Loads running node lifecycle operations joined with their assigned
    /// sandboxes for one node.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn pending_node_commands(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox)>, StoreError> {
        let state = self.load()?.normalized();
        Ok(state
            .operations
            .into_iter()
            .filter(|operation| {
                operation.phase == OperationPhase::Running && operation.command.is_some()
            })
            .filter_map(|operation| {
                let sandbox = state
                    .sandboxes
                    .iter()
                    .find(|sandbox| {
                        sandbox.tenant == operation.tenant
                            && sandbox.sandbox == operation.sandbox
                            && sandbox.assigned_node.as_deref() == Some(node.0.as_str())
                            && sandbox.runtime_generation == operation.generation
                            && sandbox.fence_token == operation.fence_token
                    })?
                    .clone();
                Some((operation, sandbox))
            })
            .collect())
    }

    /// Loads running guest exec operations joined with their assigned sandboxes
    /// and exec requests for one node.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn pending_node_execs(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox, PersistedExecRequest)>, StoreError> {
        let state = self.load()?.normalized();
        Ok(state
            .operations
            .into_iter()
            .filter(|operation| {
                operation.kind == OperationKind::Exec && operation.phase == OperationPhase::Running
            })
            .filter_map(|operation| {
                let sandbox = state
                    .sandboxes
                    .iter()
                    .find(|sandbox| {
                        sandbox.tenant == operation.tenant
                            && sandbox.sandbox == operation.sandbox
                            && sandbox.assigned_node.as_deref() == Some(node.0.as_str())
                            && sandbox.runtime_generation == operation.generation
                            && sandbox.fence_token == operation.fence_token
                    })?
                    .clone();
                let request = state
                    .exec_requests
                    .iter()
                    .find(|request| request.operation_id == operation.id)?
                    .clone();
                Some((operation, sandbox, request))
            })
            .collect())
    }

    /// Loads one durable operation and its optional exec result by id.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<(PersistedOperation, Option<PersistedExecResult>)>, StoreError> {
        let state = self.load()?.normalized();
        let Some(operation) = state
            .operations
            .into_iter()
            .find(|operation| operation.id == operation_id)
        else {
            return Ok(None);
        };
        let result = state
            .exec_results
            .into_iter()
            .find(|result| result.operation_id == operation_id);
        Ok(Some((operation, result)))
    }

    /// Checks whether the backing metadata store is reachable and ready.
    ///
    /// # Errors
    ///
    /// Returns a backend error when the store cannot be reached.
    fn check_ready(&self) -> Result<(), StoreError> {
        self.load().map(|_| ())
    }

    /// Returns mutable access to in-memory state when a store can apply
    /// rollback-safe transitions in place without cloning the full state.
    fn state_mut(&mut self) -> Option<&mut ControlState> {
        None
    }

    /// Optional backend-native fast path for [`ControlPlane::record_audit`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    #[allow(clippy::too_many_arguments)]
    fn try_record_audit(
        &mut self,
        _tenant: &str,
        _sandbox: &str,
        _action: &str,
        _actor: &str,
        _at_unix_ms: u64,
        _operation_id: Option<&str>,
        _details: &serde_json::Value,
    ) -> Result<Option<AuditEvent>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::create_with_policy`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    #[allow(clippy::too_many_lines)]
    fn try_create_with_policy(
        &mut self,
        _request: &CreateRequest,
        _policy: &SandboxPolicy,
    ) -> Result<Option<OperationRef>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::heartbeat`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_heartbeat(
        &mut self,
        _node: &NodeId,
        _capacity_cpu: u32,
        _capacity_memory_mib: u64,
        _now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::heartbeat_with_metrics`].
    ///
    /// Defaults to [`Self::try_heartbeat`] when no extended physical/pressure/preemption
    /// telemetry is present, and returns `Ok(None)` otherwise so legacy backends fall
    /// back to full state mutation.
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_heartbeat_with_metrics(
        &mut self,
        node: &NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        if metrics.physical_cpu == 0
            && metrics.physical_memory_mib == 0
            && metrics.host_memory_used_pct == 0
            && metrics.host_cpu_used_pct == 0
            && !metrics.preempting
            && is_default_pool_id(&metrics.pool)
            && metrics.active_ingress_sandboxes.is_empty()
            && metrics.recent_activity_sandboxes.is_empty()
            && metrics.cached_artifacts.is_empty()
            && metrics.peer_advertise_addr.is_none()
            && metrics.release_id.is_empty()
            && metrics.agent_version.is_empty()
            && metrics.supported_compat_classes.is_empty()
            && !metrics.reattach_capable
            && metrics.isolation_classes.is_empty()
            && metrics.capabilities.is_empty()
            && metrics.capacity_cpu_millicores == 0
            && metrics.capacity_gpus == 0
            && metrics.gpu_model.is_none()
            && metrics.gpu_vram_mib == 0
            && metrics.cuda_driver_version.is_none()
            && metrics.gpu_arch.is_none()
            && !metrics.cuda_checkpoint_available
            && metrics.trusted_tenant_scope.is_none()
        {
            return self.try_heartbeat(
                node,
                metrics.capacity_cpu,
                metrics.capacity_memory_mib,
                now_unix_ms,
            );
        }
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::exec`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_exec(
        &mut self,
        _key: &SandboxKey,
        _expected_revision: u64,
        _idempotency_key: &IdempotencyKey,
        _request: &ExecRequest,
    ) -> Result<Option<ExecOperationRef>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::apply_node_exec_result`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_apply_node_exec_result(
        &mut self,
        _key: &SandboxKey,
        _result: &NodeExecResult,
    ) -> Result<Option<ExecRecord>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::reconcile_node_restart`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_reconcile_node_restart(&mut self, _node: &NodeId) -> Result<Option<u64>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::reconcile_node_restart_at`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_reconcile_node_restart_at(
        &mut self,
        _node: &NodeId,
        _at_unix_ms: u64,
    ) -> Result<Option<u64>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::reconcile_node_restart_preserving_at`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_reconcile_node_restart_preserving_at(
        &mut self,
        _node: &NodeId,
        _preserved_sandboxes: &HashSet<String>,
        _at_unix_ms: u64,
    ) -> Result<Option<NodeRestartReconcileReport>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::list_sandboxes_page`].
    ///
    /// # Errors
    ///
    /// Returns a store error when the query fails.
    fn try_list_sandboxes_page(
        &self,
        _filter: &SandboxListFilter,
    ) -> Result<Option<SandboxListPage>, StoreError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::list_operations_page`].
    ///
    /// # Errors
    ///
    /// Returns a store error when the query fails.
    fn try_list_operations_page(
        &self,
        _filter: &OperationListFilter,
    ) -> Result<Option<OperationListPage>, StoreError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::assign_node`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_assign_node(
        &mut self,
        _key: &SandboxKey,
        _node: &NodeId,
        _expected_revision: u64,
        _idempotency_key: &IdempotencyKey,
    ) -> Result<Option<NodeCommand>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::apply_node_event`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_apply_node_event(
        &mut self,
        _key: &SandboxKey,
        _event: &NodeEvent,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::apply_node_event_at`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_apply_node_event_at(
        &mut self,
        _key: &SandboxKey,
        _event: &NodeEvent,
        _at_unix_ms: u64,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for lifecycle commands (`pause`,
    /// `resume`, `destroy`).
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_request_node_command(
        &mut self,
        _key: &SandboxKey,
        _expected_revision: u64,
        _idempotency_key: &IdempotencyKey,
        _kind: OperationKind,
        _desired: DesiredState,
        _command_kind: &NodeCommandKind,
    ) -> Result<Option<OperationRef>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::renew_lease`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_renew_lease(
        &mut self,
        _key: &SandboxKey,
        _expected_revision: u64,
        _extension_ms: u64,
        _now_unix_ms: u64,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::fork`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_fork(
        &mut self,
        _source: &SandboxKey,
        _child: &SandboxKey,
        _idempotency_key: &IdempotencyKey,
        _now_unix_ms: u64,
    ) -> Result<Option<OperationRef>, ControlError> {
        Ok(None)
    }
}

/// PostgreSQL-backed control state for cloud deployments.
///
/// The state machine remains backend-neutral, while `PostgreSQL` provides a
/// single-row JSON document with an optimistic revision. A deployment can
/// later split this document into relational tables without changing the
/// public operation protocol.
#[derive(Clone)]
pub struct PostgresStore {
    dsn: String,
}

impl fmt::Debug for PostgresStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PostgresStore")
            .field("dsn", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PostgresTlsVerify {
    None,
    VerifyCa,
    VerifyFull,
}

fn rewrite_uri_sslmode(dsn: &str) -> (String, Option<String>) {
    let Some((before_query, rest)) = dsn.split_once('?') else {
        return (dsn.to_owned(), None);
    };
    let (query, fragment) = match rest.split_once('#') {
        Some((query, fragment)) => (query, Some(fragment)),
        None => (rest, None),
    };
    let mut sslmode = None;
    let mut rewritten_parts = Vec::new();
    for part in query.split('&') {
        if let Some((key, value)) = part.split_once('=')
            && key.eq_ignore_ascii_case("sslmode")
        {
            let lowered = value.to_ascii_lowercase();
            sslmode = Some(lowered.clone());
            if matches!(lowered.as_str(), "verify-ca" | "verify-full") {
                rewritten_parts.push("sslmode=require".to_owned());
                continue;
            }
        }
        rewritten_parts.push(part.to_owned());
    }
    let mut rewritten = String::with_capacity(dsn.len());
    rewritten.push_str(before_query);
    rewritten.push('?');
    rewritten.push_str(&rewritten_parts.join("&"));
    if let Some(fragment) = fragment {
        rewritten.push('#');
        rewritten.push_str(fragment);
    }
    (rewritten, sslmode)
}

fn rewrite_kv_sslmode(dsn: &str) -> (String, Option<String>) {
    let bytes = dsn.as_bytes();
    let mut out = String::with_capacity(dsn.len());
    let mut sslmode = None;
    let mut index = 0;

    while index < bytes.len() {
        let ws_start = index;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        out.push_str(&dsn[ws_start..index]);
        if index >= bytes.len() {
            break;
        }

        let key_start = index;
        while index < bytes.len() && bytes[index] != b'=' && !bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let key = &dsn[key_start..index];
        out.push_str(key);

        if index >= bytes.len() || bytes[index] != b'=' {
            continue;
        }
        out.push('=');
        index += 1;

        let val_start = index;
        let quoted = index < bytes.len() && bytes[index] == b'\'';
        let mut unquoted = String::new();
        if quoted {
            index += 1;
            while index < bytes.len() {
                if bytes[index] == b'\\' && index + 1 < bytes.len() {
                    index += 1;
                    unquoted.push(char::from(bytes[index]));
                    index += 1;
                } else if bytes[index] == b'\'' {
                    index += 1;
                    break;
                } else {
                    unquoted.push(char::from(bytes[index]));
                    index += 1;
                }
            }
        } else {
            while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            unquoted.push_str(&dsn[val_start..index]);
        }

        if key.eq_ignore_ascii_case("sslmode") {
            let lowered = unquoted.to_ascii_lowercase();
            sslmode = Some(lowered.clone());
            if matches!(lowered.as_str(), "verify-ca" | "verify-full") {
                if quoted {
                    out.push_str("'require'");
                } else {
                    out.push_str("require");
                }
                continue;
            }
        }
        out.push_str(&dsn[val_start..index]);
    }

    (out, sslmode)
}

fn prepare_postgres_connection(
    dsn: &str,
    ca_file: Option<&OsStr>,
) -> Result<(String, PostgresTlsVerify), StoreError> {
    let is_uri = dsn.starts_with("postgres://") || dsn.starts_with("postgresql://");
    let (rewritten, sslmode) = if is_uri {
        rewrite_uri_sslmode(dsn)
    } else {
        rewrite_kv_sslmode(dsn)
    };
    let verify = match sslmode.as_deref() {
        Some("disable") => PostgresTlsVerify::None,
        None | Some("prefer" | "require") => {
            if ca_file.is_some() {
                PostgresTlsVerify::VerifyCa
            } else {
                PostgresTlsVerify::None
            }
        }
        Some("verify-ca") => PostgresTlsVerify::VerifyCa,
        Some("verify-full") => PostgresTlsVerify::VerifyFull,
        Some(other) => {
            return Err(StoreError::Backend(format!(
                "unsupported PostgreSQL sslmode={other}; use disable, prefer, require, verify-ca, or verify-full"
            )));
        }
    };
    Ok((rewritten, verify))
}

pub(crate) fn build_postgres_tls(
    dsn: &str,
) -> Result<(String, postgres_openssl::MakeTlsConnector), StoreError> {
    // `postgres` / `tokio-postgres` only parses `disable`, `prefer`, and
    // `require` in connection strings. Translate `verify-ca` and
    // `verify-full` to `require` for the driver while configuring OpenSSL
    // peer and hostname/IP verification to match libpq semantics.
    let ca_file = env::var_os("MABOX_DATABASE_CA_FILE").filter(|value| !value.is_empty());
    let (driver_dsn, verify) = prepare_postgres_connection(dsn, ca_file.as_deref())?;
    let mut builder = openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls())
        .map_err(|error| StoreError::Backend(format!("PostgreSQL TLS setup failed: {error}")))?;
    if let Some(ca_file) = ca_file.as_deref() {
        builder.set_ca_file(ca_file).map_err(|error| {
            StoreError::Backend(format!(
                "PostgreSQL CA file {} could not be loaded: {error}",
                Path::new(ca_file).display()
            ))
        })?;
    }
    match verify {
        PostgresTlsVerify::None => {
            builder.set_verify(openssl::ssl::SslVerifyMode::NONE);
        }
        PostgresTlsVerify::VerifyCa | PostgresTlsVerify::VerifyFull => {
            builder.set_verify(openssl::ssl::SslVerifyMode::PEER);
        }
    }
    let mut connector = postgres_openssl::MakeTlsConnector::new(builder.build());
    let verify_hostname = matches!(verify, PostgresTlsVerify::VerifyFull);
    connector.set_callback(move |config, _| {
        config.set_verify_hostname(verify_hostname);
        Ok(())
    });
    Ok((driver_dsn, connector))
}

impl PostgresStore {
    /// Creates a store from a `PostgreSQL` connection string.
    #[must_use]
    pub fn new(dsn: impl Into<String>) -> Self {
        Self { dsn: dsn.into() }
    }

    /// Returns the configured connection string.
    #[must_use]
    pub fn dsn(&self) -> &str {
        &self.dsn
    }

    /// Opens a `PostgreSQL` client honoring `sslmode` (`disable`, `prefer`,
    /// `require`, `verify-ca`, `verify-full`) and optional
    /// `MABOX_DATABASE_CA_FILE`.
    ///
    /// # Errors
    ///
    /// Returns an error if the DSN `sslmode` is unsupported, TLS or CA setup
    /// fails, or the `PostgreSQL` connection cannot be established.
    pub fn connect_dsn(dsn: &str) -> Result<postgres::Client, StoreError> {
        let (driver_dsn, connector) = build_postgres_tls(dsn)?;
        postgres::Client::connect(&driver_dsn, connector)
            .map_err(|error| StoreError::Backend(error.to_string()))
    }

    fn connect(&self) -> Result<postgres::Client, StoreError> {
        Self::connect_dsn(&self.dsn)
    }

    fn ensure_schema(client: &mut postgres::Client) -> Result<(), StoreError> {
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS mabox_control_state (\
                    id SMALLINT PRIMARY KEY CHECK (id = 1),\
                    revision BIGINT NOT NULL,\
                    state JSONB NOT NULL,\
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\
                )",
            )
            .map_err(|error| StoreError::Backend(error.to_string()))
    }
}

impl ControlStore for PostgresStore {
    fn load(&self) -> Result<ControlState, StoreError> {
        let mut client = self.connect()?;
        Self::ensure_schema(&mut client)?;
        let row = client
            .query_opt(
                "SELECT revision, state FROM mabox_control_state WHERE id = 1",
                &[],
            )
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let Some(row) = row else {
            return Ok(ControlState::default());
        };
        let revision: i64 = row
            .try_get(0)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let payload: postgres::types::Json<ControlState> = row
            .try_get(1)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let mut state = payload.0;
        state.store_revision = u64::try_from(revision)
            .map_err(|_| StoreError::Backend("negative control state revision".into()))?;
        Ok(state)
    }

    fn save(&mut self, state: &ControlState) -> Result<(), StoreError> {
        let mut client = self.connect()?;
        Self::ensure_schema(&mut client)?;
        let mut transaction = client
            .transaction()
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let expected = state.store_revision.saturating_sub(1);
        let revision = i64::try_from(state.store_revision).map_err(|_| {
            StoreError::Backend("control state revision exceeds PostgreSQL BIGINT".into())
        })?;
        let expected_revision = i64::try_from(expected).unwrap_or(i64::MAX);
        let payload = serde_json::to_value(state).map_err(StoreError::Serialization)?;
        let updated = transaction
            .execute(
                "UPDATE mabox_control_state \
                 SET revision = $1, state = $2, updated_at = NOW() \
                 WHERE id = 1 AND revision = $3",
                &[&revision, &payload, &expected_revision],
            )
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        if updated == 0 {
            let inserted = transaction
                .execute(
                    "INSERT INTO mabox_control_state (id, revision, state) \
                     VALUES (1, $1, $2) \
                     ON CONFLICT (id) DO NOTHING",
                    &[&revision, &payload],
                )
                .map_err(|error| StoreError::Backend(error.to_string()))?;
            if inserted == 0 {
                return Err(StoreError::Conflict);
            }
        }
        transaction
            .commit()
            .map_err(|error| StoreError::Backend(error.to_string()))
    }
}

/// In-memory store for tests and embedded single-process mode.
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    state: ControlState,
    indexes: MemoryIndexes,
    indexes_dirty: bool,
}

#[derive(Clone, Debug, Default)]
struct MemoryIndexes {
    sandbox_by_key: HashMap<(String, String), usize>,
    sandbox_by_id: HashMap<String, usize>,
    idempotency_by_key: HashMap<(String, String), usize>,
    operation_by_id: HashMap<String, usize>,
    node_by_id: HashMap<String, usize>,
    exec_result_by_op: HashMap<String, usize>,
}

impl MemoryStore {
    fn ensure_indexes(&mut self) {
        if !self.indexes_dirty {
            return;
        }
        self.rebuild_indexes();
    }

    fn rebuild_indexes(&mut self) {
        self.indexes.sandbox_by_key.clear();
        self.indexes.sandbox_by_id.clear();
        for (index, sandbox) in self.state.sandboxes.iter().enumerate() {
            self.indexes
                .sandbox_by_key
                .insert((sandbox.tenant.clone(), sandbox.sandbox.clone()), index);
            self.indexes
                .sandbox_by_id
                .insert(sandbox.sandbox.clone(), index);
        }
        self.indexes.idempotency_by_key.clear();
        for (index, entry) in self.state.idempotency.iter().enumerate() {
            self.indexes
                .idempotency_by_key
                .insert((entry.tenant.clone(), entry.key.clone()), index);
        }
        self.indexes.operation_by_id.clear();
        for (index, operation) in self.state.operations.iter().enumerate() {
            self.indexes
                .operation_by_id
                .insert(operation.id.clone(), index);
        }
        self.indexes.node_by_id.clear();
        for (index, node) in self.state.nodes.iter().enumerate() {
            self.indexes.node_by_id.insert(node.id.clone(), index);
        }
        self.indexes.exec_result_by_op.clear();
        for (index, result) in self.state.exec_results.iter().enumerate() {
            self.indexes
                .exec_result_by_op
                .insert(result.operation_id.clone(), index);
        }
        self.indexes_dirty = false;
    }

    fn bump_meta(&mut self) {
        self.state.version = STATE_VERSION;
        self.state.store_revision = self.state.store_revision.saturating_add(1);
    }
}

impl ControlStore for MemoryStore {
    fn load(&self) -> Result<ControlState, StoreError> {
        Ok(self.state.clone())
    }

    fn save(&mut self, state: &ControlState) -> Result<(), StoreError> {
        self.state = state.clone();
        self.rebuild_indexes();
        Ok(())
    }

    fn state_mut(&mut self) -> Option<&mut ControlState> {
        self.indexes_dirty = true;
        Some(&mut self.state)
    }

    fn get_sandbox(&self, key: &SandboxKey) -> Result<Option<PersistedSandbox>, StoreError> {
        if !self.indexes_dirty {
            return Ok(self
                .indexes
                .sandbox_by_key
                .get(&(key.tenant.clone(), key.sandbox.as_str().to_owned()))
                .and_then(|&index| self.state.sandboxes.get(index).cloned()));
        }
        Ok(self
            .state
            .sandboxes
            .iter()
            .find(|sandbox| sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str())
            .cloned())
    }

    fn audit_events(&self) -> Result<Vec<AuditEvent>, StoreError> {
        Ok(self.state.audit_events.clone())
    }

    fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<(PersistedOperation, Option<PersistedExecResult>)>, StoreError> {
        if !self.indexes_dirty {
            let Some(&op_index) = self.indexes.operation_by_id.get(operation_id) else {
                return Ok(None);
            };
            let operation = self.state.operations[op_index].clone();
            let result = self
                .indexes
                .exec_result_by_op
                .get(operation_id)
                .and_then(|&index| self.state.exec_results.get(index).cloned());
            return Ok(Some((operation, result)));
        }
        let Some(operation) = self
            .state
            .operations
            .iter()
            .find(|operation| operation.id == operation_id)
            .cloned()
        else {
            return Ok(None);
        };
        let result = self
            .state
            .exec_results
            .iter()
            .find(|result| result.operation_id == operation_id)
            .cloned();
        Ok(Some((operation, result)))
    }

    fn check_ready(&self) -> Result<(), StoreError> {
        Ok(())
    }

    fn try_record_audit(
        &mut self,
        tenant: &str,
        sandbox: &str,
        action: &str,
        actor: &str,
        at_unix_ms: u64,
        operation_id: Option<&str>,
        details: &serde_json::Value,
    ) -> Result<Option<AuditEvent>, ControlError> {
        self.state.next_sequence = self.state.next_sequence.saturating_add(1);
        let event = AuditEvent {
            event_id: format!("audit-{}", self.state.next_sequence),
            at_unix_ms,
            tenant: tenant.to_owned(),
            sandbox: sandbox.to_owned(),
            action: action.to_owned(),
            actor: actor.to_owned(),
            operation_id: operation_id.map(str::to_owned),
            details: details.clone(),
        };
        self.state.audit_events.push(event.clone());
        self.bump_meta();
        Ok(Some(event))
    }

    #[allow(clippy::too_many_lines)]
    fn try_create_with_policy(
        &mut self,
        request: &CreateRequest,
        policy: &SandboxPolicy,
    ) -> Result<Option<OperationRef>, ControlError> {
        self.ensure_indexes();
        let idem_key = (
            request.key.tenant.clone(),
            request.idempotency_key.0.clone(),
        );
        if let Some(&idem_idx) = self.indexes.idempotency_by_key.get(&idem_key) {
            let operation_id = &self.state.idempotency[idem_idx].operation_id;
            let &op_idx = self
                .indexes
                .operation_by_id
                .get(operation_id)
                .ok_or_else(|| {
                    ControlError::InvalidNodeState("idempotency record has no operation".into())
                })?;
            let operation = &self.state.operations[op_idx];
            let sb_key = (
                request.key.tenant.clone(),
                request.key.sandbox.as_str().to_owned(),
            );
            let &sb_idx = self.indexes.sandbox_by_key.get(&sb_key).ok_or_else(|| {
                ControlError::InvalidNodeState("idempotency record has no sandbox".into())
            })?;
            let sandbox = &self.state.sandboxes[sb_idx];
            if sandbox.spec != PersistedSpec::from_spec(&request.spec) || sandbox.policy != *policy
            {
                return Err(ControlError::IdempotencyConflict);
            }
            let op_ref = OperationRef {
                operation_id: operation.id.clone(),
                sandbox: sandbox.to_public()?,
                operation: operation.to_public()?,
                command: operation.command.as_ref().map(|kind| NodeCommand {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.sandbox.clone(),
                    generation: operation.generation,
                    fence_token: operation.fence_token,
                    kind: kind.clone(),
                }),
                replayed: true,
            };
            self.bump_meta();
            return Ok(Some(op_ref));
        }

        let sandbox_name = request.key.sandbox.as_str();
        if self.indexes.sandbox_by_id.contains_key(sandbox_name) {
            return Err(ControlError::AlreadyExists(request.key.clone()));
        }
        if let Some(net_id) = policy.network.private_network_id.as_deref()
            && !self
                .state
                .private_networks
                .iter()
                .any(|n| n.tenant == request.key.tenant && n.network_id == net_id)
        {
            return Err(ControlError::PrivateNetworkNotFound {
                tenant: request.key.tenant.clone(),
                network_id: net_id.to_owned(),
            });
        }

        let sandbox = PersistedSandbox::new(
            &request.key,
            &request.spec,
            request.now_unix_ms,
            policy.clone(),
        );
        let public_sandbox = sandbox.to_public()?;
        let operation_id = self.state.next_operation_id();
        let operation = PersistedOperation {
            id: operation_id.clone(),
            kind: OperationKind::Create,
            tenant: request.key.tenant.clone(),
            sandbox: sandbox_name.to_owned(),
            phase: OperationPhase::Pending,
            generation: sandbox.runtime_generation,
            fence_token: sandbox.fence_token,
            command: None,
            error: None,
            terminal_at_unix_ms: None,
            node_id: None,
        };
        let public_operation = operation.to_public()?;
        push_operation_requested_audit(&mut self.state, &operation);

        let sb_idx = self.state.sandboxes.len();
        self.state.sandboxes.push(sandbox);
        self.indexes.sandbox_by_key.insert(
            (request.key.tenant.clone(), sandbox_name.to_owned()),
            sb_idx,
        );
        self.indexes
            .sandbox_by_id
            .insert(sandbox_name.to_owned(), sb_idx);

        let op_idx = self.state.operations.len();
        self.state.operations.push(operation);
        self.indexes
            .operation_by_id
            .insert(operation_id.clone(), op_idx);

        let idem_idx = self.state.idempotency.len();
        self.state.idempotency.push(PersistedIdempotency {
            tenant: request.key.tenant.clone(),
            key: request.idempotency_key.0.clone(),
            operation_id: operation_id.clone(),
        });
        self.indexes.idempotency_by_key.insert(idem_key, idem_idx);

        self.bump_meta();
        Ok(Some(OperationRef {
            operation_id,
            sandbox: public_sandbox,
            operation: public_operation,
            command: None,
            replayed: false,
        }))
    }

    fn try_heartbeat(
        &mut self,
        node: &NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        self.try_heartbeat_with_metrics(
            node,
            NodeHeartbeatMetrics {
                capacity_cpu,
                capacity_memory_mib,
                ..NodeHeartbeatMetrics::default()
            },
            now_unix_ms,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn try_heartbeat_with_metrics(
        &mut self,
        node: &NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        self.ensure_indexes();
        let pool = normalize_pool_id(&metrics.pool).to_owned();
        let role = metrics.role;
        let is_cache_only = role.is_cache_only();
        let capacity_cpu = if is_cache_only {
            0
        } else {
            metrics.capacity_cpu
        };
        let capacity_cpu_millicores = if is_cache_only {
            0
        } else {
            metrics.capacity_cpu_millicores
        };
        let capacity_gpus = if is_cache_only {
            0
        } else {
            metrics.capacity_gpus
        };
        let cached_artifacts = if is_cache_only {
            Vec::new()
        } else {
            normalize_cached_artifacts(metrics.cached_artifacts)
        };
        let peer_advertise_addr = normalize_peer_advertise_addr(metrics.peer_advertise_addr);
        let mesh_advertise_addr = normalize_mesh_advertise_addr(metrics.mesh_advertise_addr);
        let availability_zone = normalize_availability_zone(metrics.availability_zone);
        if let Some(&index) = self.indexes.node_by_id.get(&node.0) {
            let existing = &mut self.state.nodes[index];
            existing.last_heartbeat_unix_ms = now_unix_ms;
            existing.capacity_cpu = capacity_cpu;
            existing.capacity_memory_mib = metrics.capacity_memory_mib;
            existing.physical_cpu = metrics.physical_cpu;
            existing.physical_memory_mib = metrics.physical_memory_mib;
            existing.host_memory_used_pct = metrics.host_memory_used_pct;
            existing.host_cpu_used_pct = metrics.host_cpu_used_pct;
            existing.preempting = metrics.preempting;
            existing.pool = pool;
            if let Some(az) = availability_zone {
                existing.availability_zone = Some(az);
            }
            existing.role = role;
            existing.active_ingress_sandboxes = metrics.active_ingress_sandboxes;
            existing.cached_artifacts = cached_artifacts;
            if let Some(addr) = peer_advertise_addr {
                existing.peer_advertise_addr = Some(addr);
            }
            if let Some(addr) = mesh_advertise_addr {
                existing.mesh_advertise_addr = Some(addr);
            }
            if !metrics.release_id.is_empty() {
                existing.release_id = metrics.release_id;
            }
            if !metrics.agent_version.is_empty() {
                existing.agent_version = metrics.agent_version;
            }
            if !metrics.supported_compat_classes.is_empty() {
                existing.supported_compat_classes = metrics.supported_compat_classes;
            }
            existing.reattach_capable = metrics.reattach_capable;
            if !metrics.isolation_classes.is_empty() {
                existing.isolation_classes = normalize_isolation_classes(metrics.isolation_classes);
            }
            if !metrics.capabilities.is_empty() {
                existing.capabilities = normalize_runtime_capabilities(metrics.capabilities);
            }
            existing.capacity_cpu_millicores = capacity_cpu_millicores;
            existing.capacity_gpus = capacity_gpus;
            existing.gpu_model = metrics.gpu_model;
            existing.gpu_vram_mib = metrics.gpu_vram_mib;
            existing.cuda_driver_version = metrics.cuda_driver_version;
            existing.gpu_arch = metrics.gpu_arch;
            existing.cuda_checkpoint_available = metrics.cuda_checkpoint_available;
            existing.trusted_tenant_scope = metrics.trusted_tenant_scope;
            existing.host_zram = metrics.host_zram;
            existing.surplus_telemetry = metrics.surplus_telemetry;
            if let Some(domain) = normalize_rdma_topology_domain(metrics.rdma_topology_domain) {
                existing.rdma_topology_domain = Some(domain);
            }
            if let Some(pk) = metrics.attestation_public_key {
                existing.attestation_public_key = Some(pk.clone());
                upsert_attestation_key_in_vec(&mut self.state.attestation_keys, pk);
            }
        } else {
            let attestation_public_key = metrics.attestation_public_key;
            if let Some(pk) = &attestation_public_key {
                upsert_attestation_key_in_vec(&mut self.state.attestation_keys, pk.clone());
            }
            let index = self.state.nodes.len();
            self.state.nodes.push(PersistedNode {
                id: node.0.clone(),
                last_heartbeat_unix_ms: now_unix_ms,
                capacity_cpu,
                capacity_memory_mib: metrics.capacity_memory_mib,
                physical_cpu: metrics.physical_cpu,
                physical_memory_mib: metrics.physical_memory_mib,
                host_memory_used_pct: metrics.host_memory_used_pct,
                host_cpu_used_pct: metrics.host_cpu_used_pct,
                preempting: metrics.preempting,
                pool,
                availability_zone,
                role,
                active_ingress_sandboxes: metrics.active_ingress_sandboxes,
                cached_artifacts,
                peer_advertise_addr,
                mesh_advertise_addr,
                release_id: metrics.release_id,
                agent_version: metrics.agent_version,
                supported_compat_classes: metrics.supported_compat_classes,
                lifecycle_state: NodeLifecycleState::Active,
                drain_reason: None,
                drain_deadline_unix_ms: None,
                reattach_capable: metrics.reattach_capable,
                isolation_classes: if metrics.isolation_classes.is_empty() {
                    Vec::new()
                } else {
                    normalize_isolation_classes(metrics.isolation_classes)
                },
                capabilities: if metrics.capabilities.is_empty() {
                    Vec::new()
                } else {
                    normalize_runtime_capabilities(metrics.capabilities)
                },
                capacity_cpu_millicores,
                capacity_gpus,
                gpu_model: metrics.gpu_model,
                gpu_vram_mib: metrics.gpu_vram_mib,
                cuda_driver_version: metrics.cuda_driver_version,
                gpu_arch: metrics.gpu_arch,
                cuda_checkpoint_available: metrics.cuda_checkpoint_available,
                trusted_tenant_scope: metrics.trusted_tenant_scope,
                host_zram: metrics.host_zram,
                surplus_telemetry: metrics.surplus_telemetry,
                rdma_topology_domain: normalize_rdma_topology_domain(metrics.rdma_topology_domain),
                attestation_public_key,
                unexpected_restart_count: 0,
                last_unexpected_restart_unix_ms: None,
            });
            self.indexes.node_by_id.insert(node.0.clone(), index);
        }
        if !metrics.recent_activity_sandboxes.is_empty() {
            let touched: HashSet<&str> = metrics
                .recent_activity_sandboxes
                .iter()
                .map(String::as_str)
                .collect();
            for sb in &mut self.state.sandboxes {
                if sb.observed == SandboxStateWire::Running
                    && sb.assigned_node.as_deref() == Some(node.0.as_str())
                    && touched.contains(sb.sandbox.as_str())
                    && sb.last_activity_unix_ms < now_unix_ms
                {
                    sb.last_activity_unix_ms = now_unix_ms;
                }
            }
        }
        self.bump_meta();
        Ok(Some(()))
    }

    fn try_renew_lease(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        self.ensure_indexes();
        let sb_key = (key.tenant.clone(), key.sandbox.as_str().to_owned());
        let &index = self
            .indexes
            .sandbox_by_key
            .get(&sb_key)
            .ok_or_else(|| ControlError::NotFound(key.clone()))?;
        let sandbox = &mut self.state.sandboxes[index];
        if sandbox.revision != expected_revision {
            return Err(ControlError::RevisionConflict {
                expected: expected_revision,
                actual: sandbox.revision,
            });
        }
        if matches!(
            sandbox.observed,
            SandboxStateWire::Stopped | SandboxStateWire::Failed
        ) {
            return Err(ControlError::InvalidNodeState(format!(
                "cannot renew lease for terminal sandbox in state {:?}",
                sandbox.observed
            )));
        }
        sandbox.lease.renew(extension_ms, now_unix_ms)?;
        sandbox.last_activity_unix_ms = now_unix_ms;
        sandbox.revision = sandbox.revision.saturating_add(1);
        let public = sandbox.to_public()?;
        self.bump_meta();
        Ok(Some(public))
    }
}

/// File-backed store for the single-node deployment and local recovery tests.
#[derive(Clone, Debug)]
pub struct FileStore {
    path: PathBuf,
}

impl FileStore {
    /// Creates a store rooted at one JSON state file.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the configured state path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl ControlStore for FileStore {
    fn load(&self) -> Result<ControlState, StoreError> {
        if !self.path.exists() {
            return Ok(ControlState::default());
        }
        let mut file = File::open(&self.path).map_err(StoreError::Io)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(StoreError::Io)?;
        serde_json::from_slice(&bytes).map_err(StoreError::Serialization)
    }

    fn save(&mut self, state: &ControlState) -> Result<(), StoreError> {
        if let Some(parent) = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(StoreError::Io)?;
        }
        let temporary = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(state).map_err(StoreError::Serialization)?;
        let mut options = OpenOptions::new();
        options.create(true).truncate(true).write(true);
        let mut file = options.open(&temporary).map_err(StoreError::Io)?;
        file.write_all(&bytes).map_err(StoreError::Io)?;
        file.sync_all().map_err(StoreError::Io)?;
        drop(file);
        fs::rename(&temporary, &self.path).map_err(StoreError::Io)?;
        #[cfg(unix)]
        if let Some(parent) = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(StoreError::Io)?;
        }
        Ok(())
    }
}

/// Serializable control-plane state. The representation is intentionally
/// backend-neutral so it can later be mapped to a transactional database.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ControlState {
    version: u32,
    #[serde(default)]
    store_revision: u64,
    pub sandboxes: Vec<PersistedSandbox>,
    pub operations: Vec<PersistedOperation>,
    pub idempotency: Vec<PersistedIdempotency>,
    pub nodes: Vec<PersistedNode>,
    #[serde(default)]
    pub exec_requests: Vec<PersistedExecRequest>,
    #[serde(default)]
    pub exec_results: Vec<PersistedExecResult>,
    #[serde(default)]
    pub audit_events: Vec<AuditEvent>,
    #[serde(default)]
    pub autoscaler: autoscaler::PersistedAutoscalerState,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub templates: Vec<TemplateRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checkpoints: Vec<CheckpointRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_keys: Vec<ApiKeyRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub releases: Vec<ReleaseManifest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rollouts: Vec<RolloutRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ServiceRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service_revisions: Vec<ServiceRevision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service_replicas: Vec<ServiceReplica>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exchanges: Vec<ExchangeRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub private_networks: Vec<PrivateNetworkRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeRecord>,
    /// Active and rotated node/control Ed25519 attestation public keys for
    /// offline verification (never contains private key material).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attestation_keys: Vec<AttestationPublicKey>,
    next_sequence: u64,
}

/// Durable audit record for controller and worker actions.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: String,
    pub at_unix_ms: u64,
    pub tenant: String,
    pub sandbox: String,
    pub action: String,
    pub actor: String,
    pub operation_id: Option<String>,
    pub details: serde_json::Value,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedSandbox {
    pub tenant: String,
    pub sandbox: String,
    pub spec: PersistedSpec,
    pub desired: DesiredState,
    pub observed: SandboxStateWire,
    pub runtime_generation: u64,
    pub fence_token: u64,
    pub assigned_node: Option<String>,
    pub checkpoint: Option<CheckpointRef>,
    pub lease: LeaseRecord,
    pub revision: u64,
    #[serde(default)]
    pub policy: SandboxPolicy,
    #[serde(default)]
    pub last_activity_unix_ms: u64,
    #[serde(default)]
    pub pending_assignment: bool,
    /// Last worker-reported restore outcome (`memory` vs `disk` + fallback reason),
    /// attached dynamically by the control server on sandbox read responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_outcome: Option<RestoreOutcome>,
}

impl PersistedSandbox {
    /// Converts a freshly returned [`SandboxRecord`] into its persisted view
    /// without an extra repository round-trip.
    #[must_use]
    pub fn from_record(record: &SandboxRecord) -> Self {
        Self {
            tenant: record.key.tenant.clone(),
            sandbox: record.key.sandbox.as_str().to_owned(),
            spec: PersistedSpec::from_spec(&record.spec),
            desired: record.desired,
            observed: SandboxStateWire::from(record.observed),
            runtime_generation: record.runtime_generation,
            fence_token: record.fence_token,
            assigned_node: record.assigned_node.as_ref().map(|n| n.as_str().to_owned()),
            checkpoint: record.checkpoint.clone(),
            lease: record.lease.clone(),
            revision: record.revision,
            policy: record.policy.clone(),
            last_activity_unix_ms: record.last_activity_unix_ms,
            pending_assignment: false,
            restore_outcome: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedSpec {
    pub image_ref: String,
    pub vcpu_count: u8,
    pub memory_mib: u32,
    pub hard_ttl_ms: Option<u64>,
    pub lease_ttl_ms: Option<u64>,
    pub renewal_window_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedOperation {
    pub id: String,
    pub kind: OperationKind,
    pub tenant: String,
    pub sandbox: String,
    pub phase: OperationPhase,
    pub generation: u64,
    pub fence_token: u64,
    pub command: Option<NodeCommandKind>,
    pub error: Option<String>,
    /// Authoritative Unix timestamp (ms) when this operation reached a terminal
    /// phase (`Succeeded` or `Failed`), enabling `prune_history` and rollout SLO
    /// windowing even when `external_audit_sink` disables in-memory `audit_events`
    /// (Issue #145).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_at_unix_ms: Option<u64>,
    /// Optional worker node associated with this operation, enabling cohort-scoped
    /// `evaluate_rollout_slo` attribution independent of in-memory `audit_events`
    /// (Issue #145).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedIdempotency {
    pub tenant: String,
    pub key: String,
    pub operation_id: String,
}

/// Maximum number of locally cached artifact affinity keys persisted per node.
pub const MAX_NODE_CACHED_ARTIFACTS: usize = 256;
const MAX_AFFINITY_KEY_BYTES: usize = 256;

/// Formats a canonical checkpoint/Golden Snapshot cache-affinity key.
#[must_use]
pub fn format_checkpoint_affinity_key(source_sandbox: &str, checkpoint_id: &str) -> String {
    format!("cp:{source_sandbox}/{checkpoint_id}")
}

/// Formats a canonical CAS blob cache-affinity key (`cas:<64-lower-hex>`) from
/// a raw digest, `sha256:<hex>`, or `cas://<hex>` image reference.
#[must_use]
pub fn format_cas_affinity_key(image_or_digest: &str) -> Option<String> {
    let trimmed = image_or_digest.trim();
    let rest = trimmed
        .strip_prefix("cas://")
        .or_else(|| trimmed.strip_prefix("cas:"))
        .unwrap_or(trimmed);
    let hex = rest.strip_prefix("sha256:").unwrap_or(rest);
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("cas:{}", hex.to_ascii_lowercase()))
    } else {
        None
    }
}

/// Formats a canonical task/batch sticky-placement affinity key (`affinity:<key>`)
/// for CHBL routing (e.g. RL `task_id` / GRPO rollout groups).
#[must_use]
pub fn format_task_affinity_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let key = if trimmed.starts_with("affinity:")
        || trimmed.starts_with("cp:")
        || trimmed.starts_with("cas:")
        || trimmed.starts_with("path:")
        || trimmed.starts_with("tmpl:")
    {
        trimmed.to_owned()
    } else {
        format!("affinity:{trimmed}")
    };
    if key.len() <= MAX_AFFINITY_KEY_BYTES {
        Some(key)
    } else {
        // Deterministically fold overly long keys to stay within MAX_AFFINITY_KEY_BYTES.
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in key.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        Some(format!("affinity:h{h:016x}"))
    }
}

/// Formats a canonical cache-affinity key (`path:<normalized_path>`) for a
/// direct POSIX `.ext4` rootfs path (e.g. `/mnt/shared/swe/task-42.ext4`) so
/// concurrent rollouts sharing the same base image converge onto the same CHBL
/// Home nodes. Returns `None` for non-absolute paths or the generic `/rootfs.ext4`.
#[must_use]
pub fn format_rootfs_path_affinity_key(image_ref: &str) -> Option<String> {
    let trimmed = image_ref.trim();
    if !trimmed.starts_with('/')
        || trimmed == "/"
        || trimmed == "/rootfs.ext4"
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return None;
    }
    let key = format!("path:{trimmed}");
    if key.len() <= MAX_AFFINITY_KEY_BYTES {
        Some(key)
    } else {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in trimmed.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        Some(format!("path:h{h:016x}"))
    }
}

/// Sanitizes, sorts, deduplicates, and bounds a node's reported cached artifact
/// affinity keys for deterministic heartbeat equality and bounded storage.
#[must_use]
pub fn normalize_cached_artifacts(keys: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = keys
        .into_iter()
        .filter_map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.len() > MAX_AFFINITY_KEY_BYTES
                || trimmed.bytes().any(|b| b.is_ascii_control())
            {
                return None;
            }
            Some(trimmed.to_owned())
        })
        .collect();
    out.sort();
    out.dedup();
    out.truncate(MAX_NODE_CACHED_ARTIFACTS);
    out
}

/// Maximum number of intra-cluster peer artifact server URLs attached per
/// dispatched node command.
pub const MAX_PEER_HINTS: usize = 4;

/// Validates and normalizes an intra-cluster peer artifact server advertise URL
/// (`http://host:port` or `https://host:port`). Rejects malformed URLs, embedded
/// credentials, paths, query strings, fragments, and control characters.
#[must_use]
pub fn normalize_peer_advertise_addr(raw: Option<String>) -> Option<String> {
    let raw = raw?;
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    if rest.is_empty()
        || rest.contains('@')
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Validates and normalizes an advertised worker encrypted East-West mesh
/// socket address (`host:port` or `[ipv6]:port`, rejecting control characters
/// or URL schemes).
#[must_use]
pub fn normalize_mesh_advertise_addr(raw: Option<String>) -> Option<String> {
    let raw = raw?;
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || !trimmed.contains(':')
        || trimmed.contains("://")
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Computes a deterministic 64-bit Rendezvous (HRW — Highest Random Weight)
/// affinity score for `(artifact_key, node_id)`.
///
/// Used by Consistent Hashing with Bounded Loads (CHBL) scheduling and
/// targeted Home-node template pre-warming so all requests for a cold or hot
/// template deterministically converge onto the same ordered Home ring
/// `[Home #1, Home #2, ...]` without cross-replica shared state and with
/// minimal key disruption (`1/N`) on cluster scale-out.
#[must_use]
pub fn hrw_affinity_score(artifact_key: &str, node_id: &str) -> u64 {
    // 64-bit FNV-1a over `(artifact_key, 0x00, node_id)` followed by SplitMix64
    // avalanche mixing so adjacent node names (`node-1`, `node-2`) disperse uniformly.
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut h = FNV_OFFSET;
    for byte in artifact_key.as_bytes() {
        h ^= u64::from(*byte);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h ^= 0xff_u64;
    h = h.wrapping_mul(FNV_PRIME);
    for byte in node_id.as_bytes() {
        h ^= u64::from(*byte);
        h = h.wrapping_mul(FNV_PRIME);
    }
    // SplitMix64 finalizer
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Returns the deterministic CHBL Home-ring node order (`[Home #1, Home #2, ...]`)
/// for `artifact_key` over `nodes`, sorted by descending [`hrw_affinity_score`].
#[must_use]
pub fn rank_nodes_for_artifact_chbl(nodes: &[NodeCapacityView], artifact_key: &str) -> Vec<String> {
    let mut scored: Vec<(u64, &str)> = nodes
        .iter()
        .map(|node| (hrw_affinity_score(artifact_key, &node.id), node.id.as_str()))
        .collect();
    scored.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(right.1)));
    scored.into_iter().map(|(_, id)| id.to_owned()).collect()
}

/// Derives priority-ordered cache-affinity keys for placing `sandbox`.
///
/// Earlier keys carry higher preference:
/// 1. Exact target checkpoint (explicit restore `checkpoint_id` or persisted
///    `sandbox.checkpoint`)
/// 2. Template or profile Golden Snapshot (`cp:<source>/<checkpoint>`)
/// 3. Content-addressed base rootfs (`cas:<sha256>`)
#[must_use]
pub fn sandbox_preferred_artifacts(
    sandbox: &PersistedSandbox,
    override_checkpoint_id: Option<&str>,
    profiles: Option<&ProfileCatalog>,
) -> Vec<String> {
    let mut keys = Vec::new();
    let mut push_unique = |key: String| {
        if !keys.contains(&key) {
            keys.push(key);
        }
    };

    if let Some(cp_id) = override_checkpoint_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let source = sandbox
            .checkpoint
            .as_ref()
            .filter(|cp| cp.checkpoint_id == cp_id)
            .map_or(sandbox.sandbox.as_str(), |cp| cp.source_sandbox.as_str());
        push_unique(format_checkpoint_affinity_key(source, cp_id));
    } else if let Some(cp) = &sandbox.checkpoint {
        push_unique(format_checkpoint_affinity_key(
            &cp.source_sandbox,
            &cp.checkpoint_id,
        ));
    } else if let Some(golden) = &sandbox.policy.template_snapshot {
        push_unique(format_checkpoint_affinity_key(
            &golden.source_sandbox,
            &golden.checkpoint_id,
        ));
    } else if let Some(catalog) = profiles {
        if let Some(profile_name) = sandbox.policy.profile.as_deref() {
            if let Some(golden) = catalog
                .get(profile_name)
                .and_then(|profile| profile.golden_snapshot.as_ref())
            {
                push_unique(format_checkpoint_affinity_key(
                    &golden.source_sandbox,
                    &golden.checkpoint_id,
                ));
            }
        } else if sandbox.policy.template.is_none()
            && let Some(default_profile) = catalog.get("default")
            && let Some(golden) = &default_profile.golden_snapshot
            && sandbox.spec.vcpu_count == default_profile.default_vcpu_count
            && sandbox.spec.memory_mib == default_profile.default_memory_mib
        {
            push_unique(format_checkpoint_affinity_key(
                &golden.source_sandbox,
                &golden.checkpoint_id,
            ));
        }
    }

    if let Some(raw_affinity) = sandbox.policy.affinity_key.as_deref()
        && let Some(task_key) = format_task_affinity_key(raw_affinity)
    {
        push_unique(task_key);
    }

    if let Some(cas_key) = format_cas_affinity_key(&sandbox.spec.image_ref) {
        push_unique(cas_key);
    } else if let Some(path_key) = format_rootfs_path_affinity_key(&sandbox.spec.image_ref) {
        push_unique(path_key);
    }
    if let Some(harness) = &sandbox.policy.resolved_harness
        && let Some(cas_key) = format_cas_affinity_key(&harness.artifact_ref)
    {
        push_unique(cas_key);
    }

    if let Some(tmpl_name) = sandbox.policy.template.as_deref()
        && !tmpl_name.trim().is_empty()
    {
        push_unique(format!("tmpl:{}", tmpl_name.trim()));
    }

    keys
}

/// Extended worker-node capacity, pool membership, pressure, preemption, and live
/// ingress telemetry sent on heartbeats.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeHeartbeatMetrics {
    /// Effective schedulable vCPU capacity (includes host overcommit ratio; `0` = soft-cordon).
    pub capacity_cpu: u32,
    /// Effective schedulable memory in MiB (includes host overcommit ratio; `0` = soft-cordon).
    pub capacity_memory_mib: u64,
    /// Physical 1:1 vCPU baseline before overcommit (`0` = same as `capacity_cpu`).
    #[serde(default)]
    pub physical_cpu: u32,
    /// Physical 1:1 schedulable memory baseline in MiB before overcommit (`0` = same as `capacity_memory_mib`).
    #[serde(default)]
    pub physical_memory_mib: u64,
    /// Live host physical memory utilization percentage (`0..=100`, `0` = unreported).
    #[serde(default)]
    pub host_memory_used_pct: u8,
    /// Live host physical CPU utilization percentage (`0..=100`, `0` = unreported).
    #[serde(default)]
    pub host_cpu_used_pct: u8,
    /// Whether the cloud host received a preemption/termination notice (e.g. GCP Spot metadata).
    #[serde(default)]
    pub preempting: bool,
    /// Worker pool identifier co-locating hosts with their same-region object store and edge proxy.
    #[serde(default = "default_pool_id")]
    pub pool: String,
    /// Optional cloud availability zone (e.g. `"us-east-1a"`), used to keep
    /// ordinary Peer CAS cache-acceleration fetches strictly within one AZ (Issue #85).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_zone: Option<String>,
    /// Cluster node role (`Compute` default vs. dedicated Tier-2 `CacheOnly`).
    #[serde(default, skip_serializing_if = "NodeRole::is_default")]
    pub role: NodeRole,
    /// Sandbox IDs currently serving active ingress streams (HTTP/WS/VNC/PTY) on this host.
    #[serde(default)]
    pub active_ingress_sandboxes: Vec<String>,
    /// Sandbox IDs that observed real data-plane I/O (`exec`/`fs`/`pty`/HTTP/WS bytes) since
    /// the previous worker heartbeat, used to refresh `last_activity_unix_ms` in one batch
    /// without per-request control-plane writes.
    #[serde(default)]
    pub recent_activity_sandboxes: Vec<String>,
    /// Sorted, deduplicated local cache-affinity keys (`cp:<sandbox>/<id>`, `cas:<sha256>`)
    /// ready on this host for zero-download template launches and checkpoint restores.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cached_artifacts: Vec<String>,
    /// Reachable intra-cluster HTTP/HTTPS base URL (`http(s)://host:port`) of this
    /// worker's read-only Peer CAS server, used to populate `peer_hints` for sibling nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_advertise_addr: Option<String>,
    /// Reachable encrypted East-West private mesh listener address (`host:port`)
    /// advertised by this worker node (`#87`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_advertise_addr: Option<String>,
    /// Immutable release identifier currently running on this worker (ADR-012).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release_id: String,
    /// Semantic version / build identifier of `mabox-node-agent`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub agent_version: String,
    /// Staged runtime compatibility classes (`compat_class_id`) loadable on this worker.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_compat_classes: Vec<String>,
    /// Whether this worker runs `mabox-vm-shim` and supports zero-pause agent reattach.
    #[serde(default)]
    pub reattach_capable: bool,
    /// Ordered isolation tiers offered by this worker (empty = legacy `["micro_vm"]`, ADR-014).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub isolation_classes: Vec<IsolationClass>,
    /// Orthogonal runtime capabilities offered by this worker (empty = legacy `MicroVM` set, ADR-014).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<RuntimeCapability>,
    /// Effective schedulable CPU capacity in millicores (`0` = derive from `capacity_cpu * 1000`).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub capacity_cpu_millicores: u64,
    /// Schedulable NVIDIA GPU slots on this worker (`0` = CPU-only).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub capacity_gpus: u32,
    /// GPU model advertised by this worker (e.g. `"nvidia-l4"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_model: Option<String>,
    /// Per-GPU VRAM capacity in MiB (`0` = unreported).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub gpu_vram_mib: u32,
    /// Host NVIDIA driver version (e.g. `"550.54.15"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cuda_driver_version: Option<String>,
    /// Canonical NVIDIA GPU compute architecture (e.g. `"sm_89"`, `"sm_90"`; #93).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_arch: Option<String>,
    /// Whether this worker probed usable NVIDIA `cuda-checkpoint` support (driver R550+; #93).
    #[serde(default, skip_serializing_if = "is_false")]
    pub cuda_checkpoint_available: bool,
    /// Optional single-tenant ownership lock enabling `IsolationClass::Container`
    /// for that tenant without exposing shared host kernels cross-tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_tenant_scope: Option<String>,
    /// Optional host-level Linux `zram` compressed-RAM swap pool telemetry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_zram: Option<HostZramStatus>,
    /// Optional single-host `R + S` surplus oversubscription partition telemetry (Issue #235).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surplus_telemetry: Option<HostSurplusTelemetry>,
    /// Optional RDMA / switch fabric topology domain for atomic Multi-Node Gang
    /// placement (Issue #234; falls back to `availability_zone` when unset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdma_topology_domain: Option<String>,
    /// Optional host Ed25519 public key advertised for verifying execution and
    /// checkpoint attestation receipts (NEVER contains private key material).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_public_key: Option<AttestationPublicKey>,
}

/// Normalizes an optional RDMA / switch topology domain label (trimmed non-empty).
#[must_use]
pub fn normalize_rdma_topology_domain(raw: Option<String>) -> Option<String> {
    raw.and_then(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

impl Default for NodeHeartbeatMetrics {
    fn default() -> Self {
        Self {
            capacity_cpu: 0,
            capacity_memory_mib: 0,
            physical_cpu: 0,
            physical_memory_mib: 0,
            host_memory_used_pct: 0,
            host_cpu_used_pct: 0,
            preempting: false,
            pool: default_pool_id(),
            availability_zone: None,
            role: NodeRole::Compute,
            active_ingress_sandboxes: Vec::new(),
            recent_activity_sandboxes: Vec::new(),
            cached_artifacts: Vec::new(),
            peer_advertise_addr: None,
            mesh_advertise_addr: None,
            release_id: String::new(),
            agent_version: String::new(),
            supported_compat_classes: Vec::new(),
            reattach_capable: false,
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
            host_zram: None,
            surplus_telemetry: None,
            rdma_topology_domain: None,
            attestation_public_key: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedNode {
    pub id: String,
    pub last_heartbeat_unix_ms: u64,
    pub capacity_cpu: u32,
    pub capacity_memory_mib: u64,
    #[serde(default)]
    pub physical_cpu: u32,
    #[serde(default)]
    pub physical_memory_mib: u64,
    #[serde(default)]
    pub host_memory_used_pct: u8,
    #[serde(default)]
    pub host_cpu_used_pct: u8,
    #[serde(default)]
    pub preempting: bool,
    #[serde(default = "default_pool_id")]
    pub pool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_zone: Option<String>,
    #[serde(default, skip_serializing_if = "NodeRole::is_default")]
    pub role: NodeRole,
    #[serde(default)]
    pub active_ingress_sandboxes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cached_artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_advertise_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_advertise_addr: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub agent_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_compat_classes: Vec<String>,
    #[serde(default)]
    pub lifecycle_state: NodeLifecycleState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_deadline_unix_ms: Option<u64>,
    #[serde(default)]
    pub reattach_capable: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub isolation_classes: Vec<IsolationClass>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<RuntimeCapability>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub capacity_cpu_millicores: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub capacity_gpus: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_model: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub gpu_vram_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cuda_driver_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_arch: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub cuda_checkpoint_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_tenant_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_zram: Option<HostZramStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surplus_telemetry: Option<HostSurplusTelemetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdma_topology_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_public_key: Option<AttestationPublicKey>,
    /// Cumulative unexpected restarts / fail-closed reattach count persisted
    /// independently of in-memory `audit_events` for `evaluate_rollout_slo`
    /// when `external_audit_sink` is active (Issue #145).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unexpected_restart_count: u64,
    /// Timestamp (ms) of the latest unexpected restart / fail-closed reattach.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_unexpected_restart_unix_ms: Option<u64>,
}

impl PersistedNode {
    /// Returns this node's normalized pool identifier (`"default"` when empty).
    #[must_use]
    pub fn pool_id(&self) -> &str {
        normalize_pool_id(&self.pool)
    }

    /// Derives a fail-closed [`mabox_core::fsm::node::GpuCheckpointCompatSpec`]
    /// for a GPU sandbox paused/snapshotted on this node when the node supports
    /// `cuda-checkpoint` and advertises valid driver + GPU architecture metadata.
    #[must_use]
    pub fn derive_gpu_checkpoint_compat(
        &self,
        gpu_count: u8,
    ) -> Option<mabox_core::fsm::node::GpuCheckpointCompatSpec> {
        if gpu_count == 0
            || !self.cuda_checkpoint_available
            || !normalize_runtime_capabilities(self.capabilities.clone())
                .contains(&RuntimeCapability::GpuMemoryCheckpoint)
        {
            return None;
        }
        let driver = self.cuda_driver_version.as_deref()?;
        let arch = self.gpu_arch.as_deref()?;
        mabox_core::fsm::node::GpuCheckpointCompatSpec::from_raw(
            driver,
            arch,
            self.gpu_vram_mib,
            gpu_count,
        )
    }
}

impl PersistedSandbox {
    /// Returns this sandbox's normalized pool identifier (`"default"` when empty).
    #[must_use]
    pub fn pool_id(&self) -> &str {
        normalize_pool_id(&self.policy.pool)
    }

    /// Returns `true` when `node_pool` matches this sandbox's primary pool or
    /// any configured fallback spillover pool.
    #[must_use]
    pub fn allows_pool(&self, node_pool: &str) -> bool {
        self.policy.allows_pool(node_pool)
    }

    /// Returns the effective CPU reservation in millicores (`policy.cpu_millicores`
    /// when set, otherwise `spec.vcpu_count * 1000`).
    #[must_use]
    pub fn effective_cpu_millicores(&self) -> u32 {
        effective_cpu_millicores(self.spec.vcpu_count, self.policy.cpu_millicores)
    }
}

impl SandboxRecord {
    /// Returns this sandbox's normalized pool identifier (`"default"` when empty).
    #[must_use]
    pub fn pool_id(&self) -> &str {
        normalize_pool_id(&self.policy.pool)
    }

    /// Returns `true` when `node_pool` matches this sandbox's primary pool or
    /// any configured fallback spillover pool.
    #[must_use]
    pub fn allows_pool(&self, node_pool: &str) -> bool {
        self.policy.allows_pool(node_pool)
    }
}

/// Real-time oversubscription-aware scheduling view for one registered worker node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct NodeCapacityView {
    pub id: String,
    #[serde(default = "default_pool_id")]
    pub pool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdma_topology_domain: Option<String>,
    #[serde(default, skip_serializing_if = "NodeRole::is_default")]
    pub role: NodeRole,
    pub last_heartbeat_unix_ms: u64,
    /// Effective schedulable vCPU capacity advertised by the node (includes any
    /// host `MABOX_CPU_OVERCOMMIT_RATIO`; `0` indicates soft-cordon).
    pub capacity_cpu: u32,
    /// Effective schedulable memory capacity in MiB advertised by the node
    /// (includes any host `MABOX_MEMORY_OVERCOMMIT_RATIO`; `0` indicates soft-cordon).
    pub capacity_memory_mib: u64,
    /// Physical 1:1 comfort-zone vCPU baseline (`capacity_cpu` when unreported).
    #[serde(default)]
    pub physical_cpu: u32,
    /// Physical 1:1 comfort-zone memory baseline in MiB (`capacity_memory_mib` when unreported).
    #[serde(default)]
    pub physical_memory_mib: u64,
    /// Live host physical RAM usage percentage (`0..=100`, `0` when unreported).
    #[serde(default)]
    pub host_memory_used_pct: u8,
    /// Live host physical CPU usage percentage (`0..=100`, `0` when unreported).
    #[serde(default)]
    pub host_cpu_used_pct: u8,
    /// True when the host reported an imminent Spot/cloud preemption notice.
    #[serde(default)]
    pub preempting: bool,
    /// Count of sandboxes on this node with live HTTP/WebSocket/VNC/PTY ingress streams.
    #[serde(default)]
    pub active_ingress_count: usize,
    /// Sum of vCPUs reserved by `Creating`/`Running` sandboxes assigned to this node.
    pub allocated_cpu: u32,
    /// Sum of guest memory (MiB) reserved by `Creating`/`Running` sandboxes on this node.
    pub allocated_memory_mib: u64,
    /// Remaining schedulable vCPUs (`capacity_cpu.saturating_sub(allocated_cpu)`).
    pub available_cpu: u32,
    /// Remaining schedulable memory in MiB.
    pub available_memory_mib: u64,
    /// Count of active (`Creating` or `Running`) sandboxes assigned to this node.
    pub active_sandboxes: u64,
    /// True when allocated workload currently spills past the 1:1 physical comfort zone
    /// into the mild overcommit sponge zone.
    #[serde(default)]
    pub overcommitted: bool,
    /// Whether the node is accepting new placements (`capacity > 0 && !preempting && lifecycle_state == Active`).
    pub schedulable: bool,
    /// Locally cached template/checkpoint artifact keys reported by this node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cached_artifacts: Vec<String>,
    /// Intra-cluster peer artifact server base URL advertised by this node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_advertise_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_advertise_addr: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub agent_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_compat_classes: Vec<String>,
    #[serde(default)]
    pub lifecycle_state: NodeLifecycleState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_deadline_unix_ms: Option<u64>,
    #[serde(default)]
    pub reattach_capable: bool,
    /// Effective isolation classes advertised by this worker (normalized non-empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub isolation_classes: Vec<IsolationClass>,
    /// Effective orthogonal capabilities advertised by this worker (normalized non-empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<RuntimeCapability>,
    /// Effective schedulable CPU capacity in millicores.
    #[serde(default)]
    pub capacity_cpu_millicores: u64,
    /// Allocated CPU reservation in millicores across active sandboxes.
    #[serde(default)]
    pub allocated_cpu_millicores: u64,
    /// Remaining schedulable CPU capacity in millicores.
    #[serde(default)]
    pub available_cpu_millicores: u64,
    /// Total schedulable GPU slots on this worker.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub capacity_gpus: u32,
    /// Allocated GPU slots across active sandboxes.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub allocated_gpus: u32,
    /// Remaining schedulable GPU slots.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub available_gpus: u32,
    /// Total schedulable GPU VRAM capacity across all GPUs on this worker in MiB.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub capacity_gpu_vram_mib: u64,
    /// Allocated GPU VRAM across active GPU sandboxes in MiB.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub allocated_gpu_vram_mib: u64,
    /// Remaining schedulable GPU VRAM budget in MiB.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub available_gpu_vram_mib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_model: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub gpu_vram_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cuda_driver_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_arch: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub cuda_checkpoint_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_tenant_scope: Option<String>,
    /// Optional host-level Linux `zram` compressed-RAM swap telemetry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_zram: Option<HostZramStatus>,
    /// Optional single-host `R + S` surplus oversubscription partition telemetry (Issue #235).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surplus_telemetry: Option<HostSurplusTelemetry>,
    /// Allocated CPU millicores across active CPU-only (`gpu_count == 0`) sandboxes on this node.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub allocated_surplus_cpu_millicores: u64,
    /// Allocated guest memory (MiB) across active CPU-only (`gpu_count == 0`) sandboxes on this node.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub allocated_surplus_memory_mib: u64,
    /// Optional active host Ed25519 attestation public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_public_key: Option<AttestationPublicKey>,
}

impl NodeCapacityView {
    /// Applies the incremental capacity delta of placing an active (`Creating` /
    /// `Running` / `Stopping`) `sandbox` onto this node, producing the exact
    /// same resource accounting as recomputing [`ControlState::node_capacities`].
    pub fn record_active_sandbox_allocation(&mut self, sandbox: &PersistedSandbox) {
        self.allocated_cpu = self
            .allocated_cpu
            .saturating_add(u32::from(sandbox.spec.vcpu_count));
        self.allocated_cpu_millicores = self
            .allocated_cpu_millicores
            .saturating_add(u64::from(sandbox.effective_cpu_millicores()));
        self.allocated_memory_mib = self
            .allocated_memory_mib
            .saturating_add(u64::from(sandbox.spec.memory_mib));
        if sandbox.policy.gpu_count == 0 {
            self.allocated_surplus_cpu_millicores = self
                .allocated_surplus_cpu_millicores
                .saturating_add(u64::from(sandbox.effective_cpu_millicores()));
            self.allocated_surplus_memory_mib = self
                .allocated_surplus_memory_mib
                .saturating_add(u64::from(sandbox.spec.memory_mib));
        }
        if sandbox.policy.gpu_vram_mib.is_none() {
            self.allocated_gpus = self
                .allocated_gpus
                .saturating_add(u32::from(sandbox.policy.gpu_count));
        }
        let sandbox_vram = mabox_core::fsm::node::effective_sandbox_gpu_vram_mib(
            sandbox.policy.gpu_count,
            sandbox.policy.gpu_vram_mib,
            self.gpu_vram_mib,
        );
        self.allocated_gpu_vram_mib = self.allocated_gpu_vram_mib.saturating_add(sandbox_vram);
        self.active_sandboxes = self.active_sandboxes.saturating_add(1);
        self.available_cpu = self.capacity_cpu.saturating_sub(self.allocated_cpu);
        self.available_cpu_millicores = self
            .capacity_cpu_millicores
            .saturating_sub(self.allocated_cpu_millicores);
        self.available_memory_mib = self
            .capacity_memory_mib
            .saturating_sub(self.allocated_memory_mib);
        self.available_gpus = self.capacity_gpus.saturating_sub(self.allocated_gpus);
        self.available_gpu_vram_mib = self
            .capacity_gpu_vram_mib
            .saturating_sub(self.allocated_gpu_vram_mib);
        let physical_cpu_millicores = u64::from(self.physical_cpu).saturating_mul(1_000);
        self.overcommitted = (physical_cpu_millicores > 0
            && self.allocated_cpu_millicores > physical_cpu_millicores)
            || (self.physical_memory_mib > 0
                && self.allocated_memory_mib > self.physical_memory_mib);
    }

    /// Projects this worker node onto the pure Sans-I/O
    /// [`mabox_core::fsm::node::GpuNodeCompatCandidate`] for fail-closed GPU
    /// checkpoint restore/fork compatibility validation (`INV-S15`).
    #[must_use]
    pub fn gpu_compat_candidate(&self) -> mabox_core::fsm::node::GpuNodeCompatCandidate {
        let has_gpu_memory_checkpoint_cap = self
            .effective_capabilities()
            .contains(&RuntimeCapability::GpuMemoryCheckpoint);
        mabox_core::fsm::node::GpuNodeCompatCandidate {
            has_gpu_memory_checkpoint_cap,
            cuda_checkpoint_available: self.cuda_checkpoint_available,
            driver_version: self.cuda_driver_version.clone(),
            gpu_arch: self.gpu_arch.clone(),
            gpu_vram_mib: self.gpu_vram_mib,
            available_gpus: self.available_gpus,
        }
    }
    /// Returns whether this worker supports `required_compat_class` (fail-closed
    /// when a non-empty compatibility class is required).
    #[must_use]
    pub fn supports_compat(&self, required_compat_class: Option<&str>) -> bool {
        let Some(req) = required_compat_class
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return true;
        };
        self.supported_compat_classes.iter().any(|c| c == req)
    }

    /// Returns this node's normalized isolation classes (legacy empty -> `[MicroVm]`).
    #[must_use]
    pub fn effective_isolation_classes(&self) -> Vec<IsolationClass> {
        normalize_isolation_classes(self.isolation_classes.clone())
    }

    /// Returns this node's normalized runtime capabilities (legacy empty -> `MicroVM` set).
    #[must_use]
    pub fn effective_capabilities(&self) -> Vec<RuntimeCapability> {
        normalize_runtime_capabilities(self.capabilities.clone())
    }

    /// Returns this node's effective remaining CPU millicores (deriving from
    /// whole-core `available_cpu * 1000` when millicore capacity was not populated).
    #[must_use]
    pub fn effective_available_cpu_millicores(&self) -> u64 {
        if self.capacity_cpu_millicores > 0 {
            self.available_cpu_millicores
        } else {
            u64::from(self.available_cpu).saturating_mul(1_000)
        }
    }

    /// Checks fail-closed isolation class, capability, cloud admission policy,
    /// and hard `Container` tenant gate independently of CPU/RAM headroom.
    #[must_use]
    pub fn supports_isolation_and_capabilities(
        &self,
        tenant: &str,
        isolation: &IsolationRequirement,
        cloud_policy: Option<&CloudIsolationPolicy>,
    ) -> Option<IsolationClass> {
        let mut eligible_classes = self.effective_isolation_classes();
        if let Some(cloud_policy) = cloud_policy {
            eligible_classes.retain(|cls| cloud_policy.allowed_classes.contains(cls));
            // Hard ADR-014 Container gate: in cloud mode, bare Linux containers
            // are strictly restricted to single-tenant dedicated nodes (whose
            // ownership lock can never be bypassed by another tenant) or
            // unscoped nodes inside explicitly declared trusted internal clusters.
            let container_allowed_for_tenant = match self.trusted_tenant_scope.as_deref() {
                Some(scope) => scope == tenant,
                None => cloud_policy.trusted_internal_cluster,
            };
            if !container_allowed_for_tenant {
                eligible_classes.retain(|&cls| cls != IsolationClass::Container);
            }
        }
        let effective_caps = self.effective_capabilities();
        isolation.resolve_matching_class(&eligible_classes, &effective_caps)
    }

    /// Evaluates full ADR-014 fail-closed eligibility (CPU millicores, memory,
    /// GPU count/model/driver, runtime capabilities, cloud allowed isolation
    /// classes, hard `Container` tenant gate, and `[min_class, max_class]`
    /// auto-upgrade matching). Returns the lowest matching [`IsolationClass`]
    /// on success, or `None` when the node cannot safely host `req`.
    #[must_use]
    pub fn match_isolation_and_resources(
        &self,
        req: &SchedulingRequirements<'_>,
    ) -> Option<IsolationClass> {
        if !self.supports_compat(req.required_compat_class) {
            return None;
        }
        if self.effective_available_cpu_millicores() < u64::from(req.cpu_millicores) {
            return None;
        }
        if self.available_memory_mib < req.memory_mib {
            return None;
        }
        if matches!(
            mabox_core::fsm::node::evaluate_gpu_host_surplus_admission(
                self.capacity_gpus,
                self.surplus_telemetry.as_ref(),
                self.allocated_surplus_cpu_millicores,
                self.allocated_surplus_memory_mib,
                req.gpu_count,
                req.cpu_millicores,
                req.memory_mib,
            ),
            SurplusPlacementDecision::OverflowToCpuOnlyPool(_)
        ) {
            return None;
        }
        if req.gpu_count != 0 {
            if !mabox_core::fsm::node::evaluate_gpu_vram_budget(
                self.capacity_gpus,
                self.gpu_vram_mib,
                self.allocated_gpus,
                self.allocated_gpu_vram_mib,
                req.gpu_count,
                req.gpu_vram_mib,
            ) {
                return None;
            }
            if let Some(wanted_model) = req.gpu_model.map(str::trim).filter(|s| !s.is_empty())
                && !self
                    .gpu_model
                    .as_deref()
                    .is_some_and(|actual| actual.eq_ignore_ascii_case(wanted_model))
            {
                return None;
            }
            if let Some(min_driver) = req.min_cuda_driver.map(str::trim).filter(|s| !s.is_empty())
                && !self
                    .cuda_driver_version
                    .as_deref()
                    .is_some_and(|actual| driver_version_satisfies(actual, min_driver))
            {
                return None;
            }
        }
        if let Some(gpu_cp) = req.gpu_checkpoint_compat {
            let candidate = self.gpu_compat_candidate();
            if mabox_core::fsm::node::evaluate_gpu_checkpoint_compat(gpu_cp, &candidate).is_err() {
                return None;
            }
        }
        self.supports_isolation_and_capabilities(req.tenant, &req.isolation, req.cloud_policy)
    }
}

fn resolve_eval_now(now_unix_ms: u64) -> u64 {
    if now_unix_ms > 0 {
        now_unix_ms
    } else {
        unix_now_ms()
    }
}

impl ControlState {
    /// Returns sandbox IDs currently serving live ingress streams (HTTP/WS/VNC/PTY)
    /// across all registered worker nodes.
    #[must_use]
    pub fn active_ingress_sandbox_ids(&self) -> HashSet<&str> {
        self.active_ingress_sandbox_ids_at(0, 0)
    }

    /// Returns sandbox IDs with live ingress reported by fresh worker nodes
    /// (`max_heartbeat_age_ms == 0` disables freshness filtering).
    #[must_use]
    pub fn active_ingress_sandbox_ids_at(
        &self,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> HashSet<&str> {
        let mut active = HashSet::new();
        for node in &self.nodes {
            if max_heartbeat_age_ms > 0
                && now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms) > max_heartbeat_age_ms
            {
                continue;
            }
            for sandbox_id in &node.active_ingress_sandboxes {
                // Only honor ingress reported by the sandbox's currently assigned node
                // so a dead/old worker's stale report cannot pin a migrated sandbox forever.
                if self.sandboxes.iter().any(|sb| {
                    sb.sandbox == *sandbox_id
                        && sb.assigned_node.as_deref() == Some(node.id.as_str())
                }) {
                    active.insert(sandbox_id.as_str());
                }
            }
        }
        active
    }

    /// Returns the set of `(tenant, sandbox)` keys that currently have an active
    /// in-flight `Exec` operation (`Pending` or `Running`) matching the sandbox's
    /// current `(generation, fence_token)` OR an active ingress stream reported by
    /// their assigned worker node.
    #[must_use]
    pub fn busy_sandbox_keys(&self) -> HashSet<(&str, &str)> {
        self.busy_sandbox_keys_at(0, 0)
    }

    /// Freshness-aware variant of [`Self::busy_sandbox_keys`].
    #[must_use]
    pub fn busy_sandbox_keys_at(
        &self,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> HashSet<(&str, &str)> {
        let mut busy: HashSet<(&str, &str)> = self
            .operations
            .iter()
            .filter(|op| {
                op.kind == OperationKind::Exec
                    && matches!(op.phase, OperationPhase::Pending | OperationPhase::Running)
            })
            .filter(|op| {
                self.sandboxes.iter().any(|sb| {
                    sb.tenant == op.tenant
                        && sb.sandbox == op.sandbox
                        && sb.runtime_generation == op.generation
                        && sb.fence_token == op.fence_token
                })
            })
            .map(|op| (op.tenant.as_str(), op.sandbox.as_str()))
            .collect();
        let active_ingress = self.active_ingress_sandbox_ids_at(now_unix_ms, max_heartbeat_age_ms);
        if !active_ingress.is_empty() {
            for sb in &self.sandboxes {
                if active_ingress.contains(sb.sandbox.as_str()) {
                    busy.insert((sb.tenant.as_str(), sb.sandbox.as_str()));
                }
            }
        }
        busy
    }

    /// Returns `(tenant, sandbox)` keys that have ANY in-flight (`Pending`/`Running`)
    /// lifecycle or exec operation matching the sandbox's current `(generation, fence_token)`.
    #[must_use]
    pub(crate) fn in_flight_sandbox_keys(&self) -> HashSet<(&str, &str)> {
        self.operations
            .iter()
            .filter(|op| matches!(op.phase, OperationPhase::Pending | OperationPhase::Running))
            .filter(|op| {
                self.sandboxes.iter().any(|sb| {
                    sb.tenant == op.tenant
                        && sb.sandbox == op.sandbox
                        && sb.runtime_generation == op.generation
                        && sb.fence_token == op.fence_token
                })
            })
            .map(|op| (op.tenant.as_str(), op.sandbox.as_str()))
            .collect()
    }

    /// Computes oversubscription-aware allocated and remaining capacity for every
    /// registered node. Paused, stopped, and failed sandboxes do not consume active
    /// runtime slots (especially with `evict_on_pause`).
    #[must_use]
    pub fn node_capacities(&self) -> Vec<NodeCapacityView> {
        compute_node_capacities(&self.nodes, &self.sandboxes)
    }

    /// Computes [`Self::node_capacities`] and overlays any live optimistic
    /// in-flight affinity keys without cloning [`ControlState`].
    #[must_use]
    pub fn node_capacities_with_in_flight(
        &self,
        in_flight: Option<&InFlightAffinityHub>,
        now_unix_ms: u64,
    ) -> Vec<NodeCapacityView> {
        let mut capacities = self.node_capacities();
        if let Some(hub) = in_flight {
            hub.apply_to_node_capacities(&mut capacities, now_unix_ms);
        }
        capacities
    }

    /// Returns running sandboxes whose [`SandboxPolicy::dormant_idle_ms`]
    /// timeout has elapsed, whose hard lease has not expired, and that have no
    /// active ingress connections on their assigned node (ADR-014 Decision 4).
    ///
    /// Nodes still verify that no background guest processes are running before
    /// quiescing `Running -> Dormant` (falling back to `Paused` otherwise).
    #[must_use]
    pub fn dormant_candidates(&self, now_unix_ms: u64) -> Vec<&PersistedSandbox> {
        // Exclude sandboxes with in-flight Exec ops or fresh active ingress
        // (ignoring stale node heartbeats older than 60s).
        let busy = self.busy_sandbox_keys_at(now_unix_ms, 60_000);
        self.sandboxes
            .iter()
            .filter(|sandbox| {
                let Some(idle_ms) = sandbox.policy.dormant_idle_ms else {
                    return false;
                };
                if sandbox.desired != DesiredState::Running
                    || sandbox.observed != SandboxStateWire::Running
                    || sandbox.lease.is_hard_expired_at(now_unix_ms)
                {
                    return false;
                }
                if now_unix_ms < sandbox.last_activity_unix_ms.saturating_add(idle_ms) {
                    return false;
                }
                if busy.contains(&(sandbox.tenant.as_str(), sandbox.sandbox.as_str())) {
                    return false;
                }
                true
            })
            .collect()
    }

    /// Selects a schedulable fresh node able to fit `(vcpu_count, memory_mib)` using
    /// the requested [`SchedulerStrategy`], optionally restricted to `pool` and
    /// `required_compat_class` (ADR-012).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn select_node_for_spec_with_strategy_in_pool_and_compat(
        &self,
        vcpu_count: u32,
        memory_mib: u64,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        strategy: SchedulerStrategy,
        pool: Option<&str>,
        required_compat_class: Option<&str>,
    ) -> Option<NodeCapacityView> {
        self.select_node_for_spec_with_affinity_in_pool_and_compat(
            vcpu_count,
            memory_mib,
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            pool,
            &[],
            required_compat_class,
        )
    }

    /// Selects a schedulable fresh node able to fit `(vcpu_count, memory_mib)` using
    /// the requested [`SchedulerStrategy`], optionally restricted to `pool`, with
    /// **soft cache affinity** toward nodes already holding `preferred_artifacts`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn select_node_for_spec_with_affinity_in_pool(
        &self,
        vcpu_count: u32,
        memory_mib: u64,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        strategy: SchedulerStrategy,
        pool: Option<&str>,
        preferred_artifacts: &[String],
    ) -> Option<NodeCapacityView> {
        self.select_node_for_spec_with_affinity_in_pool_and_compat(
            vcpu_count,
            memory_mib,
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            pool,
            preferred_artifacts,
            None,
        )
    }

    /// Selects a schedulable fresh node able to fit `(vcpu_count, memory_mib)` using
    /// the requested [`SchedulerStrategy`], optionally restricted to `pool` and
    /// `required_compat_class` (ADR-012), with **soft cache affinity** toward nodes
    /// already holding `preferred_artifacts`.
    ///
    /// Soft affinity never overrides physical capacity health or compat class:
    /// 1. Nodes that fit inside the 1:1 physical comfort zone always beat
    ///    overcommitted sponge nodes.
    /// 2. Inside the 1:1 comfort zone, nodes matching an earlier (higher-priority)
    ///    key in `preferred_artifacts` beat colder nodes, then tie-break via
    ///    `strategy` (`MostLoaded` / `LeastLoaded`).
    /// 3. Inside the overcommit sponge zone, lower `host_memory_used_pct` comes
    ///    first to protect against host OOM, followed by `preferred_artifacts`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn select_node_for_spec_with_affinity_in_pool_and_compat(
        &self,
        vcpu_count: u32,
        memory_mib: u64,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        strategy: SchedulerStrategy,
        pool: Option<&str>,
        preferred_artifacts: &[String],
        required_compat_class: Option<&str>,
    ) -> Option<NodeCapacityView> {
        let req = SchedulingRequirements {
            tenant: DEFAULT_TENANT,
            cpu_millicores: vcpu_count.saturating_mul(1_000),
            memory_mib,
            gpu_count: 0,
            gpu_vram_mib: None,
            gpu_scheduling_class: mabox_core::fsm::node::GpuSchedulingClass::Interactive,
            gpu_model: None,
            min_cuda_driver: None,
            isolation: IsolationRequirement::default(),
            required_compat_class,
            gpu_checkpoint_compat: None,
            cloud_policy: None,
            anti_affinity: None,
            exclude_sandbox: None,
        };
        self.select_node_for_requirements(
            &req,
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            pool,
            preferred_artifacts,
        )
    }

    /// Collects active peer placements in the same `(tenant, anti_affinity_key)`
    /// group, optionally excluding `exclude_sandbox` itself.
    #[must_use]
    pub fn active_anti_affinity_peers(
        &self,
        tenant: &str,
        anti_affinity_key: &str,
        exclude_sandbox: Option<&str>,
    ) -> Vec<mabox_core::fsm::postgres_ha::PlacedPeer> {
        let normalized_key = anti_affinity_key.trim();
        let node_az_by_id: HashMap<&str, Option<&str>> = self
            .nodes
            .iter()
            .map(|n| (n.id.as_str(), n.availability_zone.as_deref()))
            .collect();
        self.sandboxes
            .iter()
            .filter_map(|sb| {
                if sb.tenant != tenant {
                    return None;
                }
                if exclude_sandbox == Some(sb.sandbox.as_str()) {
                    return None;
                }
                if !matches!(
                    sb.observed,
                    SandboxStateWire::Creating
                        | SandboxStateWire::Running
                        | SandboxStateWire::Stopping
                        | SandboxStateWire::Dormant
                ) {
                    return None;
                }
                let node_id = sb.assigned_node.as_deref()?;
                let peer_key = sb
                    .policy
                    .anti_affinity
                    .as_ref()
                    .map(AntiAffinityPolicy::normalized_key)?;
                if peer_key != normalized_key {
                    return None;
                }
                let az = node_az_by_id
                    .get(node_id)
                    .and_then(|opt| opt.map(str::to_owned));
                Some(mabox_core::fsm::postgres_ha::PlacedPeer {
                    node_id: node_id.to_owned(),
                    availability_zone: az,
                })
            })
            .collect()
    }

    /// Selects the optimal schedulable fresh node satisfying full ADR-014
    /// [`SchedulingRequirements`] (fail-closed isolation floor/ceiling,
    /// orthogonal runtime capabilities, sub-core CPU millicores, GPU slots/model/driver,
    /// hard `Container` tenant gate, cloud isolation policy, and cross-node /
    /// cross-AZ anti-affinity) with CHBL soft cache affinity.
    ///
    /// When multiple isolation classes satisfy an `AutoUpgrade` workload, prefers
    /// the lowest valid class first (cost-optimal while respecting the security
    /// floor), then enforces anti-affinity spread, comfort-zone, cache-affinity,
    /// CHBL, and strategy tie-breaks.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn select_node_for_requirements(
        &self,
        req: &SchedulingRequirements<'_>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        strategy: SchedulerStrategy,
        pool: Option<&str>,
        preferred_artifacts: &[String],
    ) -> Option<NodeCapacityView> {
        self.select_node_for_requirements_with_in_flight(
            req,
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            pool,
            preferred_artifacts,
            None,
        )
    }

    /// Like [`Self::select_node_for_requirements`], overlaying optional
    /// [`InFlightAffinityHub`] keys directly onto computed node capacities
    /// without cloning [`ControlState`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn select_node_for_requirements_with_in_flight(
        &self,
        req: &SchedulingRequirements<'_>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        strategy: SchedulerStrategy,
        pool: Option<&str>,
        preferred_artifacts: &[String],
        in_flight: Option<&InFlightAffinityHub>,
    ) -> Option<NodeCapacityView> {
        let capacities = self.node_capacities_with_in_flight(in_flight, now_unix_ms);
        self.select_node_for_requirements_from_capacities(
            &capacities,
            req,
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            pool,
            preferred_artifacts,
        )
    }

    /// Like [`Self::select_node_for_requirements`], operating against a
    /// precomputed `capacities` slice to avoid repeated `O(N)` capacity scans
    /// in batch placement loops.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn select_node_for_requirements_from_capacities(
        &self,
        capacities: &[NodeCapacityView],
        req: &SchedulingRequirements<'_>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        strategy: SchedulerStrategy,
        pool: Option<&str>,
        preferred_artifacts: &[String],
    ) -> Option<NodeCapacityView> {
        let existing_peers = req.anti_affinity.map(|aa| {
            self.active_anti_affinity_peers(req.tenant, aa.normalized_key(), req.exclude_sandbox)
        });
        select_node_for_requirements_from_capacities_and_peers(
            capacities,
            existing_peers.as_deref(),
            req,
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            pool,
            preferred_artifacts,
        )
    }

    /// Selects a schedulable fresh node able to fit `(vcpu_count, memory_mib)` using
    /// the requested [`SchedulerStrategy`], optionally restricted to `pool`.
    /// Marks any single-node-only checkpoints (`Uploading` or `LocalOnly`) owned
    /// by permanently lost `node_id` as `CheckpointRemoteState::Failed`.
    /// Returns the number of affected checkpoints.
    pub fn fail_uploading_checkpoints_for_lost_node(
        &mut self,
        node_id: &str,
        reason: &str,
    ) -> usize {
        let mut updated = 0_usize;
        for cp in &mut self.checkpoints {
            if cp.remote_state.pinned_owner() == Some(node_id) {
                cp.remote_state = CheckpointRemoteState::Failed {
                    reason: reason.to_owned(),
                };
                cp.error = Some(reason.to_owned());
                updated += 1;
            }
        }
        updated
    }
}

/// Aggregated active resource accounting for one node.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct NodeResourceUsage {
    pub allocated_cpu: u32,
    pub allocated_cpu_millicores: u64,
    pub allocated_memory_mib: u64,
    pub allocated_gpus: u32,
    pub allocated_gpu_vram_mib: u64,
    pub active_sandboxes: u64,
    pub drain_blocking_sandboxes: u64,
    pub allocated_surplus_cpu_millicores: u64,
    pub allocated_surplus_memory_mib: u64,
}

impl NodeResourceUsage {
    pub(crate) fn record_active_sandbox(
        &mut self,
        vcpu_count: u8,
        memory_mib: u32,
        policy: &SandboxPolicy,
        per_gpu_vram: u32,
    ) {
        let effective_mc = u64::from(effective_cpu_millicores(vcpu_count, policy.cpu_millicores));
        let mem_mib = u64::from(memory_mib);
        self.allocated_cpu = self.allocated_cpu.saturating_add(u32::from(vcpu_count));
        self.allocated_cpu_millicores = self.allocated_cpu_millicores.saturating_add(effective_mc);
        self.allocated_memory_mib = self.allocated_memory_mib.saturating_add(mem_mib);
        if policy.gpu_count == 0 {
            self.allocated_surplus_cpu_millicores = self
                .allocated_surplus_cpu_millicores
                .saturating_add(effective_mc);
            self.allocated_surplus_memory_mib =
                self.allocated_surplus_memory_mib.saturating_add(mem_mib);
        }
        if policy.gpu_vram_mib.is_none() {
            self.allocated_gpus = self
                .allocated_gpus
                .saturating_add(u32::from(policy.gpu_count));
        }
        self.allocated_gpu_vram_mib = self.allocated_gpu_vram_mib.saturating_add(
            mabox_core::fsm::node::effective_sandbox_gpu_vram_mib(
                policy.gpu_count,
                policy.gpu_vram_mib,
                per_gpu_vram,
            ),
        );
        self.active_sandboxes = self.active_sandboxes.saturating_add(1);
    }
}

/// Projects one [`PersistedNode`] plus its pre-aggregated [`NodeResourceUsage`]
/// into a [`NodeCapacityView`].
#[must_use]
#[allow(clippy::too_many_lines)]
pub(crate) fn build_node_capacity_view(
    node: &PersistedNode,
    usage: NodeResourceUsage,
) -> NodeCapacityView {
    let NodeResourceUsage {
        allocated_cpu,
        allocated_cpu_millicores,
        allocated_memory_mib,
        allocated_gpus,
        allocated_gpu_vram_mib,
        active_sandboxes,
        drain_blocking_sandboxes,
        allocated_surplus_cpu_millicores,
        allocated_surplus_memory_mib,
    } = usage;
    let capacity_gpu_vram_mib =
        u64::from(node.capacity_gpus).saturating_mul(u64::from(node.gpu_vram_mib));
    let physical_cpu = if node.physical_cpu > 0 {
        node.physical_cpu
    } else {
        node.capacity_cpu
    };
    let physical_memory_mib = if node.physical_memory_mib > 0 {
        node.physical_memory_mib
    } else {
        node.capacity_memory_mib
    };
    let capacity_cpu_millicores = if node.capacity_cpu_millicores > 0 {
        node.capacity_cpu_millicores
    } else {
        u64::from(node.capacity_cpu).saturating_mul(1_000)
    };
    let physical_cpu_millicores = u64::from(physical_cpu).saturating_mul(1_000);
    let overcommitted = (physical_cpu_millicores > 0
        && allocated_cpu_millicores > physical_cpu_millicores)
        || (physical_memory_mib > 0 && allocated_memory_mib > physical_memory_mib);
    let isolation_classes = normalize_isolation_classes(node.isolation_classes.clone());
    let capabilities = normalize_runtime_capabilities(node.capabilities.clone());
    NodeCapacityView {
        id: node.id.clone(),
        pool: node.pool_id().to_owned(),
        availability_zone: node.availability_zone.clone(),
        rdma_topology_domain: node.rdma_topology_domain.clone(),
        role: node.role,
        last_heartbeat_unix_ms: node.last_heartbeat_unix_ms,
        capacity_cpu: node.capacity_cpu,
        capacity_memory_mib: node.capacity_memory_mib,
        physical_cpu,
        physical_memory_mib,
        host_memory_used_pct: node.host_memory_used_pct,
        host_cpu_used_pct: node.host_cpu_used_pct,
        preempting: node.preempting,
        active_ingress_count: node.active_ingress_sandboxes.len(),
        allocated_cpu,
        allocated_memory_mib,
        available_cpu: node.capacity_cpu.saturating_sub(allocated_cpu),
        available_memory_mib: node
            .capacity_memory_mib
            .saturating_sub(allocated_memory_mib),
        active_sandboxes,
        overcommitted,
        schedulable: !node.role.is_cache_only()
            && (node.capacity_cpu > 0 || capacity_cpu_millicores > 0)
            && node.capacity_memory_mib > 0
            && !node.preempting
            && node.lifecycle_state.is_schedulable(),
        cached_artifacts: node.cached_artifacts.clone(),
        peer_advertise_addr: node.peer_advertise_addr.clone(),
        mesh_advertise_addr: node.mesh_advertise_addr.clone(),
        release_id: node.release_id.clone(),
        agent_version: node.agent_version.clone(),
        supported_compat_classes: node.supported_compat_classes.clone(),
        lifecycle_state: if node.lifecycle_state == NodeLifecycleState::Draining
            && drain_blocking_sandboxes == 0
        {
            NodeLifecycleState::Drained
        } else {
            node.lifecycle_state
        },
        drain_reason: node.drain_reason.clone(),
        drain_deadline_unix_ms: node.drain_deadline_unix_ms,
        reattach_capable: node.reattach_capable,
        isolation_classes,
        capabilities,
        capacity_cpu_millicores,
        allocated_cpu_millicores,
        available_cpu_millicores: capacity_cpu_millicores.saturating_sub(allocated_cpu_millicores),
        capacity_gpus: node.capacity_gpus,
        allocated_gpus,
        available_gpus: node.capacity_gpus.saturating_sub(allocated_gpus),
        capacity_gpu_vram_mib,
        allocated_gpu_vram_mib,
        available_gpu_vram_mib: capacity_gpu_vram_mib.saturating_sub(allocated_gpu_vram_mib),
        gpu_model: node.gpu_model.clone(),
        gpu_vram_mib: node.gpu_vram_mib,
        cuda_driver_version: node.cuda_driver_version.clone(),
        gpu_arch: node.gpu_arch.clone(),
        cuda_checkpoint_available: node.cuda_checkpoint_available,
        trusted_tenant_scope: node.trusted_tenant_scope.clone(),
        host_zram: node.host_zram.clone(),
        surplus_telemetry: node.surplus_telemetry,
        allocated_surplus_cpu_millicores,
        allocated_surplus_memory_mib,
        attestation_public_key: node.attestation_public_key.clone(),
    }
}

/// Computes oversubscription-aware node capacity views directly from borrowed
/// node and sandbox iterators without materializing a full [`ControlState`].
#[must_use]
pub fn compute_node_capacities<'a, N, S>(nodes: N, sandboxes: S) -> Vec<NodeCapacityView>
where
    N: IntoIterator<Item = &'a PersistedNode>,
    S: IntoIterator<Item = &'a PersistedSandbox>,
{
    let nodes: Vec<&'a PersistedNode> = nodes.into_iter().collect();
    let node_vram_by_id: HashMap<&'a str, u32> = nodes
        .iter()
        .map(|node| (node.id.as_str(), node.gpu_vram_mib))
        .collect();
    let mut usage: HashMap<&'a str, NodeResourceUsage> = HashMap::new();
    for sandbox in sandboxes {
        let Some(node_id) = sandbox.assigned_node.as_deref() else {
            continue;
        };
        let active_resources = matches!(
            sandbox.observed,
            SandboxStateWire::Creating | SandboxStateWire::Running | SandboxStateWire::Stopping
        );
        let blocks_drain = sandbox_blocks_node_drain(sandbox);
        if !active_resources && !blocks_drain {
            continue;
        }
        let entry = usage.entry(node_id).or_default();
        if active_resources {
            let per_gpu_vram = node_vram_by_id.get(node_id).copied().unwrap_or(0);
            entry.record_active_sandbox(
                sandbox.spec.vcpu_count,
                sandbox.spec.memory_mib,
                &sandbox.policy,
                per_gpu_vram,
            );
        }
        if blocks_drain {
            entry.drain_blocking_sandboxes = entry.drain_blocking_sandboxes.saturating_add(1);
        }
    }
    nodes
        .into_iter()
        .map(|node| {
            let node_usage = usage.get(node.id.as_str()).copied().unwrap_or_default();
            build_node_capacity_view(node, node_usage)
        })
        .collect()
}

/// Deterministic plan identifying preemptible [`mabox_core::fsm::node::GpuSchedulingClass::Backfill`]
/// GPU sandboxes on a node to freeze via `cuda-checkpoint` so an incoming high-priority
/// `Interactive` GPU request can be admitted cleanly (Issue #273).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GpuBackfillPreemptionPlan {
    pub node_id: String,
    pub victims: Vec<(String, String)>,
    pub reclaimed_vram_mib: u64,
}

/// Plans the minimum-disruption set of `Running` `Backfill` GPU sandboxes on
/// `node` that must be frozen to admit high-priority interactive request `req`.
///
/// Returns `None` when `req` is not an interactive GPU request, `node` fails
/// non-GPU-headroom constraints, `node` already fits without preemption, or even
/// freezing all backfill sandboxes on `node` cannot satisfy `req`.
#[must_use]
pub fn plan_gpu_backfill_preemption_for_node(
    node: &NodeCapacityView,
    sandboxes: &[PersistedSandbox],
    req: &SchedulingRequirements<'_>,
) -> Option<GpuBackfillPreemptionPlan> {
    if !node.schedulable || req.gpu_count == 0 || !req.gpu_scheduling_class.is_interactive() {
        return None;
    }
    if node.match_isolation_and_resources(req).is_some() {
        return None;
    }

    let mut candidates: Vec<(&PersistedSandbox, u32, u64)> = sandboxes
        .iter()
        .filter(|sb| {
            sb.assigned_node.as_deref() == Some(node.id.as_str())
                && sb.observed == SandboxStateWire::Running
                && sb.policy.gpu_count != 0
                && sb.policy.gpu_scheduling_class.is_backfill()
        })
        .map(|sb| {
            let whole_gpus = if sb.policy.gpu_vram_mib.is_none() {
                u32::from(sb.policy.gpu_count)
            } else {
                0
            };
            let vram = mabox_core::fsm::node::effective_sandbox_gpu_vram_mib(
                sb.policy.gpu_count,
                sb.policy.gpu_vram_mib,
                node.gpu_vram_mib,
            );
            (sb, whole_gpus, vram)
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }
    candidates.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.sandbox.cmp(&b.0.sandbox)));

    let mut sim_node = node.clone();
    let mut victims = Vec::new();
    let mut reclaimed_vram_mib = 0_u64;
    for (sb, whole_gpus, vram) in candidates {
        sim_node.allocated_gpus = sim_node.allocated_gpus.saturating_sub(whole_gpus);
        sim_node.available_gpus = sim_node
            .capacity_gpus
            .saturating_sub(sim_node.allocated_gpus);
        sim_node.allocated_gpu_vram_mib = sim_node.allocated_gpu_vram_mib.saturating_sub(vram);
        sim_node.available_gpu_vram_mib = sim_node
            .capacity_gpu_vram_mib
            .saturating_sub(sim_node.allocated_gpu_vram_mib);
        reclaimed_vram_mib = reclaimed_vram_mib.saturating_add(vram);
        victims.push((sb.tenant.clone(), sb.sandbox.clone()));
        if sim_node.match_isolation_and_resources(req).is_some() {
            return Some(GpuBackfillPreemptionPlan {
                node_id: node.id.clone(),
                victims,
                reclaimed_vram_mib,
            });
        }
    }
    None
}

/// Selects the minimum-disruption [`GpuBackfillPreemptionPlan`] across all fresh
/// nodes in `pool` when direct placement has no immediately free GPU headroom.
#[must_use]
pub fn select_gpu_backfill_preemption_plan(
    capacities: &[NodeCapacityView],
    sandboxes: &[PersistedSandbox],
    req: &SchedulingRequirements<'_>,
    now_unix_ms: u64,
    max_heartbeat_age_ms: u64,
    pool: Option<&str>,
) -> Option<GpuBackfillPreemptionPlan> {
    let target_pool = pool.map(normalize_pool_id);
    capacities
        .iter()
        .filter(|node| {
            target_pool.is_none_or(|p| node.pool == p)
                && (max_heartbeat_age_ms == 0
                    || now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms)
                        <= max_heartbeat_age_ms)
        })
        .filter_map(|node| plan_gpu_backfill_preemption_for_node(node, sandboxes, req))
        .min_by(|left, right| {
            left.victims
                .len()
                .cmp(&right.victims.len())
                .then_with(|| left.reclaimed_vram_mib.cmp(&right.reclaimed_vram_mib))
                .then_with(|| left.node_id.cmp(&right.node_id))
        })
}

/// Pure scheduler selection over precomputed `capacities` and optional
/// anti-affinity `existing_peers`, requiring zero full [`ControlState`] load.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn select_node_for_requirements_from_capacities_and_peers(
    capacities: &[NodeCapacityView],
    existing_peers: Option<&[mabox_core::fsm::postgres_ha::PlacedPeer]>,
    req: &SchedulingRequirements<'_>,
    now_unix_ms: u64,
    max_heartbeat_age_ms: u64,
    strategy: SchedulerStrategy,
    pool: Option<&str>,
    preferred_artifacts: &[String],
) -> Option<NodeCapacityView> {
    select_node_for_requirements_from_capacities_and_peers_with_rebalance(
        capacities,
        existing_peers,
        req,
        now_unix_ms,
        max_heartbeat_age_ms,
        strategy,
        pool,
        preferred_artifacts,
        &RebalanceConfig::default(),
    )
}

/// Pure scheduler selection over precomputed `capacities` and optional
/// anti-affinity `existing_peers` using configurable [`RebalanceConfig`]
/// coolness thresholds so scheduler placement and rebalance evacuation share
/// the exact same pressure boundary without ping-pong (Issue #145).
#[must_use]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn select_node_for_requirements_from_capacities_and_peers_with_rebalance(
    capacities: &[NodeCapacityView],
    existing_peers: Option<&[mabox_core::fsm::postgres_ha::PlacedPeer]>,
    req: &SchedulingRequirements<'_>,
    now_unix_ms: u64,
    max_heartbeat_age_ms: u64,
    strategy: SchedulerStrategy,
    pool: Option<&str>,
    preferred_artifacts: &[String],
    rebalance_cfg: &RebalanceConfig,
) -> Option<NodeCapacityView> {
    let target_pool = pool.map(normalize_pool_id);
    let need_millicores = u64::from(req.cpu_millicores);
    let candidates = capacities.iter().filter_map(|node| {
        if !node.schedulable {
            return None;
        }
        if let Some(expected_pool) = target_pool
            && node.pool != expected_pool
        {
            return None;
        }
        if max_heartbeat_age_ms > 0
            && now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms) > max_heartbeat_age_ms
        {
            return None;
        }
        let spread_penalty = if let (Some(aa), Some(peers)) = (req.anti_affinity, existing_peers) {
            match mabox_core::fsm::postgres_ha::evaluate_anti_affinity_candidate(
                aa,
                &node.id,
                node.availability_zone.as_deref(),
                placement_role_from_node_role(node.role),
                peers,
            ) {
                mabox_core::fsm::postgres_ha::AntiAffinityDecision::Eligible { spread_penalty } => {
                    spread_penalty
                }
                mabox_core::fsm::postgres_ha::AntiAffinityDecision::Rejected(_) => {
                    return None;
                }
            }
        } else {
            mabox_core::fsm::postgres_ha::AntiAffinityPenalty::default()
        };
        let matched_class = node.match_isolation_and_resources(req)?;
        Some((node, matched_class, spread_penalty))
    });
    let fits_comfort = |node: &NodeCapacityView| -> bool {
        let physical_millicores = u64::from(node.physical_cpu).saturating_mul(1_000);
        let cpu_comfort = if physical_millicores > 0 {
            node.allocated_cpu_millicores
                .saturating_add(need_millicores)
                <= physical_millicores
        } else {
            node.available_cpu_millicores >= need_millicores
        };
        cpu_comfort
            && node.allocated_memory_mib.saturating_add(req.memory_mib) <= node.physical_memory_mib
    };
    let affinity_rank = |node: &NodeCapacityView| -> usize {
        if preferred_artifacts.is_empty() || node.cached_artifacts.is_empty() {
            return 0;
        }
        for (idx, wanted) in preferred_artifacts.iter().enumerate() {
            if node.cached_artifacts.iter().any(|cached| cached == wanted) {
                return preferred_artifacts.len().saturating_sub(idx);
            }
        }
        0
    };
    let primary_artifact = preferred_artifacts.first().map(String::as_str);
    let chbl_score = |node: &NodeCapacityView| -> u64 {
        primary_artifact.map_or(0, |key| hrw_affinity_score(key, &node.id))
    };
    let is_cool = |node: &NodeCapacityView| -> bool {
        rebalance_cfg.is_node_cool(node.host_memory_used_pct, node.host_cpu_used_pct)
    };
    let chosen = match strategy {
        SchedulerStrategy::LeastLoaded => candidates.max_by(
            |(left, left_class, left_penalty), (right, right_class, right_penalty)| {
                let left_comfort = fits_comfort(left);
                let right_comfort = fits_comfort(right);
                let left_cool = is_cool(left);
                let right_cool = is_cool(right);
                let left_affinity = affinity_rank(left);
                let right_affinity = affinity_rank(right);
                let left_hrw = chbl_score(left);
                let right_hrw = chbl_score(right);
                right_class
                    .cmp(left_class)
                    .then_with(|| right_penalty.cmp(left_penalty))
                    .then_with(|| left_comfort.cmp(&right_comfort))
                    .then_with(|| {
                        if left_comfort {
                            // Evaluate host coolness strictly BEFORE cache affinity so
                            // warm-cached pressured nodes never ping-pong against rebalance.
                            left_cool.cmp(&right_cool).then_with(|| {
                                if left_cool {
                                    left_affinity
                                        .cmp(&right_affinity)
                                        .then_with(|| {
                                            if primary_artifact.is_some() {
                                                left_hrw.cmp(&right_hrw)
                                            } else {
                                                std::cmp::Ordering::Equal
                                            }
                                        })
                                        .then_with(|| {
                                            right
                                                .host_memory_used_pct
                                                .cmp(&left.host_memory_used_pct)
                                        })
                                        .then_with(|| {
                                            right.host_cpu_used_pct.cmp(&left.host_cpu_used_pct)
                                        })
                                } else {
                                    right
                                        .host_memory_used_pct
                                        .cmp(&left.host_memory_used_pct)
                                        .then_with(|| {
                                            right.host_cpu_used_pct.cmp(&left.host_cpu_used_pct)
                                        })
                                        .then_with(|| left_affinity.cmp(&right_affinity))
                                }
                            })
                        } else {
                            right
                                .host_memory_used_pct
                                .cmp(&left.host_memory_used_pct)
                                .then_with(|| right.host_cpu_used_pct.cmp(&left.host_cpu_used_pct))
                                .then_with(|| left_affinity.cmp(&right_affinity))
                                .then_with(|| left_hrw.cmp(&right_hrw))
                        }
                    })
                    .then_with(|| left.available_memory_mib.cmp(&right.available_memory_mib))
                    .then_with(|| {
                        left.available_cpu_millicores
                            .cmp(&right.available_cpu_millicores)
                    })
                    .then_with(|| right.id.cmp(&left.id))
            },
        ),
        SchedulerStrategy::MostLoaded => candidates.max_by(
            |(left, left_class, left_penalty), (right, right_class, right_penalty)| {
                let left_comfort = fits_comfort(left);
                let right_comfort = fits_comfort(right);
                let left_cool = is_cool(left);
                let right_cool = is_cool(right);
                let left_affinity = affinity_rank(left);
                let right_affinity = affinity_rank(right);
                let left_hrw = chbl_score(left);
                let right_hrw = chbl_score(right);
                let left_active = left.active_sandboxes > 0;
                let right_active = right.active_sandboxes > 0;
                right_class
                    .cmp(left_class)
                    .then_with(|| right_penalty.cmp(left_penalty))
                    .then_with(|| left_comfort.cmp(&right_comfort))
                    .then_with(|| {
                        if left_comfort {
                            // Evaluate host coolness strictly BEFORE cache affinity so
                            // warm-cached pressured nodes never ping-pong against rebalance.
                            left_cool.cmp(&right_cool).then_with(|| {
                                if left_cool {
                                    left_affinity
                                        .cmp(&right_affinity)
                                        .then_with(|| {
                                            if primary_artifact.is_some() {
                                                left_hrw.cmp(&right_hrw)
                                            } else {
                                                std::cmp::Ordering::Equal
                                            }
                                        })
                                        .then_with(|| left_active.cmp(&right_active))
                                        .then_with(|| {
                                            right
                                                .available_memory_mib
                                                .cmp(&left.available_memory_mib)
                                        })
                                        .then_with(|| {
                                            right
                                                .available_cpu_millicores
                                                .cmp(&left.available_cpu_millicores)
                                        })
                                } else {
                                    right
                                        .host_memory_used_pct
                                        .cmp(&left.host_memory_used_pct)
                                        .then_with(|| {
                                            right.host_cpu_used_pct.cmp(&left.host_cpu_used_pct)
                                        })
                                        .then_with(|| left_affinity.cmp(&right_affinity))
                                }
                            })
                        } else {
                            right
                                .host_memory_used_pct
                                .cmp(&left.host_memory_used_pct)
                                .then_with(|| right.host_cpu_used_pct.cmp(&left.host_cpu_used_pct))
                                .then_with(|| left_affinity.cmp(&right_affinity))
                                .then_with(|| left_hrw.cmp(&right_hrw))
                                .then_with(|| {
                                    left.available_memory_mib.cmp(&right.available_memory_mib)
                                })
                                .then_with(|| {
                                    left.available_cpu_millicores
                                        .cmp(&right.available_cpu_millicores)
                                })
                        }
                    })
                    .then_with(|| right.id.cmp(&left.id))
            },
        ),
        SchedulerStrategy::DensePack => candidates.max_by(
            |(left, left_class, left_penalty), (right, right_class, right_penalty)| {
                let left_cool = is_cool(left);
                let right_cool = is_cool(right);
                let left_affinity = affinity_rank(left);
                let right_affinity = affinity_rank(right);
                let left_hrw = chbl_score(left);
                let right_hrw = chbl_score(right);
                let left_active = left.active_sandboxes > 0;
                let right_active = right.active_sandboxes > 0;
                right_class
                    .cmp(left_class)
                    .then_with(|| right_penalty.cmp(left_penalty))
                    .then_with(|| left_cool.cmp(&right_cool))
                    .then_with(|| {
                        if left_cool {
                            left_affinity
                                .cmp(&right_affinity)
                                .then_with(|| {
                                    if primary_artifact.is_some() {
                                        left_hrw.cmp(&right_hrw)
                                    } else {
                                        std::cmp::Ordering::Equal
                                    }
                                })
                                .then_with(|| left_active.cmp(&right_active))
                                .then_with(|| {
                                    right.available_memory_mib.cmp(&left.available_memory_mib)
                                })
                                .then_with(|| {
                                    right
                                        .available_cpu_millicores
                                        .cmp(&left.available_cpu_millicores)
                                })
                                .then_with(|| right.host_cpu_used_pct.cmp(&left.host_cpu_used_pct))
                                .then_with(|| {
                                    right.host_memory_used_pct.cmp(&left.host_memory_used_pct)
                                })
                        } else {
                            let left_peak = left.host_cpu_used_pct.max(left.host_memory_used_pct);
                            let right_peak =
                                right.host_cpu_used_pct.max(right.host_memory_used_pct);
                            right_peak
                                .cmp(&left_peak)
                                .then_with(|| right.host_cpu_used_pct.cmp(&left.host_cpu_used_pct))
                                .then_with(|| {
                                    right.host_memory_used_pct.cmp(&left.host_memory_used_pct)
                                })
                                .then_with(|| left_affinity.cmp(&right_affinity))
                                .then_with(|| left_hrw.cmp(&right_hrw))
                                .then_with(|| {
                                    left.available_memory_mib.cmp(&right.available_memory_mib)
                                })
                                .then_with(|| {
                                    left.available_cpu_millicores
                                        .cmp(&right.available_cpu_millicores)
                                })
                        }
                    })
                    .then_with(|| right.id.cmp(&left.id))
            },
        ),
    };
    chosen.map(|(node, _, _)| node.clone())
}

/// Same-AZ healthy peer artifact server lookup over precomputed
/// [`NodeCapacityView`] records without loading full [`ControlState`].
#[must_use]
pub fn healthy_peer_addrs_for_artifact_in_az_from_capacities(
    nodes: &[NodeCapacityView],
    artifact_key: &str,
    pool: &str,
    target_az: Option<&str>,
    exclude_node_id: Option<&str>,
    now_unix_ms: u64,
    max_heartbeat_age_ms: u64,
) -> Vec<String> {
    let target_pool = normalize_pool_id(pool);
    let mut out = Vec::new();
    for node in nodes {
        if exclude_node_id == Some(node.id.as_str())
            || node.pool != target_pool
            || !availability_zones_compatible_for_peer_cache(
                target_az,
                node.availability_zone.as_deref(),
            )
            || matches!(
                node.lifecycle_state,
                NodeLifecycleState::Drained | NodeLifecycleState::Retired
            )
        {
            continue;
        }
        if max_heartbeat_age_ms > 0
            && now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms) > max_heartbeat_age_ms
        {
            continue;
        }
        if let Some(addr) = node.peer_advertise_addr.as_deref()
            && node.cached_artifacts.iter().any(|k| k == artifact_key)
            && !out.iter().any(|existing: &String| existing == addr)
        {
            out.push(addr.to_owned());
            if out.len() >= MAX_PEER_HINTS {
                break;
            }
        }
    }
    out
}

/// Returns `true` when `checkpoint_id` uses one of the internal peer-migration
/// checkpoint naming prefixes (`defrag-`, `rebalance-`, `peer-drain-`).
#[must_use]
pub fn is_peer_migration_checkpoint_id(checkpoint_id: &str) -> bool {
    checkpoint_id.starts_with("defrag-")
        || checkpoint_id.starts_with("rebalance-")
        || checkpoint_id.starts_with("peer-drain-")
}

/// Returns `true` when an ephemeral `fork-*` snapshot should be committed strictly
/// `LocalOnly` on node-local `NVMe` with zero remote object-store PUTs (#312).
#[must_use]
pub fn is_ephemeral_fork_local_only(checkpoint_id: &str, policy: &SandboxPolicy) -> bool {
    mabox_core::fsm::checkpoint::is_ephemeral_fork_checkpoint_id(checkpoint_id)
        && (policy.is_local_only_checkpoints()
            || policy.profile.as_deref().is_some_and(|profile| {
                let p = profile.trim();
                p.eq_ignore_ascii_case("rl")
                    || p.to_ascii_lowercase().starts_with("rl-")
                    || p.to_ascii_lowercase().starts_with("rl_")
            }))
}

/// Returns healthy same-pool peer artifact server URLs that hold checkpoint
/// `(source_sandbox, checkpoint_id)` directly from a pre-fetched `nodes` slice
/// and optional `pinned_owner` without loading full [`ControlState`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn healthy_peer_addrs_for_checkpoint_from_nodes(
    nodes: &[PersistedNode],
    source_sandbox: &str,
    checkpoint_id: &str,
    pinned_owner: Option<&str>,
    pool: &str,
    target_az: Option<&str>,
    allow_cross_az: bool,
    exclude_node_id: Option<&str>,
    now_unix_ms: u64,
    max_heartbeat_age_ms: u64,
) -> Vec<String> {
    let target_pool = normalize_pool_id(pool);
    let cp_key = format_checkpoint_affinity_key(source_sandbox, checkpoint_id);

    let mut candidates: Vec<(bool, bool, bool, u64, &str, &str)> = nodes
        .iter()
        .filter_map(|node| {
            if exclude_node_id == Some(node.id.as_str()) {
                return None;
            }
            if node.pool_id() != target_pool {
                return None;
            }
            let same_az = availability_zones_compatible_for_peer_cache(
                target_az,
                node.availability_zone.as_deref(),
            );
            if !allow_cross_az && !same_az {
                return None;
            }
            if matches!(
                node.lifecycle_state,
                NodeLifecycleState::Drained | NodeLifecycleState::Retired
            ) {
                return None;
            }
            if max_heartbeat_age_ms > 0
                && now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms) > max_heartbeat_age_ms
            {
                return None;
            }
            let addr = node.peer_advertise_addr.as_deref()?;
            let is_owner = pinned_owner == Some(node.id.as_str());
            let has_cached = node.cached_artifacts.iter().any(|k| k == &cp_key);
            if !is_owner && !has_cached {
                return None;
            }
            Some((
                is_owner,
                same_az,
                !node.preempting && node.lifecycle_state == NodeLifecycleState::Active,
                node.capacity_memory_mib,
                node.id.as_str(),
                addr,
            ))
        })
        .collect();

    candidates.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| right.1.cmp(&left.1))
            .then_with(|| right.2.cmp(&left.2))
            .then_with(|| right.3.cmp(&left.3))
            .then_with(|| left.4.cmp(right.4))
    });

    let mut out = Vec::new();
    for (_, _, _, _, _, addr) in candidates {
        if !out.iter().any(|existing: &String| existing == addr) {
            out.push(addr.to_owned());
            if out.len() >= MAX_PEER_HINTS {
                break;
            }
        }
    }
    out
}

/// Pure narrow sandbox placement over precomputed `capacities`, optional
/// `nodes` (used only for `LocalOnly` cross-node peer-cache availability), and
/// point-looked-up checkpoint/anti-affinity metadata — requiring zero full
/// [`ControlState`] load.
///
/// # Errors
///
/// Returns a fail-closed reason string when a checkpoint is still uploading,
/// permanently failed, or pinned to an unavailable owner node.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn select_node_for_sandbox_from_narrow_inputs(
    capacities: &[NodeCapacityView],
    nodes_for_peer_check: &[PersistedNode],
    sandbox: &PersistedSandbox,
    snapshot_kind: Option<CheckpointKind>,
    gpu_cp_compat: Option<&mabox_core::fsm::node::GpuCheckpointCompatSpec>,
    checkpoint_remote_state: Option<&(CheckpointRef, CheckpointRemoteState)>,
    anti_affinity_peers: Option<&[mabox_core::fsm::postgres_ha::PlacedPeer]>,
    now_unix_ms: u64,
    max_heartbeat_age_ms: u64,
    strategy: SchedulerStrategy,
    preferred_artifacts: &[String],
    cloud_policy: Option<&CloudIsolationPolicy>,
) -> Result<Option<NodeCapacityView>, String> {
    let mut req = SchedulingRequirements::from_sandbox(sandbox, cloud_policy);
    let effective_gpu_cp = if sandbox.policy.restore_mode == RestoreMode::Disk
        || snapshot_kind
            .as_ref()
            .is_some_and(CheckpointKind::is_disk_only)
    {
        req.required_compat_class = None;
        None
    } else {
        gpu_cp_compat
    };
    if let Some(gpu_cp) = effective_gpu_cp {
        req.gpu_checkpoint_compat = Some(gpu_cp);
        if !req
            .isolation
            .required_capabilities
            .contains(&RuntimeCapability::GpuMemoryCheckpoint)
        {
            req.isolation
                .required_capabilities
                .push(RuntimeCapability::GpuMemoryCheckpoint);
        }
    }

    if sandbox.policy.lazy_compute
        && let Some(source_node) = sandbox.policy.labels.get(DORMANT_FORK_SOURCE_NODE_LABEL)
        && let Some(owner) = capacities.iter().find(|node| {
            node.id == *source_node
                && node.schedulable
                && (max_heartbeat_age_ms == 0
                    || now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms)
                        <= max_heartbeat_age_ms)
                && node.match_isolation_and_resources(&req).is_some()
        })
    {
        return Ok(Some(owner.clone()));
    }

    if let Some((cp_ref, remote_state)) = checkpoint_remote_state {
        match remote_state {
            CheckpointRemoteState::Failed { reason } => {
                return Err(format!(
                    "checkpoint {}/{} remote upload failed: {reason}",
                    cp_ref.source_sandbox, cp_ref.checkpoint_id
                ));
            }
            CheckpointRemoteState::Uploading { owner_node_id } => {
                let owner = capacities.iter().find(|node| {
                    node.id == *owner_node_id
                        && node.schedulable
                        && (max_heartbeat_age_ms == 0
                            || now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms)
                                <= max_heartbeat_age_ms)
                        && node.match_isolation_and_resources(&req).is_some()
                        && req.anti_affinity.is_none_or(|aa| {
                            matches!(
                                mabox_core::fsm::postgres_ha::evaluate_anti_affinity_candidate(
                                    aa,
                                    &node.id,
                                    node.availability_zone.as_deref(),
                                    placement_role_from_node_role(node.role),
                                    anti_affinity_peers.unwrap_or(&[]),
                                ),
                                mabox_core::fsm::postgres_ha::AntiAffinityDecision::Eligible { .. }
                            )
                        })
                });
                return match owner {
                    Some(node) => Ok(Some(node.clone())),
                    None => Err(format!(
                        "checkpoint {}/{} is still uploading from owner node {owner_node_id}; awaiting_checkpoint_durability",
                        cp_ref.source_sandbox, cp_ref.checkpoint_id
                    )),
                };
            }
            CheckpointRemoteState::LocalOnly { owner_node_id } => {
                let owner = capacities.iter().find(|node| {
                    node.id == *owner_node_id
                        && node.schedulable
                        && (max_heartbeat_age_ms == 0
                            || now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms)
                                <= max_heartbeat_age_ms)
                        && node.match_isolation_and_resources(&req).is_some()
                        && req.anti_affinity.is_none_or(|aa| {
                            matches!(
                                mabox_core::fsm::postgres_ha::evaluate_anti_affinity_candidate(
                                    aa,
                                    &node.id,
                                    node.availability_zone.as_deref(),
                                    placement_role_from_node_role(node.role),
                                    anti_affinity_peers.unwrap_or(&[]),
                                ),
                                mabox_core::fsm::postgres_ha::AntiAffinityDecision::Eligible { .. }
                            )
                        })
                });
                if let Some(node) = owner {
                    return Ok(Some(node.clone()));
                }
                let cp_key =
                    format_checkpoint_affinity_key(&cp_ref.source_sandbox, &cp_ref.checkpoint_id);
                let has_any_peer = !healthy_peer_addrs_for_checkpoint_from_nodes(
                    nodes_for_peer_check,
                    &cp_ref.source_sandbox,
                    &cp_ref.checkpoint_id,
                    Some(owner_node_id.as_str()),
                    sandbox.pool_id(),
                    None,
                    true,
                    None,
                    now_unix_ms,
                    max_heartbeat_age_ms,
                )
                .is_empty();
                if has_any_peer
                    && let Some(peer_target) =
                        select_node_for_requirements_from_capacities_and_peers(
                            capacities,
                            anti_affinity_peers,
                            &req,
                            now_unix_ms,
                            max_heartbeat_age_ms,
                            strategy,
                            Some(sandbox.pool_id()),
                            preferred_artifacts,
                        )
                    && (peer_target.cached_artifacts.iter().any(|k| k == &cp_key)
                        || !healthy_peer_addrs_for_checkpoint_from_nodes(
                            nodes_for_peer_check,
                            &cp_ref.source_sandbox,
                            &cp_ref.checkpoint_id,
                            Some(owner_node_id.as_str()),
                            sandbox.pool_id(),
                            peer_target.availability_zone.as_deref(),
                            true,
                            Some(peer_target.id.as_str()),
                            now_unix_ms,
                            max_heartbeat_age_ms,
                        )
                        .is_empty())
                {
                    return Ok(Some(peer_target));
                }
                return Err(format!(
                    "checkpoint {}/{} is local_only on owner node {owner_node_id} and cannot be scheduled on another node (owner unavailable or lacks capacity)",
                    cp_ref.source_sandbox, cp_ref.checkpoint_id
                ));
            }
            CheckpointRemoteState::Durable => {}
        }
    }

    if let Some(node) = select_node_for_requirements_from_capacities_and_peers(
        capacities,
        anti_affinity_peers,
        &req,
        now_unix_ms,
        max_heartbeat_age_ms,
        strategy,
        Some(sandbox.pool_id()),
        preferred_artifacts,
    ) {
        return Ok(Some(node));
    }
    for fallback_pool in &sandbox.policy.fallback_pools {
        let fb = normalize_pool_id(fallback_pool);
        if fb == sandbox.pool_id() {
            continue;
        }
        if let Some(node) = select_node_for_requirements_from_capacities_and_peers(
            capacities,
            anti_affinity_peers,
            &req,
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            Some(fb),
            preferred_artifacts,
        ) {
            return Ok(Some(node));
        }
    }
    if sandbox.policy.restore_mode == RestoreMode::Auto && req.required_compat_class.is_some() {
        let mut relaxed_req = req;
        relaxed_req.required_compat_class = None;
        if let Some(node) = select_node_for_requirements_from_capacities_and_peers(
            capacities,
            anti_affinity_peers,
            &relaxed_req,
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            Some(sandbox.pool_id()),
            preferred_artifacts,
        ) {
            return Ok(Some(node));
        }
        for fallback_pool in &sandbox.policy.fallback_pools {
            let fb = normalize_pool_id(fallback_pool);
            if fb == sandbox.pool_id() {
                continue;
            }
            if let Some(node) = select_node_for_requirements_from_capacities_and_peers(
                capacities,
                anti_affinity_peers,
                &relaxed_req,
                now_unix_ms,
                max_heartbeat_age_ms,
                strategy,
                Some(fb),
                preferred_artifacts,
            ) {
                return Ok(Some(node));
            }
        }
    }
    Ok(None)
}

/// Resolves same-AZ peer cache hints for a `Start` dispatch strictly from
/// `nodes` and an optional point-looked-up `sandbox` record without loading
/// full [`ControlState`].
#[must_use]
pub fn resolve_start_peer_hints_from_nodes(
    nodes: &[PersistedNode],
    sandbox: Option<&PersistedSandbox>,
    target_node_id: &str,
    dispatch: &NodeDispatch,
    profiles: Option<&ProfileCatalog>,
    now_unix_ms: u64,
    max_heartbeat_age_ms: u64,
) -> Vec<String> {
    if !matches!(dispatch.request.command.kind, NodeCommandKind::Start) {
        return Vec::new();
    }
    let target_node = nodes.iter().find(|node| node.id == target_node_id);
    let target_pool = target_node.map_or_else(
        || normalize_pool_id(&dispatch.request.spec.policy.pool),
        PersistedNode::pool_id,
    );
    let target_az = target_node.and_then(|node| node.availability_zone.as_deref());

    let mut desired_keys = Vec::new();
    let mut push_key = |key: String| {
        if !desired_keys.contains(&key) {
            desired_keys.push(key);
        }
    };
    if let Some(sb) = sandbox {
        for key in sandbox_preferred_artifacts(sb, None, profiles) {
            push_key(key);
        }
    } else {
        let policy = &dispatch.request.spec.policy;
        if let Some(golden) = &policy.template_snapshot {
            push_key(format_checkpoint_affinity_key(
                &golden.source_sandbox,
                &golden.checkpoint_id,
            ));
        } else if let Some(catalog) = profiles {
            if let Some(profile_name) = policy.profile.as_deref() {
                if let Some(golden) = catalog
                    .get(profile_name)
                    .and_then(|profile| profile.golden_snapshot.as_ref())
                {
                    push_key(format_checkpoint_affinity_key(
                        &golden.source_sandbox,
                        &golden.checkpoint_id,
                    ));
                }
            } else if policy.template.is_none()
                && let Some(default_profile) = catalog.get("default")
                && let Some(golden) = &default_profile.golden_snapshot
                && dispatch.request.spec.vcpu_count == default_profile.default_vcpu_count
                && dispatch.request.spec.memory_mib == default_profile.default_memory_mib
            {
                push_key(format_checkpoint_affinity_key(
                    &golden.source_sandbox,
                    &golden.checkpoint_id,
                ));
            }
        }
        if let Some(raw_affinity) = policy.affinity_key.as_deref()
            && let Some(task_key) = format_task_affinity_key(raw_affinity)
        {
            push_key(task_key);
        }
        if let Some(cas_key) = format_cas_affinity_key(&dispatch.request.spec.image_ref) {
            push_key(cas_key);
        } else if let Some(path_key) =
            format_rootfs_path_affinity_key(&dispatch.request.spec.image_ref)
        {
            push_key(path_key);
        }
        if let Some(harness) = &policy.resolved_harness
            && let Some(cas_key) = format_cas_affinity_key(&harness.artifact_ref)
        {
            push_key(cas_key);
        }
        if let Some(tmpl_name) = policy.template.as_deref()
            && !tmpl_name.trim().is_empty()
        {
            push_key(format!("tmpl:{}", tmpl_name.trim()));
        }
    }

    let mut out = Vec::new();
    rank_peer_hints_from_nodes(
        nodes,
        target_node_id,
        target_pool,
        target_az,
        &desired_keys,
        now_unix_ms,
        max_heartbeat_age_ms,
        &mut out,
    );
    out
}

#[allow(clippy::too_many_arguments)]
fn rank_peer_hints_from_nodes(
    nodes: &[PersistedNode],
    target_node_id: &str,
    target_pool: &str,
    target_az: Option<&str>,
    desired_keys: &[String],
    now_unix_ms: u64,
    max_heartbeat_age_ms: u64,
    out: &mut Vec<String>,
) {
    if desired_keys.is_empty() || out.len() >= MAX_PEER_HINTS {
        return;
    }
    let mut ranked: Vec<(usize, bool, u64, &str, &str)> = nodes
        .iter()
        .filter_map(|node| {
            if node.id == target_node_id || node.pool_id() != target_pool {
                return None;
            }
            if !availability_zones_compatible_for_peer_cache(
                target_az,
                node.availability_zone.as_deref(),
            ) {
                return None;
            }
            if matches!(
                node.lifecycle_state,
                NodeLifecycleState::Drained | NodeLifecycleState::Retired
            ) {
                return None;
            }
            if max_heartbeat_age_ms > 0
                && now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms) > max_heartbeat_age_ms
            {
                return None;
            }
            let addr = node.peer_advertise_addr.as_deref()?;
            let matches = desired_keys
                .iter()
                .filter(|key| node.cached_artifacts.iter().any(|cached| cached == *key))
                .count();
            if matches == 0 {
                return None;
            }
            Some((
                matches,
                !node.preempting && node.lifecycle_state == NodeLifecycleState::Active,
                node.capacity_memory_mib,
                node.id.as_str(),
                addr,
            ))
        })
        .collect();

    ranked.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| right.1.cmp(&left.1))
            .then_with(|| right.2.cmp(&left.2))
            .then_with(|| left.3.cmp(right.3))
    });

    for (_, _, _, _, addr) in ranked {
        if out.len() < MAX_PEER_HINTS && !out.iter().any(|existing| existing == addr) {
            out.push(addr.to_owned());
        }
    }
}

/// Projects a protocol [`NodeRole`] into the pure FVDD anti-affinity node role.
#[must_use]
pub(crate) const fn placement_role_from_node_role(
    role: NodeRole,
) -> mabox_core::fsm::postgres_ha::PlacementNodeRole {
    match role {
        NodeRole::Compute => mabox_core::fsm::postgres_ha::PlacementNodeRole::Compute,
        NodeRole::CacheOnly => mabox_core::fsm::postgres_ha::PlacementNodeRole::CacheOnly,
    }
}

/// Formats a consistent fail-closed error message when a `Hard` anti-affinity
/// constraint rejects placing `sandbox` onto `node_id`.
#[must_use]
pub(crate) fn format_anti_affinity_rejection(
    sandbox: &str,
    node_id: &str,
    policy: &AntiAffinityPolicy,
    reason: mabox_core::fsm::postgres_ha::AntiAffinityRejection,
) -> String {
    let key = policy.normalized_key();
    match reason {
        mabox_core::fsm::postgres_ha::AntiAffinityRejection::CacheOnlyNode => format!(
            "node {node_id} has role cache_only and cannot accept sandbox {sandbox} (anti-affinity group {key:?})"
        ),
        mabox_core::fsm::postgres_ha::AntiAffinityRejection::SameNodeConflict => format!(
            "hard anti-affinity rejected: sandbox {sandbox} conflicts with an active peer in group {key:?} on node {node_id}"
        ),
        mabox_core::fsm::postgres_ha::AntiAffinityRejection::SameAvailabilityZoneConflict => {
            format!(
                "hard anti-affinity rejected: sandbox {sandbox} conflicts with an active peer in group {key:?} in node {node_id}'s availability zone"
            )
        }
        mabox_core::fsm::postgres_ha::AntiAffinityRejection::MissingAvailabilityZone => format!(
            "hard anti-affinity rejected: sandbox {sandbox} (group {key:?}) requires availability_zone metadata on node {node_id}"
        ),
    }
}

/// Collects healthy same-pool, same-AZ Tier-2 `CacheOnly` nodes from `nodes`
/// for worker heartbeat responses (`cache_nodes`), sorted deterministically by
/// `node_id` so workers can run client-side Rendezvous Hashing without
/// chunk-level heartbeat bloat (Issue #85 Phase 2).
#[must_use]
pub fn collect_healthy_cache_nodes(
    nodes: &[PersistedNode],
    pool: &str,
    requester_az: Option<&str>,
    exclude_node_id: Option<&str>,
    now_unix_ms: u64,
    max_heartbeat_age_ms: u64,
) -> Vec<CacheNodeInfo> {
    let target_pool = normalize_pool_id(pool);
    let mut out: Vec<CacheNodeInfo> = nodes
        .iter()
        .filter_map(|node| {
            if !node.role.is_cache_only()
                || exclude_node_id == Some(node.id.as_str())
                || node.pool_id() != target_pool
                || node.preempting
                || node.lifecycle_state != NodeLifecycleState::Active
            {
                return None;
            }
            if !availability_zones_compatible_for_peer_cache(
                requester_az,
                node.availability_zone.as_deref(),
            ) {
                return None;
            }
            if max_heartbeat_age_ms > 0
                && now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms) > max_heartbeat_age_ms
            {
                return None;
            }
            let addr = node.peer_advertise_addr.as_deref()?;
            Some(CacheNodeInfo {
                node_id: node.id.clone(),
                peer_advertise_addr: addr.to_owned(),
                availability_zone: node.availability_zone.clone(),
            })
        })
        .collect();
    out.sort_by(|left, right| left.node_id.cmp(&right.node_id));
    out
}

impl ControlState {
    /// Returns healthy same-pool, same-AZ Tier-2 `CacheOnly` nodes for worker
    /// heartbeat discovery (Issue #85 Phase 2).
    #[must_use]
    pub fn healthy_cache_nodes_for_az(
        &self,
        pool: &str,
        requester_az: Option<&str>,
        exclude_node_id: Option<&str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Vec<CacheNodeInfo> {
        collect_healthy_cache_nodes(
            &self.nodes,
            pool,
            requester_az,
            exclude_node_id,
            now_unix_ms,
            max_heartbeat_age_ms,
        )
    }

    /// Returns healthy same-pool peer artifact server URLs that hold checkpoint
    /// `(source_sandbox, checkpoint_id)` (allowing cross-AZ for `LocalOnly`
    /// checkpoints where remote OSS has no copy).
    #[must_use]
    pub fn healthy_peer_addrs_for_checkpoint(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
        pool: &str,
        exclude_node_id: Option<&str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Vec<String> {
        let target_az = exclude_node_id.and_then(|id| {
            self.nodes
                .iter()
                .find(|n| n.id == id)
                .and_then(|n| n.availability_zone.as_deref())
        });
        let is_local_only = self
            .checkpoints
            .iter()
            .rev()
            .find(|cp| cp.sandbox == source_sandbox && cp.checkpoint_id == checkpoint_id)
            .is_some_and(|cp| matches!(cp.remote_state, CheckpointRemoteState::LocalOnly { .. }));
        self.healthy_peer_addrs_for_checkpoint_in_az(
            source_sandbox,
            checkpoint_id,
            pool,
            target_az,
            is_local_only,
            exclude_node_id,
            now_unix_ms,
            max_heartbeat_age_ms,
        )
    }

    /// Returns healthy same-pool peer artifact server URLs that hold checkpoint
    /// `(source_sandbox, checkpoint_id)`, enforcing strict same-AZ filtering
    /// unless `allow_cross_az` is `true` (reserved for `LocalOnly` checkpoints
    /// and live peer migrations where remote OSS has no copy).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn healthy_peer_addrs_for_checkpoint_in_az(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
        pool: &str,
        target_az: Option<&str>,
        allow_cross_az: bool,
        exclude_node_id: Option<&str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Vec<String> {
        let pinned_owner = self
            .checkpoints
            .iter()
            .rev()
            .find(|cp| cp.sandbox == source_sandbox && cp.checkpoint_id == checkpoint_id)
            .and_then(|cp| cp.remote_state.pinned_owner());
        healthy_peer_addrs_for_checkpoint_from_nodes(
            &self.nodes,
            source_sandbox,
            checkpoint_id,
            pinned_owner,
            pool,
            target_az,
            allow_cross_az,
            exclude_node_id,
            now_unix_ms,
            max_heartbeat_age_ms,
        )
    }

    /// Returns healthy same-pool, same-AZ peer artifact server URLs that
    /// advertise `artifact_key` in their `cached_artifacts` inventory.
    #[must_use]
    pub fn healthy_peer_addrs_for_artifact(
        &self,
        artifact_key: &str,
        pool: &str,
        exclude_node_id: Option<&str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Vec<String> {
        let target_az = exclude_node_id.and_then(|id| {
            self.nodes
                .iter()
                .find(|n| n.id == id)
                .and_then(|n| n.availability_zone.as_deref())
        });
        self.healthy_peer_addrs_for_artifact_in_az(
            artifact_key,
            pool,
            target_az,
            exclude_node_id,
            now_unix_ms,
            max_heartbeat_age_ms,
        )
    }

    /// Returns healthy same-pool, strictly same-AZ peer artifact server URLs
    /// that advertise `artifact_key` in their `cached_artifacts` inventory
    /// (Issue #85 Phase 0: never routes ordinary cache acceleration cross-AZ).
    #[must_use]
    pub fn healthy_peer_addrs_for_artifact_in_az(
        &self,
        artifact_key: &str,
        pool: &str,
        target_az: Option<&str>,
        exclude_node_id: Option<&str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Vec<String> {
        let target_pool = normalize_pool_id(pool);
        let mut out = Vec::new();
        for node in &self.nodes {
            if exclude_node_id == Some(node.id.as_str())
                || node.pool_id() != target_pool
                || !availability_zones_compatible_for_peer_cache(
                    target_az,
                    node.availability_zone.as_deref(),
                )
                || matches!(
                    node.lifecycle_state,
                    NodeLifecycleState::Drained | NodeLifecycleState::Retired
                )
            {
                continue;
            }
            if max_heartbeat_age_ms > 0
                && now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms) > max_heartbeat_age_ms
            {
                continue;
            }
            if let Some(addr) = node.peer_advertise_addr.as_deref()
                && node.cached_artifacts.iter().any(|k| k == artifact_key)
                && !out.iter().any(|existing: &String| existing == addr)
            {
                out.push(addr.to_owned());
                if out.len() >= MAX_PEER_HINTS {
                    break;
                }
            }
        }
        out
    }

    /// Resolves ordered intra-cluster peer artifact server URLs (`peer_hints`)
    /// for a dispatched `Start` or `Restore` command targeting `target_node_id`.
    ///
    /// Enforces Issue #85 Phase 0 AZ topology guards:
    /// - Ordinary cache-acceleration peer hints strictly stay within the same
    ///   `availability_zone` (failing closed whenever either node specifies an AZ
    ///   and the AZs do not match).
    /// - Cross-AZ hints are permitted ONLY for `LocalOnly` checkpoints or active
    ///   peer migrations where remote OSS has no copy (still preferring same-AZ
    ///   peers ahead of cross-AZ peers).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn resolve_peer_hints_for_dispatch(
        &self,
        target_node_id: &str,
        dispatch: &NodeDispatch,
        profiles: Option<&ProfileCatalog>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Vec<String> {
        let mut out = Vec::new();
        let push_unique = |list: &mut Vec<String>, addr: String| {
            if list.len() < MAX_PEER_HINTS && !list.iter().any(|existing| existing == &addr) {
                list.push(addr);
            }
        };

        let target_node = self.nodes.iter().find(|node| node.id == target_node_id);
        let target_pool = target_node.map_or_else(
            || normalize_pool_id(&dispatch.request.spec.policy.pool),
            PersistedNode::pool_id,
        );
        let target_az = target_node.and_then(|node| node.availability_zone.as_deref());

        let mut desired_keys = Vec::new();
        let mut push_key = |key: String| {
            if !desired_keys.contains(&key) {
                desired_keys.push(key);
            }
        };

        match &dispatch.request.command.kind {
            NodeCommandKind::Restore { checkpoint } => {
                let is_local_only_cp = self
                    .checkpoints
                    .iter()
                    .rev()
                    .find(|cp| {
                        cp.sandbox == checkpoint.source_sandbox
                            && cp.checkpoint_id == checkpoint.checkpoint_id
                    })
                    .is_some_and(|cp| {
                        matches!(cp.remote_state, CheckpointRemoteState::LocalOnly { .. })
                    });
                let is_active_peer_migration = self
                    .find_active_peer_migration_for_sandbox(
                        &dispatch.tenant,
                        &dispatch.request.command.sandbox,
                    )
                    .is_some_and(|plan| {
                        plan.target_node == target_node_id
                            && plan.checkpoint_id == checkpoint.checkpoint_id
                    });
                let allow_cross_az = is_local_only_cp
                    || is_active_peer_migration
                    || dispatch.request.local_only_checkpoint;
                for addr in self.healthy_peer_addrs_for_checkpoint_in_az(
                    &checkpoint.source_sandbox,
                    &checkpoint.checkpoint_id,
                    target_pool,
                    target_az,
                    allow_cross_az,
                    Some(target_node_id),
                    now_unix_ms,
                    max_heartbeat_age_ms,
                ) {
                    push_unique(&mut out, addr);
                }
                push_key(format_checkpoint_affinity_key(
                    &checkpoint.source_sandbox,
                    &checkpoint.checkpoint_id,
                ));
            }
            NodeCommandKind::Start => {}
            NodeCommandKind::Pause
            | NodeCommandKind::Resume
            | NodeCommandKind::Snapshot { .. }
            | NodeCommandKind::LiveDiskSnapshot { .. }
            | NodeCommandKind::Destroy => return Vec::new(),
        }

        if let Some(sandbox) = self.sandboxes.iter().find(|sb| {
            sb.tenant == dispatch.tenant && sb.sandbox == dispatch.request.command.sandbox
        }) {
            for key in sandbox_preferred_artifacts(sandbox, None, profiles) {
                push_key(key);
            }
        } else {
            if let Some(golden) = &dispatch.request.spec.policy.template_snapshot {
                push_key(format_checkpoint_affinity_key(
                    &golden.source_sandbox,
                    &golden.checkpoint_id,
                ));
            }
            if let Some(cas_key) = format_cas_affinity_key(&dispatch.request.spec.image_ref) {
                push_key(cas_key);
            }
        }

        rank_peer_hints_from_nodes(
            &self.nodes,
            target_node_id,
            target_pool,
            target_az,
            &desired_keys,
            now_unix_ms,
            max_heartbeat_age_ms,
            &mut out,
        );
        out
    }

    /// Resolves the concrete migration transport (`Peer` or `Remote`) between
    /// `source` and `target` under `requested`. Returns `None` when explicit
    /// `MigrationTransport::Peer` is requested but peer transfer is impossible
    /// (different pools or source lacks a `peer_advertise_addr`).
    #[must_use]
    pub fn resolve_migration_transport(
        source: &NodeCapacityView,
        target: &NodeCapacityView,
        requested: MigrationTransport,
    ) -> Option<MigrationTransport> {
        match requested {
            MigrationTransport::Remote => Some(MigrationTransport::Remote),
            MigrationTransport::Peer => {
                if source.pool == target.pool && source.peer_advertise_addr.is_some() {
                    Some(MigrationTransport::Peer)
                } else {
                    None
                }
            }
            MigrationTransport::Auto => {
                if source.pool == target.pool
                    && source.peer_advertise_addr.is_some()
                    && target.peer_advertise_addr.is_some()
                {
                    Some(MigrationTransport::Peer)
                } else {
                    Some(MigrationTransport::Remote)
                }
            }
        }
    }

    /// Looks up the latest unclosed peer-migration plan for `(tenant, sandbox)`.
    #[must_use]
    pub fn find_active_peer_migration_for_sandbox(
        &self,
        tenant: &str,
        sandbox: &str,
    ) -> Option<ActivePeerMigration> {
        for event in self.audit_events.iter().rev() {
            if event.tenant != tenant || event.sandbox != sandbox {
                continue;
            }
            if event.action == MIGRATION_COMPLETED_ACTION
                || event.action == MIGRATION_ROLLED_BACK_ACTION
            {
                return None;
            }
            if event.action == DEFRAG_MIGRATION_PLANNED_ACTION {
                let transport = event
                    .details
                    .get("transport")
                    .and_then(serde_json::Value::as_str);
                if transport != Some("peer") {
                    return None;
                }
                let source_node = event
                    .details
                    .get("source_node")
                    .and_then(serde_json::Value::as_str)?
                    .to_owned();
                let target_node = event
                    .details
                    .get("target_node")
                    .and_then(serde_json::Value::as_str)?
                    .to_owned();
                let checkpoint_id = event
                    .details
                    .get("checkpoint_id")
                    .and_then(serde_json::Value::as_str)?
                    .to_owned();
                let source_generation = event
                    .details
                    .get("source_generation")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let fence_token = event
                    .details
                    .get("fence_token")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let eager_handoff = event
                    .details
                    .get("eager_handoff")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                return Some(ActivePeerMigration {
                    source_node,
                    target_node,
                    checkpoint_id,
                    source_generation,
                    fence_token,
                    eager_handoff,
                    planned_op_id: event.operation_id.clone(),
                });
            }
        }
        None
    }

    /// Selects a healthy same-pool peer target node (`id != source_node_id`)
    /// able to receive a `drain_strategy=peer` evacuation handoff for `sandbox`.
    #[must_use]
    pub fn select_peer_drain_target(
        &self,
        sandbox: &PersistedSandbox,
        source_node_id: &str,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Option<NodeCapacityView> {
        let source_pool = self
            .nodes
            .iter()
            .find(|node| node.id == source_node_id)
            .map_or_else(|| sandbox.pool_id(), PersistedNode::pool_id);
        let need_cpu = u32::from(sandbox.spec.vcpu_count);
        let need_mem = u64::from(sandbox.spec.memory_mib);
        let gpu_cp_compat = if sandbox.policy.restore_mode == RestoreMode::Disk {
            None
        } else {
            resolve_checkpoint_gpu_compat(self, sandbox, None)
        };
        let mut sb_req = SchedulingRequirements::from_sandbox(sandbox, None);
        if let Some(ref gpu_cp) = gpu_cp_compat {
            sb_req.gpu_checkpoint_compat = Some(gpu_cp);
            if !sb_req
                .isolation
                .required_capabilities
                .contains(&RuntimeCapability::GpuMemoryCheckpoint)
            {
                sb_req
                    .isolation
                    .required_capabilities
                    .push(RuntimeCapability::GpuMemoryCheckpoint);
            }
        }

        self.node_capacities()
            .into_iter()
            .filter(|candidate| {
                candidate.id != source_node_id
                    && candidate.pool == source_pool
                    && candidate.schedulable
                    && !candidate.preempting
                    && candidate.match_isolation_and_resources(&sb_req).is_some()
                    && (max_heartbeat_age_ms == 0
                        || now_unix_ms.saturating_sub(candidate.last_heartbeat_unix_ms)
                            <= max_heartbeat_age_ms)
                    && candidate.available_cpu >= need_cpu
                    && candidate.available_memory_mib >= need_mem
            })
            .max_by(|left, right| {
                right
                    .host_memory_used_pct
                    .cmp(&left.host_memory_used_pct)
                    .then_with(|| left.available_memory_mib.cmp(&right.available_memory_mib))
                    .then_with(|| left.available_cpu.cmp(&right.available_cpu))
                    .then_with(|| right.id.cmp(&left.id))
            })
    }

    /// Enriches a dispatched node command with `peer_hints`, `local_only_checkpoint`,
    /// and `eager_peer_handoff` flags for intra-cluster peer transfer and zero-OSS
    /// peer live migration.
    pub fn enrich_dispatch_for_peer_migration(
        &self,
        target_node_id: &str,
        dispatch: &mut NodeDispatch,
        profiles: Option<&ProfileCatalog>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) {
        let active_peer = self.find_active_peer_migration_for_sandbox(
            &dispatch.tenant,
            &dispatch.request.command.sandbox,
        );
        match &dispatch.request.command.kind {
            NodeCommandKind::Snapshot { checkpoint_id } => {
                if let Some(plan) = &active_peer
                    && plan.source_node == target_node_id
                    && plan.checkpoint_id == *checkpoint_id
                {
                    dispatch.request.local_only_checkpoint = true;
                }
            }
            NodeCommandKind::Start => {
                dispatch.request.peer_hints = self.resolve_peer_hints_for_dispatch(
                    target_node_id,
                    dispatch,
                    profiles,
                    now_unix_ms,
                    max_heartbeat_age_ms,
                );
            }
            NodeCommandKind::Restore { checkpoint } => {
                let mut hints = self.resolve_peer_hints_for_dispatch(
                    target_node_id,
                    dispatch,
                    profiles,
                    now_unix_ms,
                    max_heartbeat_age_ms,
                );
                if let Some(plan) = &active_peer
                    && plan.target_node == target_node_id
                    && plan.checkpoint_id == checkpoint.checkpoint_id
                {
                    if let Some(src_node) = self.nodes.iter().find(|n| n.id == plan.source_node) {
                        if let Some(src_addr) = &src_node.peer_advertise_addr {
                            hints.retain(|h| h != src_addr);
                            hints.insert(0, src_addr.clone());
                            hints.truncate(MAX_PEER_HINTS);
                        }
                        if plan.eager_handoff
                            || src_node.preempting
                            || src_node.lifecycle_state == NodeLifecycleState::Draining
                        {
                            dispatch.request.eager_peer_handoff = true;
                        }
                    } else if plan.eager_handoff {
                        dispatch.request.eager_peer_handoff = true;
                    }
                } else if checkpoint.checkpoint_id.starts_with("peer-drain-") {
                    dispatch.request.eager_peer_handoff = true;
                }
                dispatch.request.peer_hints = hints;
            }
            NodeCommandKind::Pause
            | NodeCommandKind::Resume
            | NodeCommandKind::LiveDiskSnapshot { .. }
            | NodeCommandKind::Destroy => {}
        }
    }

    /// Selects a node for restoring/forking `sandbox` while honoring
    /// [`CheckpointRemoteState::Uploading`] and [`CheckpointRemoteState::LocalOnly`]
    /// affinity:
    /// - If the target checkpoint is `Uploading { owner_node_id }`, ONLY
    ///   `owner_node_id` is eligible until remote upload completes (avoiding a
    ///   guaranteed cross-node 404). Returns `Err(reason)` if `owner_node_id`
    ///   currently lacks capacity or is unschedulable.
    /// - If the target checkpoint is `LocalOnly { owner_node_id }`, `owner_node_id`
    ///   is preferred first; if unavailable or full, another compatible node in
    ///   the same pool is eligible ONLY when at least one healthy same-pool peer
    ///   advertises `peer_advertise_addr` for intra-cluster peer transfer.
    ///   Otherwise hard node affinity fails fast.
    /// - If the target checkpoint is `Failed { reason }`, fails closed.
    /// - If `Durable` (or no checkpoint record), falls back to standard
    ///   soft-affinity placement across primary and fallback pools.
    ///
    /// # Errors
    ///
    /// Returns a descriptive reason string when placement must wait for remote
    /// durability, when a local-only owner node is unavailable/full and no
    /// peer-transfer source is reachable, or when the checkpoint failed permanently.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn select_node_for_sandbox_with_checkpoint_durability(
        &self,
        sandbox: &PersistedSandbox,
        override_checkpoint_id: Option<&str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        strategy: SchedulerStrategy,
        preferred_artifacts: &[String],
    ) -> Result<Option<NodeCapacityView>, String> {
        self.select_node_for_sandbox_with_policy(
            sandbox,
            override_checkpoint_id,
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            preferred_artifacts,
            None,
        )
    }

    /// Selects a node for `sandbox` enforcing checkpoint durability affinity,
    /// primary/fallback pool routing, and ADR-014 fail-closed isolation,
    /// capability, sub-core CPU, GPU, and cloud admission constraints.
    ///
    /// # Errors
    ///
    /// Returns a descriptive reason string when placement must wait for remote
    /// durability or when the checkpoint upload failed permanently.
    #[allow(clippy::too_many_arguments)]
    pub fn select_node_for_sandbox_with_policy(
        &self,
        sandbox: &PersistedSandbox,
        override_checkpoint_id: Option<&str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        strategy: SchedulerStrategy,
        preferred_artifacts: &[String],
        cloud_policy: Option<&CloudIsolationPolicy>,
    ) -> Result<Option<NodeCapacityView>, String> {
        self.select_node_for_sandbox_with_policy_and_in_flight(
            sandbox,
            override_checkpoint_id,
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            preferred_artifacts,
            cloud_policy,
            None,
        )
    }

    /// Like [`Self::select_node_for_sandbox_with_policy`], overlaying optional
    /// [`InFlightAffinityHub`] keys directly onto computed node capacities
    /// without cloning [`ControlState`].
    ///
    /// # Errors
    ///
    /// Returns a fail-closed reason string when a checkpoint is still uploading,
    /// permanently failed, or pinned to an unavailable owner node.
    #[allow(clippy::too_many_arguments)]
    pub fn select_node_for_sandbox_with_policy_and_in_flight(
        &self,
        sandbox: &PersistedSandbox,
        override_checkpoint_id: Option<&str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        strategy: SchedulerStrategy,
        preferred_artifacts: &[String],
        cloud_policy: Option<&CloudIsolationPolicy>,
        in_flight: Option<&InFlightAffinityHub>,
    ) -> Result<Option<NodeCapacityView>, String> {
        let capacities = self.node_capacities_with_in_flight(in_flight, now_unix_ms);
        self.select_node_for_sandbox_from_capacities(
            &capacities,
            sandbox,
            override_checkpoint_id,
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            preferred_artifacts,
            cloud_policy,
        )
    }

    /// Like [`Self::select_node_for_sandbox_with_policy`], reusing a precomputed
    /// `capacities` slice across batch placements or multi-pool fallbacks.
    ///
    /// # Errors
    ///
    /// Returns a fail-closed reason string when a checkpoint is still uploading,
    /// permanently failed, or pinned to an unavailable owner node.
    #[allow(clippy::too_many_arguments)]
    pub fn select_node_for_sandbox_from_capacities(
        &self,
        capacities: &[NodeCapacityView],
        sandbox: &PersistedSandbox,
        override_checkpoint_id: Option<&str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        strategy: SchedulerStrategy,
        preferred_artifacts: &[String],
        cloud_policy: Option<&CloudIsolationPolicy>,
    ) -> Result<Option<NodeCapacityView>, String> {
        let snapshot_kind = resolve_checkpoint_snapshot_kind(self, sandbox, override_checkpoint_id);
        let gpu_cp_compat = if sandbox.policy.restore_mode == RestoreMode::Disk
            || snapshot_kind
                .as_ref()
                .is_some_and(CheckpointKind::is_disk_only)
        {
            None
        } else {
            resolve_checkpoint_gpu_compat(self, sandbox, override_checkpoint_id)
        };
        let checkpoint_remote_state =
            resolve_checkpoint_remote_state(self, sandbox, override_checkpoint_id);
        let aa_peers = sandbox.policy.anti_affinity.as_ref().map(|aa| {
            self.active_anti_affinity_peers(
                &sandbox.tenant,
                aa.normalized_key(),
                Some(sandbox.sandbox.as_str()),
            )
        });
        select_node_for_sandbox_from_narrow_inputs(
            capacities,
            &self.nodes,
            sandbox,
            snapshot_kind,
            gpu_cp_compat.as_ref(),
            checkpoint_remote_state.as_ref(),
            aa_peers.as_deref(),
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            preferred_artifacts,
            cloud_policy,
        )
    }

    #[must_use]
    pub fn select_node_for_spec_with_strategy_in_pool(
        &self,
        vcpu_count: u32,
        memory_mib: u64,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        strategy: SchedulerStrategy,
        pool: Option<&str>,
    ) -> Option<NodeCapacityView> {
        self.select_node_for_spec_with_strategy_in_pool_and_compat(
            vcpu_count,
            memory_mib,
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            pool,
            None,
        )
    }

    /// Selects a schedulable fresh node able to fit `(vcpu_count, memory_mib)` using
    /// the requested [`SchedulerStrategy`] across any pool.
    #[must_use]
    pub fn select_node_for_spec_with_strategy(
        &self,
        vcpu_count: u32,
        memory_mib: u64,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        strategy: SchedulerStrategy,
    ) -> Option<NodeCapacityView> {
        self.select_node_for_spec_with_strategy_in_pool(
            vcpu_count,
            memory_mib,
            now_unix_ms,
            max_heartbeat_age_ms,
            strategy,
            None,
        )
    }

    /// Selects the least-loaded schedulable node able to fit `(vcpu_count, memory_mib)`.
    ///
    /// Soft-cordoned nodes (`capacity == 0`, e.g., under host physical RAM pressure)
    /// and nodes whose last heartbeat is older than `max_heartbeat_age_ms` (when non-zero)
    /// are excluded. Ties break by remaining CPU headroom, then lexicographical node ID.
    #[must_use]
    pub fn select_node_for_spec(
        &self,
        vcpu_count: u32,
        memory_mib: u64,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Option<NodeCapacityView> {
        self.select_node_for_spec_with_strategy(
            vcpu_count,
            memory_mib,
            now_unix_ms,
            max_heartbeat_age_ms,
            SchedulerStrategy::LeastLoaded,
        )
    }

    /// Builds a mutable anti-affinity placement table keyed by
    /// `(tenant, normalized_key) -> Vec<(sandbox_id, PlacedPeer)>` so batch
    /// migration planners (`plan_defrag`, `plan_rebalance`,
    /// `plan_cross_pool_drain_back`) never violate `Hard` anti-affinity
    /// constraints even when multiple peers move in the same pass (Issue #145).
    fn build_simulated_anti_affinity_peers(
        &self,
    ) -> HashMap<(String, String), Vec<(String, mabox_core::fsm::postgres_ha::PlacedPeer)>> {
        let node_az_by_id: HashMap<&str, Option<&str>> = self
            .nodes
            .iter()
            .map(|n| (n.id.as_str(), n.availability_zone.as_deref()))
            .collect();
        let mut by_group: HashMap<
            (String, String),
            Vec<(String, mabox_core::fsm::postgres_ha::PlacedPeer)>,
        > = HashMap::new();
        for sb in &self.sandboxes {
            if !matches!(
                sb.observed,
                SandboxStateWire::Creating
                    | SandboxStateWire::Running
                    | SandboxStateWire::Stopping
                    | SandboxStateWire::Dormant
            ) {
                continue;
            }
            let Some(node_id) = sb.assigned_node.as_deref() else {
                continue;
            };
            let Some(aa) = sb.policy.anti_affinity.as_ref() else {
                continue;
            };
            let az = node_az_by_id
                .get(node_id)
                .and_then(|opt| opt.map(str::to_owned));
            by_group
                .entry((sb.tenant.clone(), aa.normalized_key().to_owned()))
                .or_default()
                .push((
                    sb.sandbox.clone(),
                    mabox_core::fsm::postgres_ha::PlacedPeer {
                        node_id: node_id.to_owned(),
                        availability_zone: az,
                    },
                ));
        }
        by_group
    }

    fn candidate_satisfies_anti_affinity(
        sandbox: &PersistedSandbox,
        candidate: &NodeCapacityView,
        sim_peers: &HashMap<
            (String, String),
            Vec<(String, mabox_core::fsm::postgres_ha::PlacedPeer)>,
        >,
    ) -> bool {
        let Some(aa) = sandbox.policy.anti_affinity.as_ref() else {
            return true;
        };
        let peers: Vec<mabox_core::fsm::postgres_ha::PlacedPeer> = sim_peers
            .get(&(sandbox.tenant.clone(), aa.normalized_key().to_owned()))
            .map_or_default(|entries| {
                entries
                    .iter()
                    .filter(|(sb_id, _)| sb_id != &sandbox.sandbox)
                    .map(|(_, peer)| peer.clone())
                    .collect()
            });
        matches!(
            mabox_core::fsm::postgres_ha::evaluate_anti_affinity_candidate(
                aa,
                &candidate.id,
                candidate.availability_zone.as_deref(),
                placement_role_from_node_role(candidate.role),
                &peers,
            ),
            mabox_core::fsm::postgres_ha::AntiAffinityDecision::Eligible { .. }
        )
    }

    fn record_simulated_anti_affinity_move(
        sandbox: &PersistedSandbox,
        target_node: &NodeCapacityView,
        sim_peers: &mut HashMap<
            (String, String),
            Vec<(String, mabox_core::fsm::postgres_ha::PlacedPeer)>,
        >,
    ) {
        let Some(aa) = sandbox.policy.anti_affinity.as_ref() else {
            return;
        };
        let group = sim_peers
            .entry((sandbox.tenant.clone(), aa.normalized_key().to_owned()))
            .or_default();
        let updated = mabox_core::fsm::postgres_ha::PlacedPeer {
            node_id: target_node.id.clone(),
            availability_zone: target_node.availability_zone.clone(),
        };
        if let Some((_, existing)) = group
            .iter_mut()
            .find(|(sb_id, _)| sb_id == &sandbox.sandbox)
        {
            *existing = updated;
        } else {
            group.push((sandbox.sandbox.clone(), updated));
        }
    }

    /// Plans deterministic bin-packing migrations from low-utilization worker nodes
    /// onto denser nodes without ever oversubscribing a target node.
    #[must_use]
    pub fn plan_defrag(&self, config: &DefragConfig) -> Vec<DefragMigrationPlan> {
        self.plan_defrag_with_policy(config, None)
    }

    /// Plans deterministic bin-packing migrations while enforcing `Hard`
    /// anti-affinity, optional [`CloudIsolationPolicy`], and heartbeat-fresh
    /// busy-sandbox detection (Issue #145).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn plan_defrag_with_policy(
        &self,
        config: &DefragConfig,
        cloud_policy: Option<&CloudIsolationPolicy>,
    ) -> Vec<DefragMigrationPlan> {
        if config.max_migrations == 0 {
            return Vec::new();
        }
        let fresh_nodes: Vec<NodeCapacityView> = self
            .node_capacities()
            .into_iter()
            .filter(|node| {
                if !node.schedulable {
                    return false;
                }
                if config.max_heartbeat_age_ms > 0
                    && config
                        .now_unix_ms
                        .saturating_sub(node.last_heartbeat_unix_ms)
                        > config.max_heartbeat_age_ms
                {
                    return false;
                }
                true
            })
            .collect();
        if fresh_nodes.len() < 2 {
            return Vec::new();
        }

        let mut source_nodes: Vec<&NodeCapacityView> = fresh_nodes
            .iter()
            .filter(|node| {
                node.active_sandboxes > 0
                    && node_utilization_pct(
                        node.allocated_cpu,
                        node.capacity_cpu,
                        node.allocated_memory_mib,
                        node.capacity_memory_mib,
                    ) <= config.max_source_utilization_pct
            })
            .collect();
        source_nodes.sort_by(|left, right| {
            let left_util = node_utilization_pct(
                left.allocated_cpu,
                left.capacity_cpu,
                left.allocated_memory_mib,
                left.capacity_memory_mib,
            );
            let right_util = node_utilization_pct(
                right.allocated_cpu,
                right.capacity_cpu,
                right.allocated_memory_mib,
                right.capacity_memory_mib,
            );
            left.active_sandboxes
                .cmp(&right.active_sandboxes)
                .then_with(|| left_util.cmp(&right_util))
                .then_with(|| left.id.cmp(&right.id))
        });

        // Simulated capacity state for every fresh schedulable node so target nodes
        // are never oversubscribed across multiple planned migrations.
        let mut sim_nodes: BTreeMap<String, NodeCapacityView> = fresh_nodes
            .iter()
            .map(|node| (node.id.clone(), node.clone()))
            .collect();
        let mut sim_peers = self.build_simulated_anti_affinity_peers();
        let mut chosen_sources: HashSet<String> = HashSet::new();
        let mut chosen_targets: HashSet<String> = HashSet::new();
        let mut plans = Vec::new();

        let eval_now = resolve_eval_now(config.now_unix_ms);
        let busy_sandboxes = self.busy_sandbox_keys_at(eval_now, config.max_heartbeat_age_ms);

        for source in source_nodes {
            if plans.len() >= config.max_migrations {
                break;
            }
            if chosen_targets.contains(&source.id) {
                continue;
            }
            let mut running_sandboxes: Vec<&PersistedSandbox> = self
                .sandboxes
                .iter()
                .filter(|sandbox| {
                    sandbox.assigned_node.as_deref() == Some(source.id.as_str())
                        && sandbox.observed == SandboxStateWire::Running
                        && sandbox.desired == DesiredState::Running
                        && !sandbox.policy.ephemeral
                        && (!config.protect_busy_sandboxes
                            || !busy_sandboxes
                                .contains(&(sandbox.tenant.as_str(), sandbox.sandbox.as_str())))
                })
                .collect();
            // Idle-first: migrate least-recently-active sandboxes first so interactive
            // workloads remain undisturbed.
            running_sandboxes.sort_by(|left, right| {
                left.last_activity_unix_ms
                    .cmp(&right.last_activity_unix_ms)
                    .then_with(|| left.tenant.cmp(&right.tenant))
                    .then_with(|| left.sandbox.cmp(&right.sandbox))
            });

            for sandbox in running_sandboxes {
                if plans.len() >= config.max_migrations {
                    break;
                }
                let need_cpu = u32::from(sandbox.spec.vcpu_count);
                let need_millicores = u64::from(sandbox.effective_cpu_millicores());
                let need_mem = u64::from(sandbox.spec.memory_mib);
                let need_gpus = u32::from(sandbox.policy.gpu_count);
                let sb_req = SchedulingRequirements::from_sandbox(sandbox, cloud_policy);

                let best_target_id = sim_nodes
                    .values()
                    .filter(|candidate| {
                        candidate.id != source.id
                            && candidate.pool == source.pool
                            && !chosen_sources.contains(&candidate.id)
                            && candidate.active_sandboxes > 0
                            && Self::candidate_satisfies_anti_affinity(
                                sandbox, candidate, &sim_peers,
                            )
                            && candidate.match_isolation_and_resources(&sb_req).is_some()
                            && candidate.available_cpu >= need_cpu
                            && candidate.available_memory_mib >= need_mem
                            && candidate.allocated_cpu.saturating_add(need_cpu)
                                <= candidate.physical_cpu
                            && candidate.allocated_memory_mib.saturating_add(need_mem)
                                <= candidate.physical_memory_mib
                            && Self::resolve_migration_transport(
                                source,
                                candidate,
                                config.migration_transport,
                            )
                            .is_some()
                    })
                    .max_by(|left, right| {
                        let left_util = node_utilization_pct(
                            left.allocated_cpu,
                            left.physical_cpu,
                            left.allocated_memory_mib,
                            left.physical_memory_mib,
                        );
                        let right_util = node_utilization_pct(
                            right.allocated_cpu,
                            right.physical_cpu,
                            right.allocated_memory_mib,
                            right.physical_memory_mib,
                        );
                        left_util
                            .cmp(&right_util)
                            .then_with(|| {
                                left.allocated_memory_mib.cmp(&right.allocated_memory_mib)
                            })
                            .then_with(|| right.id.cmp(&left.id))
                    })
                    .map(|node| node.id.clone());

                if let Some(target_id) = best_target_id {
                    let transport = sim_nodes
                        .get(&target_id)
                        .and_then(|dst| {
                            Self::resolve_migration_transport(
                                source,
                                dst,
                                config.migration_transport,
                            )
                        })
                        .unwrap_or(MigrationTransport::Remote);
                    if let Some(target_sim) = sim_nodes.get_mut(&target_id) {
                        target_sim.allocated_cpu =
                            target_sim.allocated_cpu.saturating_add(need_cpu);
                        target_sim.allocated_cpu_millicores = target_sim
                            .allocated_cpu_millicores
                            .saturating_add(need_millicores);
                        target_sim.allocated_memory_mib =
                            target_sim.allocated_memory_mib.saturating_add(need_mem);
                        target_sim.allocated_gpus =
                            target_sim.allocated_gpus.saturating_add(need_gpus);
                        target_sim.available_cpu =
                            target_sim.available_cpu.saturating_sub(need_cpu);
                        target_sim.available_cpu_millicores = target_sim
                            .available_cpu_millicores
                            .saturating_sub(need_millicores);
                        target_sim.available_memory_mib =
                            target_sim.available_memory_mib.saturating_sub(need_mem);
                        target_sim.available_gpus =
                            target_sim.available_gpus.saturating_sub(need_gpus);
                        target_sim.active_sandboxes = target_sim.active_sandboxes.saturating_add(1);
                        Self::record_simulated_anti_affinity_move(
                            sandbox,
                            target_sim,
                            &mut sim_peers,
                        );
                    }
                    chosen_sources.insert(source.id.clone());
                    chosen_targets.insert(target_id.clone());
                    plans.push(DefragMigrationPlan {
                        tenant: sandbox.tenant.clone(),
                        sandbox: sandbox.sandbox.clone(),
                        source_node: source.id.clone(),
                        target_node: target_id,
                        vcpu_count: sandbox.spec.vcpu_count,
                        memory_mib: sandbox.spec.memory_mib,
                        current_revision: sandbox.revision,
                        current_generation: sandbox.runtime_generation,
                        current_fence_token: sandbox.fence_token,
                        transport,
                    });
                }
            }
        }

        plans
    }

    /// Plans smooth, idle-first migrations to shed load from nodes that are:
    /// 1. Preempting (`preempting == true`, e.g. GCP Spot 30s termination notice),
    /// 2. Under host physical RAM pressure (`host_memory_used_pct >= max_host_memory_used_pct`), or
    /// 3. Temporarily spilling into their mild overcommit sponge zone (`allocated > physical`).
    ///
    /// Target nodes must be healthy, non-preempting, below the host memory pressure
    /// hysteresis ceiling, and able to absorb the sandbox strictly inside their 1:1
    /// physical comfort zone (`target.allocated + need <= target.physical`). Sandboxes
    /// with active in-flight `Exec` operations are skipped on overcommitted/pressured
    /// nodes (when `protect_busy_sandboxes` is enabled) so user commands are not
    /// interrupted.
    #[must_use]
    pub fn plan_rebalance(&self, config: &RebalanceConfig) -> Vec<RebalanceMigrationPlan> {
        self.plan_rebalance_with_policy(config, None)
    }

    /// Policy-aware variant of [`Self::plan_rebalance`] enforcing `Hard`
    /// anti-affinity, optional [`CloudIsolationPolicy`], target pressure
    /// headroom hysteresis, `HighDensity` per-source spike caps, and
    /// heartbeat-fresh busy-sandbox detection (Issue #145).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn plan_rebalance_with_policy(
        &self,
        config: &RebalanceConfig,
        cloud_policy: Option<&CloudIsolationPolicy>,
    ) -> Vec<RebalanceMigrationPlan> {
        if config.max_migrations == 0 {
            return Vec::new();
        }
        let fresh_nodes: Vec<NodeCapacityView> = self
            .node_capacities()
            .into_iter()
            .filter(|node| {
                config.max_heartbeat_age_ms == 0
                    || config
                        .now_unix_ms
                        .saturating_sub(node.last_heartbeat_unix_ms)
                        <= config.max_heartbeat_age_ms
            })
            .collect();
        if fresh_nodes.is_empty() {
            return Vec::new();
        }

        let mut sim_nodes: BTreeMap<String, NodeCapacityView> = fresh_nodes
            .iter()
            .map(|node| (node.id.clone(), node.clone()))
            .collect();
        let mut sim_peers = self.build_simulated_anti_affinity_peers();

        let classify_source = |node: &NodeCapacityView| -> Option<RebalanceReason> {
            if node.active_sandboxes == 0 {
                return None;
            }
            if node.preempting {
                return Some(RebalanceReason::Preempting);
            }
            if node.capacity_gpus > 0
                && node
                    .surplus_telemetry
                    .is_some_and(|t| t.posture.requires_preemptive_shedding())
            {
                return Some(RebalanceReason::GpuHostSurplusPressure);
            }
            if node.lifecycle_state == NodeLifecycleState::Draining {
                return Some(RebalanceReason::Draining);
            }
            if config.max_host_memory_used_pct > 0
                && node.host_memory_used_pct >= config.max_host_memory_used_pct
            {
                return Some(RebalanceReason::HostMemoryPressure);
            }
            if config.max_host_cpu_used_pct > 0
                && node.host_cpu_used_pct >= config.max_host_cpu_used_pct
            {
                return Some(RebalanceReason::HostCpuPressure);
            }
            if config.evacuate_overcommitted && node.overcommitted {
                return Some(RebalanceReason::Overcommitted);
            }
            None
        };

        let mut sources: Vec<(u8, RebalanceReason, String)> = fresh_nodes
            .iter()
            .filter_map(|node| {
                let reason = classify_source(node)?;
                let priority = match reason {
                    RebalanceReason::Preempting => 0,
                    RebalanceReason::GpuHostSurplusPressure => 1,
                    RebalanceReason::Draining => 2,
                    RebalanceReason::HostMemoryPressure => 3,
                    RebalanceReason::HostCpuPressure => 4,
                    RebalanceReason::Overcommitted => 5,
                };
                Some((priority, reason, node.id.clone()))
            })
            .collect();
        sources.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.2.cmp(&right.2)));

        let source_ids: HashSet<String> = sources.iter().map(|(_, _, id)| id.clone()).collect();
        let mut plans = Vec::new();
        let eval_now = resolve_eval_now(config.now_unix_ms);
        let busy_sandboxes = self.busy_sandbox_keys_at(eval_now, config.max_heartbeat_age_ms);

        for (_, reason, source_id) in sources {
            if plans.len() >= config.max_migrations {
                break;
            }
            let drain_deadline_passed = sim_nodes
                .get(&source_id)
                .and_then(|n| n.drain_deadline_unix_ms)
                .is_some_and(|dl| eval_now >= dl);
            let mut candidates: Vec<(bool, &PersistedSandbox)> = self
                .sandboxes
                .iter()
                .filter(|sandbox| {
                    sandbox.assigned_node.as_deref() == Some(source_id.as_str())
                        && sandbox.observed == SandboxStateWire::Running
                        && sandbox.desired == DesiredState::Running
                        && !sandbox.policy.ephemeral
                })
                .filter_map(|sandbox| {
                    let is_busy = busy_sandboxes
                        .contains(&(sandbox.tenant.as_str(), sandbox.sandbox.as_str()));
                    if reason == RebalanceReason::GpuHostSurplusPressure {
                        // Only preemptible CPU-only elastic sandboxes (`S`) are shed off
                        // a GPU host; GPU-holding primary workloads (`R`) are never touched.
                        if sandbox.policy.gpu_count != 0
                            || sandbox.policy.disruption == DisruptionPolicy::WaitUntilExpiry
                        {
                            return None;
                        }
                        let offload_blocked = sim_nodes
                            .get(&source_id)
                            .and_then(|n| n.surplus_telemetry)
                            .is_some_and(|t| t.posture == HostSurplusPosture::CpuOffloadBlocked);
                        if is_busy && config.protect_busy_sandboxes && !offload_blocked {
                            return None;
                        }
                        return Some((is_busy, sandbox));
                    }
                    if reason == RebalanceReason::Draining {
                        return match sandbox.policy.disruption {
                            DisruptionPolicy::WaitUntilExpiry
                            | DisruptionPolicy::DestroyOnShutdown => None,
                            DisruptionPolicy::ImmediateCheckpoint => Some((is_busy, sandbox)),
                            DisruptionPolicy::MigrateWhenIdle => {
                                if !is_busy
                                    || !config.protect_busy_sandboxes
                                    || drain_deadline_passed
                                {
                                    Some((is_busy, sandbox))
                                } else {
                                    None
                                }
                            }
                        };
                    }
                    if is_busy && config.protect_busy_sandboxes {
                        if reason == RebalanceReason::Preempting && config.allow_busy_on_preempting
                        {
                            Some((true, sandbox))
                        } else {
                            None
                        }
                    } else {
                        Some((is_busy, sandbox))
                    }
                })
                .collect();

            // When `park_idle_on_preempting` is enabled on a preempting host:
            //   1. Actively executing sandboxes (`is_busy = true`) get first claim
            //      on scarce healthy peer capacity (most recently active first).
            //   2. Idle sandboxes park directly as `Paused` in remote object storage
            //      ($0 compute; `mabox-edge-proxy` auto-resumes them on demand).
            // Otherwise preserve the default smooth idle-first ordering.
            if reason == RebalanceReason::Preempting && config.park_idle_on_preempting {
                candidates.sort_by(|left, right| {
                    right
                        .0
                        .cmp(&left.0)
                        .then_with(|| {
                            right
                                .1
                                .last_activity_unix_ms
                                .cmp(&left.1.last_activity_unix_ms)
                        })
                        .then_with(|| left.1.tenant.cmp(&right.1.tenant))
                        .then_with(|| left.1.sandbox.cmp(&right.1.sandbox))
                });
            } else {
                // Idle sandboxes strictly first (is_busy = false < true), then oldest activity first.
                candidates.sort_by(|left, right| {
                    left.0
                        .cmp(&right.0)
                        .then_with(|| {
                            left.1
                                .last_activity_unix_ms
                                .cmp(&right.1.last_activity_unix_ms)
                        })
                        .then_with(|| left.1.tenant.cmp(&right.1.tenant))
                        .then_with(|| left.1.sandbox.cmp(&right.1.sandbox))
                });
            }

            let mut shed_on_source = 0_usize;
            for (is_busy, sandbox) in candidates {
                if plans.len() >= config.max_migrations {
                    break;
                }
                let Some(source_sim) = sim_nodes.get(&source_id) else {
                    break;
                };
                match reason {
                    RebalanceReason::Preempting
                    | RebalanceReason::Draining
                    | RebalanceReason::GpuHostSurplusPressure => {}
                    RebalanceReason::Overcommitted => {
                        if source_sim.allocated_cpu <= source_sim.physical_cpu
                            && source_sim.allocated_memory_mib <= source_sim.physical_memory_mib
                        {
                            break;
                        }
                    }
                    RebalanceReason::HostMemoryPressure | RebalanceReason::HostCpuPressure => {
                        if !config.evacuate_overcommitted
                            && config.max_high_density_migrations_per_source > 0
                            && shed_on_source >= config.max_high_density_migrations_per_source
                        {
                            break;
                        }
                        if shed_on_source > 0
                            && source_sim.allocated_cpu <= source_sim.physical_cpu
                            && source_sim.allocated_memory_mib <= source_sim.physical_memory_mib
                        {
                            break;
                        }
                    }
                }

                let source_pool = source_sim.pool.clone();
                let need_cpu = u32::from(sandbox.spec.vcpu_count);
                let need_millicores = u64::from(sandbox.effective_cpu_millicores());
                let need_mem = u64::from(sandbox.spec.memory_mib);
                let need_gpus = u32::from(sandbox.policy.gpu_count);
                let sb_req = SchedulingRequirements::from_sandbox(sandbox, cloud_policy);

                let allow_remote_park = config.migration_transport != MigrationTransport::Peer;
                // Park idle sandboxes directly in remote object storage during
                // preemption when `park_idle_on_preempting` is enabled.
                if reason == RebalanceReason::Preempting
                    && config.park_idle_on_preempting
                    && allow_remote_park
                    && !is_busy
                {
                    if let Some(src) = sim_nodes.get_mut(&source_id) {
                        src.allocated_cpu = src.allocated_cpu.saturating_sub(need_cpu);
                        src.allocated_cpu_millicores =
                            src.allocated_cpu_millicores.saturating_sub(need_millicores);
                        src.allocated_memory_mib =
                            src.allocated_memory_mib.saturating_sub(need_mem);
                        src.allocated_gpus = src.allocated_gpus.saturating_sub(need_gpus);
                        src.available_cpu = src.capacity_cpu.saturating_sub(src.allocated_cpu);
                        src.available_cpu_millicores = src
                            .capacity_cpu_millicores
                            .saturating_sub(src.allocated_cpu_millicores);
                        src.available_memory_mib = src
                            .capacity_memory_mib
                            .saturating_sub(src.allocated_memory_mib);
                        src.available_gpus = src.capacity_gpus.saturating_sub(src.allocated_gpus);
                        src.active_sandboxes = src.active_sandboxes.saturating_sub(1);
                    }
                    shed_on_source += 1;
                    plans.push(RebalanceMigrationPlan {
                        migration: DefragMigrationPlan {
                            tenant: sandbox.tenant.clone(),
                            sandbox: sandbox.sandbox.clone(),
                            source_node: source_id.clone(),
                            target_node: String::new(),
                            vcpu_count: sandbox.spec.vcpu_count,
                            memory_mib: sandbox.spec.memory_mib,
                            current_revision: sandbox.revision,
                            current_generation: sandbox.runtime_generation,
                            current_fence_token: sandbox.fence_token,
                            transport: MigrationTransport::Remote,
                        },
                        reason,
                        action: RebalanceAction::ParkInObjectStore,
                    });
                    continue;
                }

                let allow_sponge_rescue =
                    reason == RebalanceReason::Preempting && config.park_idle_on_preempting;
                let source_snapshot = source_sim.clone();
                let best_target_id = sim_nodes
                    .values()
                    .filter(|candidate| {
                        let fits_policy_bound =
                            if config.evacuate_overcommitted && !allow_sponge_rescue {
                                candidate.allocated_cpu.saturating_add(need_cpu)
                                    <= candidate.physical_cpu
                                    && candidate.allocated_memory_mib.saturating_add(need_mem)
                                        <= candidate.physical_memory_mib
                            } else {
                                true
                            };
                        let pool_matches = if reason == RebalanceReason::GpuHostSurplusPressure {
                            candidate.capacity_gpus == 0 && sandbox.allows_pool(&candidate.pool)
                        } else {
                            candidate.pool == source_pool
                        };
                        candidate.id != source_id
                            && pool_matches
                            && !source_ids.contains(&candidate.id)
                            && candidate.schedulable
                            && !candidate.preempting
                            && Self::candidate_satisfies_anti_affinity(
                                sandbox, candidate, &sim_peers,
                            )
                            && candidate.match_isolation_and_resources(&sb_req).is_some()
                            && config.is_node_cool(
                                candidate.host_memory_used_pct,
                                candidate.host_cpu_used_pct,
                            )
                            && candidate.available_cpu >= need_cpu
                            && candidate.available_memory_mib >= need_mem
                            && fits_policy_bound
                            && Self::resolve_migration_transport(
                                &source_snapshot,
                                candidate,
                                config.migration_transport,
                            )
                            .is_some()
                    })
                    .max_by(|left, right| {
                        let (
                            left_headroom_mem,
                            right_headroom_mem,
                            left_headroom_cpu,
                            right_headroom_cpu,
                        ) = if config.evacuate_overcommitted && !allow_sponge_rescue {
                            (
                                left.physical_memory_mib
                                    .saturating_sub(left.allocated_memory_mib),
                                right
                                    .physical_memory_mib
                                    .saturating_sub(right.allocated_memory_mib),
                                left.physical_cpu.saturating_sub(left.allocated_cpu),
                                right.physical_cpu.saturating_sub(right.allocated_cpu),
                            )
                        } else {
                            (
                                left.available_memory_mib,
                                right.available_memory_mib,
                                left.available_cpu,
                                right.available_cpu,
                            )
                        };
                        right
                            .host_memory_used_pct
                            .cmp(&left.host_memory_used_pct)
                            .then_with(|| right.host_cpu_used_pct.cmp(&left.host_cpu_used_pct))
                            .then_with(|| left_headroom_mem.cmp(&right_headroom_mem))
                            .then_with(|| left_headroom_cpu.cmp(&right_headroom_cpu))
                            .then_with(|| right.id.cmp(&left.id))
                    })
                    .map(|node| node.id.clone());

                if let Some(target_id) = best_target_id {
                    let transport = sim_nodes
                        .get(&target_id)
                        .and_then(|dst| {
                            Self::resolve_migration_transport(
                                &source_snapshot,
                                dst,
                                config.migration_transport,
                            )
                        })
                        .unwrap_or(MigrationTransport::Remote);
                    if let Some(src) = sim_nodes.get_mut(&source_id) {
                        src.allocated_cpu = src.allocated_cpu.saturating_sub(need_cpu);
                        src.allocated_cpu_millicores =
                            src.allocated_cpu_millicores.saturating_sub(need_millicores);
                        src.allocated_memory_mib =
                            src.allocated_memory_mib.saturating_sub(need_mem);
                        src.allocated_gpus = src.allocated_gpus.saturating_sub(need_gpus);
                        src.available_cpu = src.capacity_cpu.saturating_sub(src.allocated_cpu);
                        src.available_cpu_millicores = src
                            .capacity_cpu_millicores
                            .saturating_sub(src.allocated_cpu_millicores);
                        src.available_memory_mib = src
                            .capacity_memory_mib
                            .saturating_sub(src.allocated_memory_mib);
                        src.available_gpus = src.capacity_gpus.saturating_sub(src.allocated_gpus);
                        src.active_sandboxes = src.active_sandboxes.saturating_sub(1);
                    }
                    if let Some(dst) = sim_nodes.get_mut(&target_id) {
                        dst.allocated_cpu = dst.allocated_cpu.saturating_add(need_cpu);
                        dst.allocated_cpu_millicores =
                            dst.allocated_cpu_millicores.saturating_add(need_millicores);
                        dst.allocated_memory_mib =
                            dst.allocated_memory_mib.saturating_add(need_mem);
                        dst.allocated_gpus = dst.allocated_gpus.saturating_add(need_gpus);
                        dst.available_cpu = dst.capacity_cpu.saturating_sub(dst.allocated_cpu);
                        dst.available_cpu_millicores = dst
                            .capacity_cpu_millicores
                            .saturating_sub(dst.allocated_cpu_millicores);
                        dst.available_memory_mib = dst
                            .capacity_memory_mib
                            .saturating_sub(dst.allocated_memory_mib);
                        dst.available_gpus = dst.capacity_gpus.saturating_sub(dst.allocated_gpus);
                        dst.active_sandboxes = dst.active_sandboxes.saturating_add(1);
                        Self::record_simulated_anti_affinity_move(sandbox, dst, &mut sim_peers);
                    }
                    shed_on_source += 1;
                    plans.push(RebalanceMigrationPlan {
                        migration: DefragMigrationPlan {
                            tenant: sandbox.tenant.clone(),
                            sandbox: sandbox.sandbox.clone(),
                            source_node: source_id.clone(),
                            target_node: target_id,
                            vcpu_count: sandbox.spec.vcpu_count,
                            memory_mib: sandbox.spec.memory_mib,
                            current_revision: sandbox.revision,
                            current_generation: sandbox.runtime_generation,
                            current_fence_token: sandbox.fence_token,
                            transport,
                        },
                        reason,
                        action: RebalanceAction::Migrate,
                    });
                } else if ((reason == RebalanceReason::Preempting
                    && config.park_idle_on_preempting)
                    || reason == RebalanceReason::GpuHostSurplusPressure)
                    && allow_remote_park
                {
                    // No healthy peer has headroom yet (e.g., single-node Spot host or
                    // saturated pool while replacement nodes boot): park cleanly in
                    // remote object storage so live state is never lost.
                    if let Some(src) = sim_nodes.get_mut(&source_id) {
                        src.allocated_cpu = src.allocated_cpu.saturating_sub(need_cpu);
                        src.allocated_cpu_millicores =
                            src.allocated_cpu_millicores.saturating_sub(need_millicores);
                        src.allocated_memory_mib =
                            src.allocated_memory_mib.saturating_sub(need_mem);
                        src.allocated_gpus = src.allocated_gpus.saturating_sub(need_gpus);
                        src.available_cpu = src.capacity_cpu.saturating_sub(src.allocated_cpu);
                        src.available_cpu_millicores = src
                            .capacity_cpu_millicores
                            .saturating_sub(src.allocated_cpu_millicores);
                        src.available_memory_mib = src
                            .capacity_memory_mib
                            .saturating_sub(src.allocated_memory_mib);
                        src.available_gpus = src.capacity_gpus.saturating_sub(src.allocated_gpus);
                        src.active_sandboxes = src.active_sandboxes.saturating_sub(1);
                    }
                    shed_on_source += 1;
                    plans.push(RebalanceMigrationPlan {
                        migration: DefragMigrationPlan {
                            tenant: sandbox.tenant.clone(),
                            sandbox: sandbox.sandbox.clone(),
                            source_node: source_id.clone(),
                            target_node: String::new(),
                            vcpu_count: sandbox.spec.vcpu_count,
                            memory_mib: sandbox.spec.memory_mib,
                            current_revision: sandbox.revision,
                            current_generation: sandbox.runtime_generation,
                            current_fence_token: sandbox.fence_token,
                            transport: MigrationTransport::Remote,
                        },
                        reason,
                        action: RebalanceAction::ParkInObjectStore,
                    });
                }
            }
        }

        plans
    }

    /// Plans smooth cross-pool drain-back migrations from a temporary fast-boot
    /// spillover pool (`source_pool`) back onto healthy nodes in a primary
    /// bare-metal/high-density pool (`target_pool`) once the primary pool is
    /// ready with spare headroom.
    #[must_use]
    pub fn plan_cross_pool_drain_back(
        &self,
        source_pool: &str,
        target_pool: &str,
        config: &RebalanceConfig,
    ) -> Vec<RebalanceMigrationPlan> {
        self.plan_cross_pool_drain_back_with_policy(source_pool, target_pool, config, None)
    }

    /// Policy-aware variant of [`Self::plan_cross_pool_drain_back`] enforcing
    /// `!sandbox.policy.ephemeral`, `Hard` anti-affinity, optional
    /// [`CloudIsolationPolicy`], target pressure headroom hysteresis, and
    /// heartbeat-fresh busy-sandbox detection (Issue #145).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn plan_cross_pool_drain_back_with_policy(
        &self,
        source_pool: &str,
        target_pool: &str,
        config: &RebalanceConfig,
        cloud_policy: Option<&CloudIsolationPolicy>,
    ) -> Vec<RebalanceMigrationPlan> {
        let src_pool = normalize_pool_id(source_pool);
        let dst_pool = normalize_pool_id(target_pool);
        if config.max_migrations == 0 || src_pool == dst_pool {
            return Vec::new();
        }
        let fresh_nodes: Vec<NodeCapacityView> = self
            .node_capacities()
            .into_iter()
            .filter(|node| {
                config.max_heartbeat_age_ms == 0
                    || config
                        .now_unix_ms
                        .saturating_sub(node.last_heartbeat_unix_ms)
                        <= config.max_heartbeat_age_ms
            })
            .collect();
        let mut sim_targets: BTreeMap<String, NodeCapacityView> = fresh_nodes
            .iter()
            .filter(|node| {
                node.pool == dst_pool
                    && node.schedulable
                    && !node.preempting
                    && config.is_node_cool(node.host_memory_used_pct, node.host_cpu_used_pct)
            })
            .map(|node| (node.id.clone(), node.clone()))
            .collect();
        if sim_targets.is_empty() {
            return Vec::new();
        }
        let source_node_ids: HashSet<&str> = fresh_nodes
            .iter()
            .filter(|node| node.pool == src_pool && node.active_sandboxes > 0)
            .map(|node| node.id.as_str())
            .collect();
        if source_node_ids.is_empty() {
            return Vec::new();
        }

        let eval_now = resolve_eval_now(config.now_unix_ms);
        let busy_sandboxes = self.busy_sandbox_keys_at(eval_now, config.max_heartbeat_age_ms);
        let mut sim_peers = self.build_simulated_anti_affinity_peers();
        let mut candidates: Vec<&PersistedSandbox> = self
            .sandboxes
            .iter()
            .filter(|sandbox| {
                sandbox
                    .assigned_node
                    .as_deref()
                    .is_some_and(|node_id| source_node_ids.contains(node_id))
                    && sandbox.observed == SandboxStateWire::Running
                    && sandbox.desired == DesiredState::Running
                    && !sandbox.policy.ephemeral
                    && sandbox.allows_pool(dst_pool)
                    && !(config.protect_busy_sandboxes
                        && busy_sandboxes
                            .contains(&(sandbox.tenant.as_str(), sandbox.sandbox.as_str())))
            })
            .collect();
        candidates.sort_by(|left, right| {
            left.last_activity_unix_ms
                .cmp(&right.last_activity_unix_ms)
                .then_with(|| left.tenant.cmp(&right.tenant))
                .then_with(|| left.sandbox.cmp(&right.sandbox))
        });

        let mut plans = Vec::new();
        for sandbox in candidates {
            if plans.len() >= config.max_migrations {
                break;
            }
            let Some(source_node) = sandbox.assigned_node.as_deref() else {
                continue;
            };
            let need_cpu = u32::from(sandbox.spec.vcpu_count);
            let need_millicores = u64::from(sandbox.effective_cpu_millicores());
            let need_mem = u64::from(sandbox.spec.memory_mib);
            let need_gpus = u32::from(sandbox.policy.gpu_count);
            let sb_req = SchedulingRequirements::from_sandbox(sandbox, cloud_policy);
            let best_target = sim_targets
                .values()
                .filter(|candidate| {
                    Self::candidate_satisfies_anti_affinity(sandbox, candidate, &sim_peers)
                        && candidate.match_isolation_and_resources(&sb_req).is_some()
                        && candidate.available_cpu >= need_cpu
                        && candidate.available_memory_mib >= need_mem
                        && (!config.evacuate_overcommitted
                            || (candidate.allocated_cpu.saturating_add(need_cpu)
                                <= candidate.physical_cpu
                                && candidate.allocated_memory_mib.saturating_add(need_mem)
                                    <= candidate.physical_memory_mib))
                })
                .max_by(|left, right| {
                    right
                        .host_memory_used_pct
                        .cmp(&left.host_memory_used_pct)
                        .then_with(|| left.available_memory_mib.cmp(&right.available_memory_mib))
                        .then_with(|| left.available_cpu.cmp(&right.available_cpu))
                        .then_with(|| right.id.cmp(&left.id))
                })
                .map(|node| node.id.clone());

            if let Some(target_id) = best_target {
                if let Some(dst) = sim_targets.get_mut(&target_id) {
                    dst.allocated_cpu = dst.allocated_cpu.saturating_add(need_cpu);
                    dst.allocated_cpu_millicores =
                        dst.allocated_cpu_millicores.saturating_add(need_millicores);
                    dst.allocated_memory_mib = dst.allocated_memory_mib.saturating_add(need_mem);
                    dst.allocated_gpus = dst.allocated_gpus.saturating_add(need_gpus);
                    dst.available_cpu = dst.capacity_cpu.saturating_sub(dst.allocated_cpu);
                    dst.available_cpu_millicores = dst
                        .capacity_cpu_millicores
                        .saturating_sub(dst.allocated_cpu_millicores);
                    dst.available_memory_mib = dst
                        .capacity_memory_mib
                        .saturating_sub(dst.allocated_memory_mib);
                    dst.available_gpus = dst.capacity_gpus.saturating_sub(dst.allocated_gpus);
                    dst.active_sandboxes = dst.active_sandboxes.saturating_add(1);
                    Self::record_simulated_anti_affinity_move(sandbox, dst, &mut sim_peers);
                }
                plans.push(RebalanceMigrationPlan {
                    migration: DefragMigrationPlan {
                        tenant: sandbox.tenant.clone(),
                        sandbox: sandbox.sandbox.clone(),
                        source_node: source_node.to_owned(),
                        target_node: target_id,
                        vcpu_count: sandbox.spec.vcpu_count,
                        memory_mib: sandbox.spec.memory_mib,
                        current_revision: sandbox.revision,
                        current_generation: sandbox.runtime_generation,
                        current_fence_token: sandbox.fence_token,
                        transport: MigrationTransport::Remote,
                    },
                    reason: RebalanceReason::Draining,
                    action: RebalanceAction::Migrate,
                });
            }
        }
        plans
    }

    pub(crate) fn pending_defrag_restores(
        &self,
    ) -> Result<Vec<PendingDefragRestore>, ControlError> {
        self.pending_defrag_restores_filtered(0, 0, None)
    }

    fn is_planned_migration_active(
        &self,
        planned_op_id: &str,
        tenant: &str,
        sandbox: &str,
    ) -> bool {
        let Some(planned_idx) = self.operations.iter().position(|op| op.id == planned_op_id) else {
            return true;
        };
        if self.operations[planned_idx].phase != OperationPhase::Succeeded {
            return false;
        }
        !self.operations[planned_idx + 1..].iter().any(|op| {
            op.tenant == tenant
                && op.sandbox == sandbox
                && matches!(
                    op.kind,
                    OperationKind::Resume | OperationKind::Restore | OperationKind::Snapshot
                )
        })
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn pending_defrag_restores_filtered(
        &self,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
        pool: Option<&str>,
    ) -> Result<Vec<PendingDefragRestore>, ControlError> {
        let normalized_pool = pool.map(normalize_pool_id);
        let mut latest_planned: HashMap<(&str, &str), &AuditEvent> = HashMap::new();
        for event in &self.audit_events {
            if event.action == DEFRAG_MIGRATION_PLANNED_ACTION {
                latest_planned.insert((event.tenant.as_str(), event.sandbox.as_str()), event);
            } else if event.action == MIGRATION_COMPLETED_ACTION
                || event.action == MIGRATION_ROLLED_BACK_ACTION
            {
                latest_planned.remove(&(event.tenant.as_str(), event.sandbox.as_str()));
            }
        }
        let schedulable_nodes: HashSet<&str> = self
            .nodes
            .iter()
            .filter(|node| {
                (node.capacity_cpu > 0 || node.capacity_cpu_millicores > 0)
                    && node.capacity_memory_mib > 0
                    && !node.preempting
                    && node.lifecycle_state.is_schedulable()
                    && normalized_pool.is_none_or(|p| node.pool_id() == p)
                    && (max_heartbeat_age_ms == 0
                        || now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms)
                            <= max_heartbeat_age_ms)
            })
            .map(|node| node.id.as_str())
            .collect();

        let mut sandboxes: Vec<&PersistedSandbox> = self.sandboxes.iter().collect();
        sandboxes.sort_by(|left, right| {
            left.tenant
                .cmp(&right.tenant)
                .then_with(|| left.sandbox.cmp(&right.sandbox))
        });

        let mut restores = Vec::new();
        for sandbox in sandboxes {
            if sandbox.observed != SandboxStateWire::Paused
                || sandbox.desired != DesiredState::Paused
                || sandbox.checkpoint.is_none()
            {
                continue;
            }
            if normalized_pool.is_some_and(|p| !sandbox.allows_pool(p)) {
                continue;
            }
            let Some(plan_event) =
                latest_planned.get(&(sandbox.tenant.as_str(), sandbox.sandbox.as_str()))
            else {
                continue;
            };
            let Some(target_node) = plan_event
                .details
                .get("target_node")
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            let Some(source_generation) = plan_event
                .details
                .get("source_generation")
                .and_then(serde_json::Value::as_u64)
            else {
                continue;
            };
            if source_generation != sandbox.runtime_generation {
                continue;
            }
            if let Some(planned_fence) = plan_event
                .details
                .get("fence_token")
                .and_then(serde_json::Value::as_u64)
                && planned_fence != sandbox.fence_token
            {
                continue;
            }
            if let Some(planned_op_id) = plan_event.operation_id.as_deref()
                && !self.is_planned_migration_active(
                    planned_op_id,
                    &sandbox.tenant,
                    &sandbox.sandbox,
                )
            {
                continue;
            }
            if !schedulable_nodes.contains(target_node) {
                continue;
            }
            if let Some((cp_ref, CheckpointRemoteState::LocalOnly { owner_node_id })) =
                resolve_checkpoint_remote_state(self, sandbox, None)
                && owner_node_id != target_node
                && self
                    .healthy_peer_addrs_for_checkpoint(
                        &cp_ref.source_sandbox,
                        &cp_ref.checkpoint_id,
                        sandbox.pool_id(),
                        Some(target_node),
                        now_unix_ms,
                        max_heartbeat_age_ms,
                    )
                    .is_empty()
            {
                continue;
            }
            let key = SandboxKey::new(
                sandbox.tenant.clone(),
                SandboxId::new(sandbox.sandbox.clone())
                    .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
            )?;
            let target_node_id = NodeId::new(target_node.to_owned())?;
            let idempotency_key = IdempotencyKey::new(format!(
                "defrag-restore-{}-{}-g{}-r{}",
                sandbox.sandbox, target_node, sandbox.runtime_generation, sandbox.revision
            ))?;
            restores.push(PendingDefragRestore {
                key,
                target_node: target_node_id,
                expected_revision: sandbox.revision,
                idempotency_key,
            });
        }
        Ok(restores)
    }

    pub(crate) fn drained_node_ids(&self) -> Vec<String> {
        let mut drained: Vec<String> = self
            .node_capacities()
            .into_iter()
            .filter(|node| node.active_sandboxes == 0)
            .map(|node| node.id)
            .collect();
        drained.sort();
        drained
    }

    /// Computes per-second billable compute, paused storage, and proxy egress usage
    /// across tenants over `[from_unix_ms, to_unix_ms]`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn compute_metering(
        &self,
        tenant_filter: Option<&str>,
        from_unix_ms: u64,
        to_unix_ms: u64,
    ) -> MeteringReport {
        if to_unix_ms <= from_unix_ms {
            return MeteringReport {
                from_unix_ms,
                to_unix_ms,
                tenants: Vec::new(),
                total_active_vcpu_seconds: 0.0,
                total_active_memory_gib_seconds: 0.0,
                total_paused_storage_bytes: 0,
                total_proxy_egress_bytes: 0,
                total_request_count: 0,
                total_active_cpu_ms: 0,
                total_consumed_cpu_ms: 0,
                total_active_gpu_seconds: 0.0,
            };
        }

        let mut sandboxes_by_key: BTreeMap<(String, String), Option<&PersistedSandbox>> =
            BTreeMap::new();
        for sandbox in &self.sandboxes {
            if tenant_filter.is_some_and(|filter| sandbox.tenant != filter) {
                continue;
            }
            sandboxes_by_key.insert(
                (sandbox.tenant.clone(), sandbox.sandbox.clone()),
                Some(sandbox),
            );
        }

        let mut transitions_by_key: HashMap<(String, String), Vec<&AuditEvent>> = HashMap::new();
        let mut telemetry_by_key: HashMap<(String, String), Vec<&AuditEvent>> = HashMap::new();
        for event in &self.audit_events {
            if tenant_filter.is_some_and(|filter| event.tenant != filter) {
                continue;
            }
            if event.action == METERING_STATE_TRANSITION_ACTION {
                let key = (event.tenant.clone(), event.sandbox.clone());
                sandboxes_by_key.entry(key.clone()).or_insert(None);
                transitions_by_key.entry(key).or_default().push(event);
            } else if event.action == METERING_TELEMETRY_ACTION {
                let key = (event.tenant.clone(), event.sandbox.clone());
                sandboxes_by_key.entry(key.clone()).or_insert(None);
                telemetry_by_key.entry(key).or_default().push(event);
            }
        }

        let mut tenants_map: BTreeMap<String, Vec<SandboxUsage>> = BTreeMap::new();

        for ((tenant, sandbox_name), persisted_opt) in sandboxes_by_key {
            let key = (tenant.clone(), sandbox_name.clone());
            let mut transitions = transitions_by_key.remove(&key).unwrap_or_default();
            transitions.sort_by(|left, right| {
                audit_event_sort_key(left).cmp(&audit_event_sort_key(right))
            });

            let mut vcpu_count: u8 = persisted_opt.map_or(0, |sb| sb.spec.vcpu_count);
            let mut memory_mib: u32 = persisted_opt.map_or(0, |sb| sb.spec.memory_mib);

            let mut seen_transitions: HashSet<(Option<&str>, &str, u64, u64)> = HashSet::new();
            let mut active_ms: u64 = 0;
            let mut running_since: Option<u64> = None;
            let mut last_observed_at_or_before_to: Option<&str> = None;
            let mut valid_transition_count: usize = 0;

            for event in transitions {
                let Some(observed) = event
                    .details
                    .get("observed")
                    .and_then(serde_json::Value::as_str)
                else {
                    continue;
                };
                let generation = event
                    .details
                    .get("generation")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let fence_token = event
                    .details
                    .get("fence_token")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                if !seen_transitions.insert((
                    event.operation_id.as_deref(),
                    observed,
                    generation,
                    fence_token,
                )) {
                    continue;
                }
                valid_transition_count += 1;

                if vcpu_count == 0
                    && let Some(vcpu) = event
                        .details
                        .get("vcpu_count")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|value| u8::try_from(value).ok())
                {
                    vcpu_count = vcpu;
                }
                if memory_mib == 0
                    && let Some(mem) = event
                        .details
                        .get("memory_mib")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|value| u32::try_from(value).ok())
                {
                    memory_mib = mem;
                }

                if event.at_unix_ms <= to_unix_ms {
                    last_observed_at_or_before_to = Some(observed);
                }

                match observed {
                    "Running" => {
                        if running_since.is_none() {
                            running_since = Some(event.at_unix_ms);
                        }
                    }
                    "Dormant" | "Paused" | "Stopped" | "Failed" => {
                        if let Some(start) = running_since.take() {
                            active_ms = active_ms.saturating_add(clip_overlap_ms(
                                start,
                                event.at_unix_ms,
                                from_unix_ms,
                                to_unix_ms,
                            ));
                        }
                    }
                    _ => {}
                }
            }

            if let Some(start) = running_since.take() {
                active_ms = active_ms.saturating_add(clip_overlap_ms(
                    start,
                    to_unix_ms,
                    from_unix_ms,
                    to_unix_ms,
                ));
            } else if valid_transition_count == 0
                && let Some(sb) = persisted_opt
                && sb.observed == SandboxStateWire::Running
            {
                let created_at = sb
                    .lease
                    .hard_deadline_unix_ms
                    .zip(sb.spec.hard_ttl_ms)
                    .map_or(sb.last_activity_unix_ms, |(deadline, ttl)| {
                        deadline.saturating_sub(ttl)
                    });
                active_ms = active_ms.saturating_add(clip_overlap_ms(
                    created_at,
                    to_unix_ms,
                    from_unix_ms,
                    to_unix_ms,
                ));
            }

            let mut telemetry = telemetry_by_key.remove(&key).unwrap_or_default();
            telemetry.sort_by(|left, right| {
                audit_event_sort_key(left).cmp(&audit_event_sort_key(right))
            });
            let mut seen_telemetry: HashSet<(&str, u64, u64)> = HashSet::new();
            let mut proxy_egress_bytes: u64 = 0;
            let mut paused_storage_bytes: u64 = 0;
            let mut request_count: u64 = 0;
            let mut consumed_cpu_usec: u64 = 0;

            for event in telemetry {
                let generation = event
                    .details
                    .get("generation")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let fence_token = event
                    .details
                    .get("fence_token")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                if let Some(op_id) = event.operation_id.as_deref()
                    && !seen_telemetry.insert((op_id, generation, fence_token))
                {
                    continue;
                }
                if event.at_unix_ms >= from_unix_ms
                    && event.at_unix_ms <= to_unix_ms
                    && let Some(egress) = event
                        .details
                        .get("proxy_egress_bytes")
                        .and_then(serde_json::Value::as_u64)
                {
                    proxy_egress_bytes = proxy_egress_bytes.saturating_add(egress);
                }
                if event.at_unix_ms >= from_unix_ms
                    && event.at_unix_ms <= to_unix_ms
                    && let Some(reqs) = event
                        .details
                        .get("request_count")
                        .and_then(serde_json::Value::as_u64)
                {
                    request_count = request_count.saturating_add(reqs);
                }
                if event.at_unix_ms >= from_unix_ms
                    && event.at_unix_ms <= to_unix_ms
                    && let Some(cpu_usec) = event
                        .details
                        .get("consumed_cpu_usec")
                        .and_then(serde_json::Value::as_u64)
                {
                    consumed_cpu_usec = consumed_cpu_usec.saturating_add(cpu_usec);
                }
                if event.at_unix_ms <= to_unix_ms
                    && let Some(storage) = event
                        .details
                        .get("paused_storage_bytes")
                        .and_then(serde_json::Value::as_u64)
                {
                    paused_storage_bytes = storage;
                }
            }

            let is_stopped_at_end = last_observed_at_or_before_to == Some("Stopped")
                || (valid_transition_count == 0
                    && persisted_opt.is_some_and(|sb| sb.observed == SandboxStateWire::Stopped));
            if is_stopped_at_end {
                paused_storage_bytes = 0;
            }

            let effective_millicores = persisted_opt.map_or_else(
                || u64::from(vcpu_count).saturating_mul(1_000),
                |sb| u64::from(sb.effective_cpu_millicores()),
            );
            let gpu_count = persisted_opt.map_or(0, |sb| sb.policy.gpu_count);
            let active_seconds = ms_to_seconds(active_ms);
            let active_vcpu_seconds = active_seconds * f64::from(vcpu_count);
            let active_memory_gib_seconds = active_seconds * (f64::from(memory_mib) / 1024.0);
            let active_cpu_ms = active_ms.saturating_mul(effective_millicores) / 1_000;
            let consumed_cpu_ms = mabox_core::fsm::node::cpu_usec_to_ms_ceil(consumed_cpu_usec);
            let active_gpu_seconds = active_seconds * f64::from(gpu_count);

            tenants_map
                .entry(tenant.clone())
                .or_default()
                .push(SandboxUsage {
                    tenant,
                    sandbox: sandbox_name,
                    vcpu_count,
                    memory_mib,
                    active_seconds,
                    active_vcpu_seconds,
                    active_memory_gib_seconds,
                    paused_storage_bytes,
                    proxy_egress_bytes,
                    request_count,
                    active_cpu_ms,
                    consumed_cpu_ms,
                    active_gpu_seconds,
                });
        }

        let mut tenants = Vec::with_capacity(tenants_map.len());
        let mut total_active_vcpu_seconds = 0.0;
        let mut total_active_memory_gib_seconds = 0.0;
        let mut total_paused_storage_bytes = 0_u64;
        let mut total_proxy_egress_bytes = 0_u64;
        let mut total_request_count = 0_u64;
        let mut total_active_cpu_ms = 0_u64;
        let mut total_consumed_cpu_ms = 0_u64;
        let mut total_active_gpu_seconds = 0.0;

        for (tenant, sandboxes) in tenants_map {
            let mut tenant_vcpu_sec = 0.0;
            let mut tenant_mem_gib_sec = 0.0;
            let mut tenant_storage = 0_u64;
            let mut tenant_egress = 0_u64;
            let mut tenant_reqs = 0_u64;
            let mut tenant_cpu_ms = 0_u64;
            let mut tenant_consumed_cpu_ms = 0_u64;
            let mut tenant_gpu_sec = 0.0;
            for usage in &sandboxes {
                tenant_vcpu_sec += usage.active_vcpu_seconds;
                tenant_mem_gib_sec += usage.active_memory_gib_seconds;
                tenant_storage = tenant_storage.saturating_add(usage.paused_storage_bytes);
                tenant_egress = tenant_egress.saturating_add(usage.proxy_egress_bytes);
                tenant_reqs = tenant_reqs.saturating_add(usage.request_count);
                tenant_cpu_ms = tenant_cpu_ms.saturating_add(usage.active_cpu_ms);
                tenant_consumed_cpu_ms =
                    tenant_consumed_cpu_ms.saturating_add(usage.consumed_cpu_ms);
                tenant_gpu_sec += usage.active_gpu_seconds;
            }
            total_active_vcpu_seconds += tenant_vcpu_sec;
            total_active_memory_gib_seconds += tenant_mem_gib_sec;
            total_paused_storage_bytes = total_paused_storage_bytes.saturating_add(tenant_storage);
            total_proxy_egress_bytes = total_proxy_egress_bytes.saturating_add(tenant_egress);
            total_request_count = total_request_count.saturating_add(tenant_reqs);
            total_active_cpu_ms = total_active_cpu_ms.saturating_add(tenant_cpu_ms);
            total_consumed_cpu_ms = total_consumed_cpu_ms.saturating_add(tenant_consumed_cpu_ms);
            total_active_gpu_seconds += tenant_gpu_sec;
            tenants.push(TenantUsage {
                tenant,
                sandbox_count: sandboxes.len(),
                active_vcpu_seconds: tenant_vcpu_sec,
                active_memory_gib_seconds: tenant_mem_gib_sec,
                paused_storage_bytes: tenant_storage,
                proxy_egress_bytes: tenant_egress,
                request_count: tenant_reqs,
                active_cpu_ms: tenant_cpu_ms,
                consumed_cpu_ms: tenant_consumed_cpu_ms,
                active_gpu_seconds: tenant_gpu_sec,
                sandboxes,
            });
        }

        MeteringReport {
            from_unix_ms,
            to_unix_ms,
            tenants,
            total_active_vcpu_seconds,
            total_active_memory_gib_seconds,
            total_paused_storage_bytes,
            total_proxy_egress_bytes,
            total_request_count,
            total_active_cpu_ms,
            total_consumed_cpu_ms,
            total_active_gpu_seconds,
        }
    }
}

/// Placement strategy used when scheduling sandboxes across worker nodes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchedulerStrategy {
    /// Spread workloads across the emptiest nodes (max remaining RAM, then CPU).
    #[default]
    LeastLoaded,
    /// Bin-pack workloads onto already-active nodes with tightest remaining headroom
    /// inside 1:1 physical comfort first, spilling bursts into overcommit only when needed.
    MostLoaded,
    /// High-density bin-packing: pack already-active nodes up to their worker-advertised
    /// safe overcommit ceiling (gated by live physical RAM pressure rather than 1:1 physical),
    /// keeping empty nodes completely idle for aggressive scale-down.
    DensePack,
}

impl SchedulerStrategy {
    /// Parses a scheduler strategy from configuration or API input.
    ///
    /// Accepts `"least_loaded"`, `"most_loaded"`, `"bin_pack"`, `"binpack"`,
    /// `"dense_pack"`, `"dense"`, and `"high_density"` (case-insensitive).
    /// Empty or omitted input defaults to [`Self::LeastLoaded`].
    ///
    /// # Errors
    ///
    /// Returns a descriptive error for unrecognized strategy names.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(Self::LeastLoaded);
        };
        if value.eq_ignore_ascii_case("least_loaded") {
            Ok(Self::LeastLoaded)
        } else if value.eq_ignore_ascii_case("most_loaded")
            || value.eq_ignore_ascii_case("bin_pack")
            || value.eq_ignore_ascii_case("binpack")
        {
            Ok(Self::MostLoaded)
        } else if value.eq_ignore_ascii_case("dense_pack")
            || value.eq_ignore_ascii_case("dense")
            || value.eq_ignore_ascii_case("high_density")
        {
            Ok(Self::DensePack)
        } else {
            Err(format!(
                "unsupported scheduler strategy {value:?}; use least_loaded, most_loaded, bin_pack, binpack, dense_pack, dense, or high_density"
            ))
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Transport mode used for live sandbox migrations during `rebalance`,
/// `defrag`, and planned node drains.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationTransport {
    /// Prefer intra-cluster peer transfer when both source and target nodes
    /// advertise `peer_advertise_addr` in the same pool; fall back to remote
    /// object storage otherwise.
    #[default]
    Auto,
    /// Strictly transfer migration checkpoints directly between same-pool peers
    /// (`LocalOnly` pause on source, zero remote object-store PUTs).
    Peer,
    /// Transfer migration checkpoints via remote object storage.
    Remote,
}

impl MigrationTransport {
    /// Parses a case-insensitive migration transport string (`auto`, `peer`, `remote`).
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "peer" => Some(Self::Peer),
            "remote" => Some(Self::Remote),
            _ => None,
        }
    }

    /// Reads `MABOX_MIGRATION_TRANSPORT` from the environment, defaulting to [`Self::Auto`].
    #[must_use]
    pub fn from_env() -> Self {
        std::env::var("MABOX_MIGRATION_TRANSPORT")
            .ok()
            .and_then(|v| Self::parse_str(&v))
            .unwrap_or(Self::Auto)
    }

    /// Canonical `snake_case` string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Peer => "peer",
            Self::Remote => "remote",
        }
    }
}

/// Strategy used by a worker node when draining active durable sandboxes on
/// `SIGTERM` or Spot preemption warning windows.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainStrategy {
    /// Evacuate active durable sandboxes to a healthy same-pool peer node via
    /// eager peer transfer before exit (falling back to remote checkpoint if
    /// configured and no peer accepts within the grace window).
    Peer,
    /// Checkpoint active durable sandboxes to remote object storage before exit.
    #[default]
    Remote,
    /// Skip checkpointing and destroy active sandboxes immediately on shutdown.
    Destroy,
}

impl DrainStrategy {
    /// Parses a case-insensitive drain strategy string (`peer`, `remote`, `destroy`).
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "peer" => Some(Self::Peer),
            "remote" => Some(Self::Remote),
            "destroy" => Some(Self::Destroy),
            _ => None,
        }
    }

    /// Resolves `MABOX_DRAIN_STRATEGY` with backward-compatible fallback to
    /// `checkpoint_on_shutdown` (`true` -> `Remote`, `false` -> `Destroy`).
    #[must_use]
    pub fn from_env_or_checkpoint_flag(
        raw_strategy: Option<&str>,
        checkpoint_on_shutdown: bool,
    ) -> Self {
        if let Some(parsed) = raw_strategy.and_then(Self::parse_str) {
            return parsed;
        }
        if checkpoint_on_shutdown {
            Self::Remote
        } else {
            Self::Destroy
        }
    }

    /// Canonical `snake_case` string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::Remote => "remote",
            Self::Destroy => "destroy",
        }
    }
}

/// Active peer-migration metadata reconstructed from control-plane audit events.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivePeerMigration {
    pub source_node: String,
    pub target_node: String,
    pub checkpoint_id: String,
    pub source_generation: u64,
    pub fence_token: u64,
    pub eager_handoff: bool,
    pub planned_op_id: Option<String>,
}

/// Configuration for low-utilization worker node defragmentation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DefragConfig {
    /// Maximum source-node utilization percentage (`0..=100`) eligible for draining.
    pub max_source_utilization_pct: u8,
    /// Maximum number of sandbox migrations to initiate in one defrag step.
    pub max_migrations: usize,
    /// Maximum node heartbeat age in milliseconds (`0` disables staleness filtering).
    pub max_heartbeat_age_ms: u64,
    /// Reference Unix timestamp in milliseconds (`0` skips staleness filtering).
    pub now_unix_ms: u64,
    /// Skip sandboxes with active in-flight `Exec` operations (default `true`).
    #[serde(default = "default_true")]
    pub protect_busy_sandboxes: bool,
    /// Migration transport preference (`auto` | `peer` | `remote`).
    #[serde(default)]
    pub migration_transport: MigrationTransport,
}

impl Default for DefragConfig {
    fn default() -> Self {
        Self {
            max_source_utilization_pct: 35,
            max_migrations: 8,
            max_heartbeat_age_ms: 60_000,
            now_unix_ms: 0,
            protect_busy_sandboxes: true,
            migration_transport: MigrationTransport::Auto,
        }
    }
}

/// Reason a sandbox was selected for smooth overflow/preemption rebalance evacuation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebalanceReason {
    Overcommitted,
    HostMemoryPressure,
    /// Node reported live host physical CPU utilization at or above `max_host_cpu_used_pct`.
    HostCpuPressure,
    /// Hybrid GPU host crossed surplus watermark or entered heavy CPU-offload mode (Issue #235).
    GpuHostSurplusPressure,
    Draining,
    Preempting,
}

impl RebalanceReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Overcommitted => "overcommitted",
            Self::HostMemoryPressure => "host_memory_pressure",
            Self::HostCpuPressure => "host_cpu_pressure",
            Self::GpuHostSurplusPressure => "gpu_host_surplus_pressure",
            Self::Draining => "draining",
            Self::Preempting => "preempting",
        }
    }
}

const fn default_max_host_cpu_used_pct() -> u8 {
    80
}

const fn default_target_headroom_pct() -> u8 {
    5
}

const fn default_max_high_density_migrations_per_source() -> usize {
    2
}

/// Configuration for smooth idle-first overflow evacuation and preemption draining.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct RebalanceConfig {
    /// Host physical memory watermark (`0..=100`, `0` disables pressure-triggered shedding).
    pub max_host_memory_used_pct: u8,
    /// Host physical CPU watermark (`0..=100`, `0` disables CPU-pressure-triggered shedding).
    #[serde(default = "default_max_host_cpu_used_pct")]
    pub max_host_cpu_used_pct: u8,
    /// Target pressure headroom hysteresis (`0..=100`, default `5`): target nodes
    /// must sit strictly below `max_host_*_used_pct - target_headroom_pct` to
    /// prevent immediate rebalance bounce-back (Issue #145).
    #[serde(default = "default_target_headroom_pct")]
    pub target_headroom_pct: u8,
    /// Maximum migrations initiated per pressured source node in one pass when
    /// running in `HighDensity` (`evacuate_overcommitted == false`) mode (`0` = uncapped).
    #[serde(default = "default_max_high_density_migrations_per_source")]
    pub max_high_density_migrations_per_source: usize,
    /// Maximum migrations to advance/initiate in one rebalance step.
    pub max_migrations: usize,
    /// Maximum node heartbeat age in milliseconds (`0` disables staleness filtering).
    pub max_heartbeat_age_ms: u64,
    /// Reference Unix timestamp in milliseconds (`0` skips staleness filtering).
    pub now_unix_ms: u64,
    /// Skip sandboxes with active in-flight `Exec` operations on overcommitted/pressured nodes.
    #[serde(default = "default_true")]
    pub protect_busy_sandboxes: bool,
    /// When a Spot host is actively preempting, allow migrating busy sandboxes after idle ones.
    #[serde(default = "default_true")]
    pub allow_busy_on_preempting: bool,
    /// When `true` (default, mild-sponge mode), evacuate sandboxes whenever nominal
    /// allocation exceeds 1:1 physical capacity. When `false` (high-density mode),
    /// only evacuate nodes on real host physical RAM/CPU pressure or Spot preemption.
    #[serde(default = "default_true")]
    pub evacuate_overcommitted: bool,
    /// When `true` and a Spot host is preempting:
    /// - Actively executing sandboxes claim scarce healthy peer capacity first
    ///   (including sponge headroom under host memory guardrails) for immediate
    ///   live rescheduling.
    /// - Idle / LLM-waiting sandboxes (and any sandbox with no peer headroom yet)
    ///   park cleanly as `Paused` in remote object storage (`$0` compute;
    ///   `mabox-edge-proxy` transparently auto-resumes them on next request).
    #[serde(default)]
    pub park_idle_on_preempting: bool,
    /// Migration transport preference (`auto` | `peer` | `remote`).
    #[serde(default)]
    pub migration_transport: MigrationTransport,
}

impl RebalanceConfig {
    /// Returns the exclusive host memory ceiling (`max_host_memory_used_pct - target_headroom_pct`,
    /// clamped to `>= 1` when memory pressure tracking is enabled; `0` when disabled).
    #[must_use]
    pub const fn target_memory_ceiling_pct(&self) -> u8 {
        if self.max_host_memory_used_pct == 0 {
            return 0;
        }
        let diff = self
            .max_host_memory_used_pct
            .saturating_sub(self.target_headroom_pct);
        if diff == 0 { 1 } else { diff }
    }

    /// Returns the exclusive host CPU ceiling (`max_host_cpu_used_pct - target_headroom_pct`,
    /// clamped to `>= 1` when CPU pressure tracking is enabled; `0` when disabled).
    #[must_use]
    pub const fn target_cpu_ceiling_pct(&self) -> u8 {
        if self.max_host_cpu_used_pct == 0 {
            return 0;
        }
        let diff = self
            .max_host_cpu_used_pct
            .saturating_sub(self.target_headroom_pct);
        if diff == 0 { 1 } else { diff }
    }

    /// Returns `true` when a node sits strictly below both configured pressure
    /// hysteresis ceilings (`target_memory_ceiling_pct` and `target_cpu_ceiling_pct`).
    #[must_use]
    pub const fn is_node_cool(&self, host_memory_used_pct: u8, host_cpu_used_pct: u8) -> bool {
        let mem_cool = self.max_host_memory_used_pct == 0
            || host_memory_used_pct < self.target_memory_ceiling_pct();
        let cpu_cool =
            self.max_host_cpu_used_pct == 0 || host_cpu_used_pct < self.target_cpu_ceiling_pct();
        mem_cool && cpu_cool
    }
}

impl Default for RebalanceConfig {
    fn default() -> Self {
        Self {
            max_host_memory_used_pct: 80,
            max_host_cpu_used_pct: 80,
            target_headroom_pct: default_target_headroom_pct(),
            max_high_density_migrations_per_source: default_max_high_density_migrations_per_source(
            ),
            max_migrations: 8,
            max_heartbeat_age_ms: 60_000,
            now_unix_ms: 0,
            protect_busy_sandboxes: true,
            allow_busy_on_preempting: true,
            evacuate_overcommitted: true,
            park_idle_on_preempting: false,
            migration_transport: MigrationTransport::Auto,
        }
    }
}

/// Evacuation action chosen for a planned rebalance entry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebalanceAction {
    /// Checkpoint on `source_node` and automatically restore onto `target_node`.
    #[default]
    Migrate,
    /// Checkpoint and park as `Paused` in remote object storage (`$0` compute;
    /// no automatic restore — woken transparently on demand via `mabox-edge-proxy`).
    ParkInObjectStore,
}

/// One planned fenced migration of a running sandbox from an underutilized source
/// node to a denser target node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DefragMigrationPlan {
    pub tenant: String,
    pub sandbox: String,
    pub source_node: String,
    pub target_node: String,
    pub vcpu_count: u8,
    pub memory_mib: u32,
    pub current_revision: u64,
    pub current_generation: u64,
    pub current_fence_token: u64,
    /// Resolved concrete transport (`peer` or `remote`) for this migration.
    #[serde(default)]
    pub transport: MigrationTransport,
}

/// One planned rebalance migration tagged with the evacuation trigger reason.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RebalanceMigrationPlan {
    #[serde(flatten)]
    pub migration: DefragMigrationPlan,
    pub reason: RebalanceReason,
    #[serde(default)]
    pub action: RebalanceAction,
}

/// Summary returned by one defragmentation planning/execution step.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DefragExecutionReport {
    pub planned: Vec<DefragMigrationPlan>,
    pub paused_operations: Vec<String>,
    pub restored_operations: Vec<String>,
    pub drained_nodes: Vec<String>,
}

/// Summary returned by one smooth rebalance evacuation planning/execution step.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RebalanceExecutionReport {
    pub planned: Vec<RebalanceMigrationPlan>,
    pub paused_operations: Vec<String>,
    #[serde(default)]
    pub parked_operations: Vec<String>,
    pub restored_operations: Vec<String>,
    pub overcommitted_nodes: Vec<String>,
    pub preempting_nodes: Vec<String>,
    #[serde(default)]
    pub draining_nodes: Vec<String>,
    #[serde(default)]
    pub drained_nodes: Vec<String>,
}

/// Per-sandbox billable compute, storage, GPU, request, and egress metering totals.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SandboxUsage {
    pub tenant: String,
    pub sandbox: String,
    pub vcpu_count: u8,
    pub memory_mib: u32,
    pub active_seconds: f64,
    pub active_vcpu_seconds: f64,
    pub active_memory_gib_seconds: f64,
    pub paused_storage_bytes: u64,
    pub proxy_egress_bytes: u64,
    /// Total routed Serverless HTTP/RPC requests observed in this window (ADR-014 §5).
    #[serde(default)]
    pub request_count: u64,
    /// Effective active CPU time in milliseconds scaled by sub-core `cpu_millicores` (ADR-014 §5).
    #[serde(default)]
    pub active_cpu_ms: u64,
    /// Host-accounted actual active CPU time consumed in milliseconds (`cgroup v2`
    /// `cpu.stat usage_usec`, used for Burstable active-CPU usage billing).
    #[serde(default)]
    pub consumed_cpu_ms: u64,
    /// Billable GPU-seconds (`active_seconds * gpu_count`, ADR-014 §5).
    #[serde(default)]
    pub active_gpu_seconds: f64,
}

/// Aggregated metering totals for one tenant across its sandboxes.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TenantUsage {
    pub tenant: String,
    pub sandbox_count: usize,
    pub active_vcpu_seconds: f64,
    pub active_memory_gib_seconds: f64,
    pub paused_storage_bytes: u64,
    pub proxy_egress_bytes: u64,
    #[serde(default)]
    pub request_count: u64,
    #[serde(default)]
    pub active_cpu_ms: u64,
    #[serde(default)]
    pub consumed_cpu_ms: u64,
    #[serde(default)]
    pub active_gpu_seconds: f64,
    pub sandboxes: Vec<SandboxUsage>,
}

/// Metering usage report over `[from_unix_ms, to_unix_ms]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MeteringReport {
    pub from_unix_ms: u64,
    pub to_unix_ms: u64,
    pub tenants: Vec<TenantUsage>,
    pub total_active_vcpu_seconds: f64,
    pub total_active_memory_gib_seconds: f64,
    pub total_paused_storage_bytes: u64,
    pub total_proxy_egress_bytes: u64,
    #[serde(default)]
    pub total_request_count: u64,
    #[serde(default)]
    pub total_active_cpu_ms: u64,
    #[serde(default)]
    pub total_consumed_cpu_ms: u64,
    #[serde(default)]
    pub total_active_gpu_seconds: f64,
}

pub(crate) struct PendingDefragRestore {
    pub key: SandboxKey,
    pub target_node: NodeId,
    pub expected_revision: u64,
    pub idempotency_key: IdempotencyKey,
}

fn node_utilization_pct(
    allocated_cpu: u32,
    capacity_cpu: u32,
    allocated_mem: u64,
    capacity_mem: u64,
) -> u8 {
    let cpu_pct = if capacity_cpu == 0 {
        100
    } else {
        (u128::from(allocated_cpu) * 100) / u128::from(capacity_cpu)
    };
    let mem_pct = if capacity_mem == 0 {
        100
    } else {
        (u128::from(allocated_mem) * 100) / u128::from(capacity_mem)
    };
    u8::try_from(cpu_pct.max(mem_pct).min(100)).unwrap_or(100)
}

fn clip_overlap_ms(start: u64, end: u64, from_unix_ms: u64, to_unix_ms: u64) -> u64 {
    let clipped_start = start.max(from_unix_ms);
    let clipped_end = end.min(to_unix_ms);
    clipped_end.saturating_sub(clipped_start)
}

#[allow(clippy::cast_precision_loss)]
fn ms_to_seconds(ms: u64) -> f64 {
    (ms as f64) / 1000.0
}

fn audit_event_sort_key(event: &AuditEvent) -> (u64, u64, &str) {
    let numeric_seq = event
        .event_id
        .strip_prefix("audit-")
        .and_then(|rest| rest.parse::<u64>().ok())
        .unwrap_or(u64::MAX);
    (event.at_unix_ms, numeric_seq, event.event_id.as_str())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedExecRequest {
    pub operation_id: String,
    pub tenant: String,
    pub sandbox: String,
    pub request: ExecRequest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedExecResult {
    pub operation_id: String,
    pub request_id: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
    /// Optional host-signed execution attestation receipt (RFC-0003 §11.1 #3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<SignedExecutionAttestation>,
}

pub(crate) fn upsert_attestation_key_in_vec(
    keys: &mut Vec<AttestationPublicKey>,
    key: AttestationPublicKey,
) {
    if let Some(existing) = keys.iter_mut().find(|k| k.key_id == key.key_id) {
        *existing = key;
    } else {
        keys.push(key);
    }
    keys.sort_by(|a, b| {
        a.node_id
            .cmp(&b.node_id)
            .then_with(|| a.created_at_unix_ms.cmp(&b.created_at_unix_ms))
            .then_with(|| a.key_id.cmp(&b.key_id))
    });
}

impl ControlState {
    fn normalized(mut self) -> Self {
        if self.version == 0 {
            self.version = STATE_VERSION;
        }
        self
    }
}

/// Errors returned by durable metadata backends.
#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    Serialization(serde_json::Error),
    Backend(String),
    Conflict,
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "control store I/O failed: {error}"),
            Self::Serialization(error) => {
                write!(formatter, "control store serialization failed: {error}")
            }
            Self::Backend(message) => write!(formatter, "control store backend failed: {message}"),
            Self::Conflict => formatter.write_str("control store optimistic revision conflict"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Control-plane errors, including stale-fence rejection.
#[derive(Debug)]
pub enum ControlError {
    Store(StoreError),
    InvalidIdentity(String),
    InvalidSpec(String),
    AlreadyExists(SandboxKey),
    NotFound(SandboxKey),
    ExchangeNotFound {
        tenant: String,
        exchange_id: String,
    },
    PrivateNetworkNotFound {
        tenant: String,
        network_id: String,
    },
    VolumeNotFound {
        tenant: String,
        volume_id: String,
    },
    VolumeConflict(String),
    JobNotFound {
        tenant: String,
        job_id: String,
    },
    JobConflict(String),
    NodeNotFound(NodeId),
    IdempotencyConflict,
    RevisionConflict {
        expected: u64,
        actual: u64,
    },
    StaleFence {
        expected_generation: u64,
        expected_fence: u64,
    },
    LeaseExpired,
    LeaseHardExpired,
    MissingCheckpoint(SandboxKey),
    InvalidNodeState(String),
    IncompatibleRuntimeClass {
        node: String,
        required_compat_class: String,
    },
}

impl fmt::Display for ControlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => error.fmt(formatter),
            Self::InvalidIdentity(message)
            | Self::InvalidSpec(message)
            | Self::VolumeConflict(message)
            | Self::JobConflict(message)
            | Self::InvalidNodeState(message) => formatter.write_str(message),
            Self::AlreadyExists(key) => write!(formatter, "sandbox {} already exists", key.sandbox),
            Self::NotFound(key) => write!(formatter, "sandbox {} was not found", key.sandbox),
            Self::ExchangeNotFound {
                tenant,
                exchange_id,
            } => write!(formatter, "exchange {tenant}/{exchange_id} was not found"),
            Self::PrivateNetworkNotFound { tenant, network_id } => write!(
                formatter,
                "private network {tenant}/{network_id} was not found"
            ),
            Self::VolumeNotFound { tenant, volume_id } => {
                write!(formatter, "volume {tenant}/{volume_id} was not found")
            }
            Self::JobNotFound { tenant, job_id } => {
                write!(formatter, "batch job {tenant}/{job_id} was not found")
            }
            Self::NodeNotFound(node) => write!(formatter, "node {node} was not found"),
            Self::IdempotencyConflict => {
                formatter.write_str("idempotency key was reused with different input")
            }
            Self::RevisionConflict { expected, actual } => write!(
                formatter,
                "revision conflict: expected {expected}, actual {actual}"
            ),
            Self::StaleFence {
                expected_generation,
                expected_fence,
            } => write!(
                formatter,
                "stale node fence, expected generation {expected_generation} and fence {expected_fence}"
            ),
            Self::LeaseExpired => formatter.write_str("sandbox lease has expired"),
            Self::LeaseHardExpired => formatter.write_str("sandbox hard lease has expired"),
            Self::MissingCheckpoint(key) => {
                write!(formatter, "sandbox {} has no checkpoint", key.sandbox)
            }
            Self::IncompatibleRuntimeClass {
                node,
                required_compat_class,
            } => write!(
                formatter,
                "node {node} does not support required runtime compatibility class {required_compat_class}"
            ),
        }
    }
}

impl std::error::Error for ControlError {}

impl From<StoreError> for ControlError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

/// Native control-plane state machine.
#[derive(Debug)]
pub struct ControlPlane<S> {
    store: S,
    audit_sink: Option<std::sync::Arc<dyn AuditStore>>,
}

impl<S: ControlStore> ControlPlane<S> {
    /// Creates a control plane over a durable metadata store.
    #[must_use]
    pub fn new(store: S) -> Self {
        Self {
            store,
            audit_sink: None,
        }
    }

    /// Attaches (or clears) an external [`AuditStore`] sink. When an external
    /// sink is attached, newly generated audit events are routed out of the
    /// control-plane store into the sink after commit.
    pub fn set_audit_sink(&mut self, sink: Option<std::sync::Arc<dyn AuditStore>>) {
        self.audit_sink = sink.filter(|s| s.is_external());
    }

    /// Returns a copy of the underlying state for inspection or recovery.
    ///
    /// # Errors
    ///
    /// Returns a store error when metadata cannot be loaded.
    pub fn state(&self) -> Result<ControlState, ControlError> {
        Ok(self.store.load()?.normalized())
    }

    /// Verifies that the backing metadata store is reachable and initialized.
    ///
    /// # Errors
    ///
    /// Returns a store error when metadata cannot be accessed.
    pub fn check_ready(&self) -> Result<(), ControlError> {
        Ok(self.store.check_ready()?)
    }

    /// Loads one durable operation and its optional exec result by identifier.
    ///
    /// # Errors
    ///
    /// Returns a store error when metadata cannot be loaded.
    pub fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<(PersistedOperation, Option<PersistedExecResult>)>, ControlError> {
        Ok(self.store.get_operation(operation_id)?)
    }

    /// Prunes aged terminal operations and audit events from the backing
    /// [`ControlStore`], matching [`LsmStore::prune_history`] and
    /// [`SqliteStore::prune_history`].
    ///
    /// # Errors
    ///
    /// Returns a store error when loading or saving metadata fails.
    pub fn prune_history(
        &mut self,
        audit_before_unix_ms: Option<u64>,
        ops_before_unix_ms: Option<u64>,
        max_rows: usize,
    ) -> Result<PruneStats, StoreError> {
        let limit = max_rows.clamp(1, 50_000);
        let mut state = self.store.load()?.normalized();
        let mut report = PruneStats::default();
        let mut dirty = false;

        if let Some(ops_cutoff) = ops_before_unix_ms {
            let mut latest_audit_by_op: HashMap<String, u64> = HashMap::new();
            for event in &state.audit_events {
                if let Some(op_id) = &event.operation_id {
                    latest_audit_by_op
                        .entry(op_id.clone())
                        .and_modify(|ts| *ts = (*ts).max(event.at_unix_ms))
                        .or_insert(event.at_unix_ms);
                }
            }
            let aged_ops: std::collections::HashSet<String> = state
                .operations
                .iter()
                .filter(|op| {
                    let terminal_at = op
                        .terminal_at_unix_ms
                        .or_else(|| latest_audit_by_op.get(&op.id).copied());
                    matches!(op.phase, OperationPhase::Succeeded | OperationPhase::Failed)
                        && terminal_at.is_some_and(|ts| ts < ops_cutoff)
                })
                .take(limit)
                .map(|op| op.id.clone())
                .collect();
            if !aged_ops.is_empty() {
                let before_ops = state.operations.len();
                state.operations.retain(|op| !aged_ops.contains(&op.id));
                report.operations_deleted =
                    u64::try_from(before_ops - state.operations.len()).unwrap_or(u64::MAX);

                let before_exec_requests = state.exec_requests.len();
                state
                    .exec_requests
                    .retain(|req| !aged_ops.contains(&req.operation_id));
                report.exec_requests_deleted =
                    u64::try_from(before_exec_requests - state.exec_requests.len())
                        .unwrap_or(u64::MAX);

                let before_exec_results = state.exec_results.len();
                state
                    .exec_results
                    .retain(|res| !aged_ops.contains(&res.operation_id));
                report.exec_results_deleted =
                    u64::try_from(before_exec_results - state.exec_results.len())
                        .unwrap_or(u64::MAX);

                let before_idem = state.idempotency.len();
                state
                    .idempotency
                    .retain(|entry| !aged_ops.contains(&entry.operation_id));
                report.idempotency_keys_deleted =
                    u64::try_from(before_idem - state.idempotency.len()).unwrap_or(u64::MAX);
                dirty = true;
            }
        }

        if let Some(audit_cutoff) = audit_before_unix_ms {
            let mut remaining = limit;
            let mut deleted = 0_u64;
            state.audit_events.retain(|event| {
                if remaining > 0 && event.at_unix_ms < audit_cutoff {
                    remaining -= 1;
                    deleted += 1;
                    false
                } else {
                    true
                }
            });
            if deleted > 0 {
                report.audit_events_deleted = deleted;
                dirty = true;
            }
        }

        if dirty {
            self.store.save(&state)?;
        }
        Ok(report)
    }

    /// Returns durable audit records in append order.
    ///
    /// # Errors
    ///
    /// Returns a store error when metadata cannot be loaded.
    pub fn audit_events(&self) -> Result<Vec<AuditEvent>, ControlError> {
        Ok(self.store.audit_events()?)
    }

    /// Appends an audit record owned by the authenticated gateway or service.
    ///
    /// # Errors
    ///
    /// Returns a store error when the event cannot be committed.
    #[allow(clippy::too_many_arguments)]
    pub fn record_audit(
        &mut self,
        tenant: impl Into<String>,
        sandbox: impl Into<String>,
        action: impl Into<String>,
        actor: impl Into<String>,
        at_unix_ms: u64,
        operation_id: Option<String>,
        details: serde_json::Value,
    ) -> Result<AuditEvent, ControlError> {
        let tenant = tenant.into();
        let sandbox = sandbox.into();
        let action = action.into();
        let actor = actor.into();
        if let Some(event) = self.store.try_record_audit(
            &tenant,
            &sandbox,
            &action,
            &actor,
            at_unix_ms,
            operation_id.as_deref(),
            &details,
        )? {
            if let Some(sink) = &self.audit_sink {
                sink.emit_background(event.clone());
            }
            return Ok(event);
        }
        self.mutate(|state| {
            state.next_sequence = state.next_sequence.saturating_add(1);
            let event = AuditEvent {
                event_id: format!("audit-{}", state.next_sequence),
                at_unix_ms,
                tenant,
                sandbox,
                action,
                actor,
                operation_id,
                details,
            };
            state.audit_events.push(event.clone());
            Ok(event)
        })
    }

    /// Creates a sandbox intent and a durable asynchronous operation.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid specifications, duplicate identities,
    /// idempotency conflicts, or store failures.
    pub fn create(&mut self, request: CreateRequest) -> Result<OperationRef, ControlError> {
        self.create_with_policy(request, SandboxPolicy::default())
    }

    /// Creates a sandbox with controller-owned cloud policies.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid specifications, policies, duplicate
    /// identities, idempotency conflicts, or store failures.
    #[allow(clippy::too_many_lines)]
    pub fn create_with_policy(
        &mut self,
        request: CreateRequest,
        mut policy: SandboxPolicy,
    ) -> Result<OperationRef, ControlError> {
        request
            .spec
            .validate()
            .map_err(|error| ControlError::InvalidSpec(error.to_string()))?;
        policy.validate()?;
        policy.ensure_secret_placeholders();
        if let Some(operation) = self.store.try_create_with_policy(&request, &policy)? {
            return Ok(operation);
        }
        self.mutate(|state| {
            if let Some(existing) = state.idempotency.iter().find(|entry| {
                entry.tenant == request.key.tenant && entry.key == request.idempotency_key.0
            }) {
                let operation = state
                    .operations
                    .iter()
                    .find(|operation| operation.id == existing.operation_id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no operation".into())
                    })?;
                let sandbox = state
                    .sandboxes
                    .iter()
                    .find(|sandbox| {
                        sandbox.tenant == request.key.tenant
                            && sandbox.sandbox == request.key.sandbox.as_str()
                    })
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no sandbox".into())
                    })?;
                if sandbox.spec != PersistedSpec::from_spec(&request.spec)
                    || sandbox.policy != policy
                {
                    return Err(ControlError::IdempotencyConflict);
                }
                return Ok(OperationRef {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.to_public()?,
                    operation: operation.to_public()?,
                    command: operation.command.as_ref().map(|kind| NodeCommand {
                        operation_id: operation.id.clone(),
                        sandbox: sandbox.sandbox.clone(),
                        generation: operation.generation,
                        fence_token: operation.fence_token,
                        kind: kind.clone(),
                    }),
                    replayed: true,
                });
            }
            if state.sandboxes.iter().any(|sandbox| {
                sandbox.tenant == request.key.tenant
                    && sandbox.sandbox == request.key.sandbox.as_str()
            }) {
                return Err(ControlError::AlreadyExists(request.key.clone()));
            }
            // Node agents and artifact stores currently key runtime state by
            // the sandbox identifier. Keep that namespace collision-free
            // across tenants until the tenant is carried through the node
            // protocol and storage manifest keys.
            if state
                .sandboxes
                .iter()
                .any(|sandbox| sandbox.sandbox == request.key.sandbox.as_str())
            {
                return Err(ControlError::AlreadyExists(request.key.clone()));
            }
            if let Some(net_id) = policy.network.private_network_id.as_deref()
                && !state
                    .private_networks
                    .iter()
                    .any(|n| n.tenant == request.key.tenant && n.network_id == net_id)
            {
                return Err(ControlError::PrivateNetworkNotFound {
                    tenant: request.key.tenant.clone(),
                    network_id: net_id.to_owned(),
                });
            }
            let sandbox =
                PersistedSandbox::new(&request.key, &request.spec, request.now_unix_ms, policy);
            let public_sandbox = sandbox.to_public()?;
            let operation_id = state.next_operation_id();
            let operation = PersistedOperation {
                id: operation_id.clone(),
                kind: OperationKind::Create,
                tenant: request.key.tenant.clone(),
                sandbox: request.key.sandbox.as_str().to_owned(),
                phase: OperationPhase::Pending,
                generation: sandbox.runtime_generation,
                fence_token: sandbox.fence_token,
                command: None,
                error: None,
                terminal_at_unix_ms: None,
                node_id: None,
            };
            let public_operation = operation.to_public()?;
            push_operation_requested_audit(state, &operation);
            state.sandboxes.push(sandbox);
            state.operations.push(operation);
            state.idempotency.push(PersistedIdempotency {
                tenant: request.key.tenant,
                key: request.idempotency_key.0,
                operation_id: operation_id.clone(),
            });
            Ok(OperationRef {
                operation_id,
                sandbox: public_sandbox,
                operation: public_operation,
                command: None,
                replayed: false,
            })
        })
    }

    /// Registers or refreshes a node heartbeat.
    ///
    /// # Errors
    ///
    /// Returns a store error when the heartbeat cannot be persisted.
    pub fn heartbeat(
        &mut self,
        node: NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> Result<(), ControlError> {
        self.heartbeat_with_metrics(
            node,
            NodeHeartbeatMetrics {
                capacity_cpu,
                capacity_memory_mib,
                ..NodeHeartbeatMetrics::default()
            },
            now_unix_ms,
        )
    }

    /// Registers or refreshes a node heartbeat with extended physical baseline,
    /// host physical memory pressure, and Spot preemption telemetry.
    ///
    /// # Errors
    ///
    /// Returns a store error when the heartbeat cannot be persisted.
    #[allow(clippy::needless_pass_by_value, clippy::too_many_lines)]
    pub fn heartbeat_with_metrics(
        &mut self,
        node: NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> Result<(), ControlError> {
        if let Some(()) =
            self.store
                .try_heartbeat_with_metrics(&node, metrics.clone(), now_unix_ms)?
        {
            return Ok(());
        }
        let pool = normalize_pool_id(&metrics.pool).to_owned();
        let role = metrics.role;
        let is_cache_only = role.is_cache_only();
        let capacity_cpu = if is_cache_only {
            0
        } else {
            metrics.capacity_cpu
        };
        let capacity_cpu_millicores = if is_cache_only {
            0
        } else {
            metrics.capacity_cpu_millicores
        };
        let capacity_gpus = if is_cache_only {
            0
        } else {
            metrics.capacity_gpus
        };
        let cached_artifacts = if is_cache_only {
            Vec::new()
        } else {
            normalize_cached_artifacts(metrics.cached_artifacts)
        };
        let peer_advertise_addr = normalize_peer_advertise_addr(metrics.peer_advertise_addr);
        let mesh_advertise_addr = normalize_mesh_advertise_addr(metrics.mesh_advertise_addr);
        let availability_zone = normalize_availability_zone(metrics.availability_zone);
        self.mutate(|state| {
            if let Some(existing) = state.nodes.iter_mut().find(|entry| entry.id == node.0) {
                existing.last_heartbeat_unix_ms = now_unix_ms;
                existing.capacity_cpu = capacity_cpu;
                existing.capacity_memory_mib = metrics.capacity_memory_mib;
                existing.physical_cpu = metrics.physical_cpu;
                existing.physical_memory_mib = metrics.physical_memory_mib;
                existing.host_memory_used_pct = metrics.host_memory_used_pct;
                existing.host_cpu_used_pct = metrics.host_cpu_used_pct;
                existing.preempting = metrics.preempting;
                existing.pool.clone_from(&pool);
                if let Some(az) = &availability_zone {
                    existing.availability_zone = Some(az.clone());
                }
                existing.role = role;
                existing
                    .active_ingress_sandboxes
                    .clone_from(&metrics.active_ingress_sandboxes);
                existing.cached_artifacts.clone_from(&cached_artifacts);
                if let Some(addr) = &peer_advertise_addr {
                    existing.peer_advertise_addr = Some(addr.clone());
                }
                if let Some(addr) = &mesh_advertise_addr {
                    existing.mesh_advertise_addr = Some(addr.clone());
                }
                if !metrics.release_id.is_empty() {
                    existing.release_id.clone_from(&metrics.release_id);
                }
                if !metrics.agent_version.is_empty() {
                    existing.agent_version.clone_from(&metrics.agent_version);
                }
                if !metrics.supported_compat_classes.is_empty() {
                    existing
                        .supported_compat_classes
                        .clone_from(&metrics.supported_compat_classes);
                }
                existing.reattach_capable = metrics.reattach_capable;
                if !metrics.isolation_classes.is_empty() {
                    existing.isolation_classes =
                        normalize_isolation_classes(metrics.isolation_classes.clone());
                }
                if !metrics.capabilities.is_empty() {
                    existing.capabilities =
                        normalize_runtime_capabilities(metrics.capabilities.clone());
                }
                existing.capacity_cpu_millicores = capacity_cpu_millicores;
                existing.capacity_gpus = capacity_gpus;
                existing.gpu_model.clone_from(&metrics.gpu_model);
                existing.gpu_vram_mib = metrics.gpu_vram_mib;
                existing
                    .cuda_driver_version
                    .clone_from(&metrics.cuda_driver_version);
                existing.gpu_arch.clone_from(&metrics.gpu_arch);
                existing.cuda_checkpoint_available = metrics.cuda_checkpoint_available;
                existing
                    .trusted_tenant_scope
                    .clone_from(&metrics.trusted_tenant_scope);
                existing.host_zram.clone_from(&metrics.host_zram);
                existing.surplus_telemetry = metrics.surplus_telemetry;
                if let Some(domain) =
                    normalize_rdma_topology_domain(metrics.rdma_topology_domain.clone())
                {
                    existing.rdma_topology_domain = Some(domain);
                }
                if let Some(pk) = &metrics.attestation_public_key {
                    existing.attestation_public_key = Some(pk.clone());
                    upsert_attestation_key_in_vec(&mut state.attestation_keys, pk.clone());
                }
            } else {
                if let Some(pk) = &metrics.attestation_public_key {
                    upsert_attestation_key_in_vec(&mut state.attestation_keys, pk.clone());
                }
                state.nodes.push(PersistedNode {
                    id: node.0.clone(),
                    last_heartbeat_unix_ms: now_unix_ms,
                    capacity_cpu,
                    capacity_memory_mib: metrics.capacity_memory_mib,
                    physical_cpu: metrics.physical_cpu,
                    physical_memory_mib: metrics.physical_memory_mib,
                    host_memory_used_pct: metrics.host_memory_used_pct,
                    host_cpu_used_pct: metrics.host_cpu_used_pct,
                    preempting: metrics.preempting,
                    pool: pool.clone(),
                    availability_zone: availability_zone.clone(),
                    role,
                    active_ingress_sandboxes: metrics.active_ingress_sandboxes.clone(),
                    cached_artifacts: cached_artifacts.clone(),
                    peer_advertise_addr: peer_advertise_addr.clone(),
                    mesh_advertise_addr: mesh_advertise_addr.clone(),
                    release_id: metrics.release_id.clone(),
                    agent_version: metrics.agent_version.clone(),
                    supported_compat_classes: metrics.supported_compat_classes.clone(),
                    lifecycle_state: NodeLifecycleState::Active,
                    drain_reason: None,
                    drain_deadline_unix_ms: None,
                    reattach_capable: metrics.reattach_capable,
                    isolation_classes: if metrics.isolation_classes.is_empty() {
                        Vec::new()
                    } else {
                        normalize_isolation_classes(metrics.isolation_classes.clone())
                    },
                    capabilities: if metrics.capabilities.is_empty() {
                        Vec::new()
                    } else {
                        normalize_runtime_capabilities(metrics.capabilities.clone())
                    },
                    capacity_cpu_millicores,
                    capacity_gpus,
                    gpu_model: metrics.gpu_model.clone(),
                    gpu_vram_mib: metrics.gpu_vram_mib,
                    cuda_driver_version: metrics.cuda_driver_version.clone(),
                    gpu_arch: metrics.gpu_arch.clone(),
                    cuda_checkpoint_available: metrics.cuda_checkpoint_available,
                    trusted_tenant_scope: metrics.trusted_tenant_scope.clone(),
                    host_zram: metrics.host_zram.clone(),
                    surplus_telemetry: metrics.surplus_telemetry,
                    rdma_topology_domain: normalize_rdma_topology_domain(
                        metrics.rdma_topology_domain.clone(),
                    ),
                    attestation_public_key: metrics.attestation_public_key.clone(),
                    unexpected_restart_count: 0,
                    last_unexpected_restart_unix_ms: None,
                });
            }
            if !metrics.recent_activity_sandboxes.is_empty() {
                let touched: HashSet<&str> = metrics
                    .recent_activity_sandboxes
                    .iter()
                    .map(String::as_str)
                    .collect();
                for sb in &mut state.sandboxes {
                    if sb.observed == SandboxStateWire::Running
                        && sb.assigned_node.as_deref() == Some(node.0.as_str())
                        && touched.contains(sb.sandbox.as_str())
                        && sb.last_activity_unix_ms < now_unix_ms
                    {
                        sb.last_activity_unix_ms = now_unix_ms;
                    }
                }
            }
            Ok(())
        })
    }

    /// Returns commands whose durable operation is still waiting for the
    /// supplied node to report an event.
    ///
    /// The result is intentionally derived from the durable state on every
    /// poll. A node may retry a response after a network failure and the
    /// operation id makes the node-side application idempotent.
    ///
    /// # Errors
    ///
    /// Returns a store or persisted-spec error when metadata cannot be read.
    pub fn pending_node_commands(&self, node: &NodeId) -> Result<Vec<NodeDispatch>, ControlError> {
        self.store
            .pending_node_commands(node)?
            .into_iter()
            .filter_map(|(operation, sandbox)| {
                let kind = operation.command.clone()?;
                Some((operation, sandbox, kind))
            })
            .map(|(operation, sandbox, kind)| {
                Ok(NodeDispatch {
                    tenant: sandbox.tenant.clone(),
                    request: NodeApplyRequest {
                        command: NodeCommand {
                            operation_id: operation.id,
                            sandbox: sandbox.sandbox,
                            generation: operation.generation,
                            fence_token: operation.fence_token,
                            kind,
                        },
                        spec: NodeSpec::from_spec_and_policy(
                            &sandbox.spec.to_spec()?,
                            sandbox.policy,
                        ),
                        peer_hints: Vec::new(),
                        local_only_checkpoint: false,
                        eager_peer_handoff: false,
                    },
                })
            })
            .collect()
    }

    /// Returns guest commands waiting for a node to execute them.
    ///
    /// Results are committed through [`Self::apply_node_exec_result`]. The
    /// operation id and fencing values make polling and result retries safe.
    ///
    /// # Errors
    ///
    /// Returns a store or persisted-spec error when metadata cannot be read.
    pub fn pending_node_execs(&self, node: &NodeId) -> Result<Vec<NodeExecDispatch>, ControlError> {
        Ok(self
            .store
            .pending_node_execs(node)?
            .into_iter()
            .map(|(operation, sandbox, request)| NodeExecDispatch {
                tenant: sandbox.tenant,
                request: NodeExecRequest {
                    operation_id: operation.id,
                    sandbox: sandbox.sandbox,
                    generation: operation.generation,
                    fence_token: operation.fence_token,
                    request: request.request,
                },
            })
            .collect())
    }

    /// Requests execution of one guest command on the assigned node.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is not running or assigned, the
    /// revision is stale, the idempotency key conflicts, or storage fails.
    #[allow(clippy::too_many_lines)]
    pub fn exec(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
        request: ExecRequest,
    ) -> Result<ExecOperationRef, ControlError> {
        if request.program.trim().is_empty() {
            return Err(ControlError::InvalidSpec(
                "exec program must not be empty".into(),
            ));
        }
        if let Some(exec_ref) =
            self.store
                .try_exec(key, expected_revision, &idempotency_key, &request)?
        {
            return Ok(exec_ref);
        }
        self.mutate(|state| {
            if let Some(existing) = state
                .idempotency
                .iter()
                .find(|entry| entry.tenant == key.tenant && entry.key == idempotency_key.0)
            {
                let operation = state
                    .operations
                    .iter()
                    .find(|operation| operation.id == existing.operation_id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState(
                            "exec idempotency record has no operation".into(),
                        )
                    })?;
                if operation.kind != OperationKind::Exec {
                    return Err(ControlError::IdempotencyConflict);
                }
                let sandbox = find_sandbox(state, key)?;
                let persisted = state
                    .exec_requests
                    .iter()
                    .find(|request| request.operation_id == operation.id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState(
                            "exec operation has no persisted request".into(),
                        )
                    })?;
                return Ok(ExecOperationRef {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.to_public()?,
                    operation: operation.to_public()?,
                    request: NodeExecRequest {
                        operation_id: operation.id.clone(),
                        sandbox: sandbox.sandbox.clone(),
                        generation: operation.generation,
                        fence_token: operation.fence_token,
                        request: persisted.request.clone(),
                    },
                    replayed: true,
                });
            }
            let sandbox_index = state
                .sandboxes
                .iter()
                .position(|sandbox| {
                    sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str()
                })
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            let sandbox = &state.sandboxes[sandbox_index];
            if sandbox.revision != expected_revision {
                return Err(ControlError::RevisionConflict {
                    expected: expected_revision,
                    actual: sandbox.revision,
                });
            }
            if sandbox.observed != SandboxStateWire::Running {
                return Err(ControlError::InvalidNodeState(
                    "exec requires a running sandbox".into(),
                ));
            }
            if sandbox.assigned_node.is_none() {
                return Err(ControlError::InvalidNodeState(
                    "sandbox has not been assigned to a node".into(),
                ));
            }
            let generation = sandbox.runtime_generation;
            let fence_token = sandbox.fence_token;
            let mut updated_sandbox = sandbox.clone();
            updated_sandbox.last_activity_unix_ms = unix_now_ms();
            updated_sandbox.revision = updated_sandbox.revision.saturating_add(1);
            let public_sandbox = updated_sandbox.to_public()?;
            let operation_id = state.next_operation_id();
            let operation = PersistedOperation {
                id: operation_id.clone(),
                kind: OperationKind::Exec,
                tenant: key.tenant.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                phase: OperationPhase::Running,
                generation,
                fence_token,
                command: None,
                error: None,
                terminal_at_unix_ms: None,
                node_id: updated_sandbox.assigned_node.clone(),
            };
            let public_operation = operation.to_public()?;
            push_operation_requested_audit(state, &operation);
            state.sandboxes[sandbox_index] = updated_sandbox;
            state.operations.push(operation);
            state.exec_requests.push(PersistedExecRequest {
                operation_id: operation_id.clone(),
                tenant: key.tenant.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                request: request.clone(),
            });
            state.idempotency.push(PersistedIdempotency {
                tenant: key.tenant.clone(),
                key: idempotency_key.0,
                operation_id: operation_id.clone(),
            });
            Ok(ExecOperationRef {
                operation_id: operation_id.clone(),
                sandbox: public_sandbox,
                operation: public_operation,
                request: NodeExecRequest {
                    operation_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation,
                    fence_token,
                    request,
                },
                replayed: false,
            })
        })
    }

    /// Applies one node execution result and durably completes its operation.
    ///
    /// # Errors
    ///
    /// Returns an error when the operation or fence is unknown, the event does
    /// not belong to the sandbox, or storage fails.
    #[allow(clippy::too_many_lines)]
    pub fn apply_node_exec_result(
        &mut self,
        key: &SandboxKey,
        result: NodeExecResult,
    ) -> Result<ExecRecord, ControlError> {
        if let Some(record) = self.store.try_apply_node_exec_result(key, &result)? {
            return Ok(record);
        }
        self.mutate(|state| {
            if result.sandbox != key.sandbox.as_str() {
                return Err(ControlError::InvalidNodeState(
                    "exec result sandbox does not match the target".into(),
                ));
            }
            let operation_index = state
                .operations
                .iter()
                .position(|operation| operation.id == result.operation_id)
                .ok_or_else(|| {
                    ControlError::InvalidNodeState(
                        "exec result references an unknown operation".into(),
                    )
                })?;
            let operation = &state.operations[operation_index];
            if operation.kind != OperationKind::Exec
                || operation.tenant != key.tenant
                || operation.sandbox != key.sandbox.as_str()
            {
                return Err(ControlError::InvalidNodeState(
                    "exec result operation does not belong to the target".into(),
                ));
            }
            if operation.generation != result.generation
                || operation.fence_token != result.fence_token
            {
                return Err(ControlError::StaleFence {
                    expected_generation: operation.generation,
                    expected_fence: operation.fence_token,
                });
            }
            if let Some(existing) = state
                .exec_results
                .iter()
                .find(|existing| existing.operation_id == result.operation_id)
            {
                return Ok(ExecRecord {
                    operation_id: existing.operation_id.clone(),
                    request_id: existing.request_id,
                    stdout: existing.stdout.clone(),
                    stderr: existing.stderr.clone(),
                    exit_code: existing.exit_code,
                    error: existing.error.clone(),
                    attestation: existing.attestation.clone(),
                });
            }
            if mabox_core::fsm::sandbox::validate_exec_running_for_completion(
                operation.phase == OperationPhase::Running,
            )
            .is_err()
            {
                return Err(ControlError::InvalidNodeState(format!(
                    "exec operation {} is no longer running ({:?})",
                    operation.id, operation.phase
                )));
            }
            let record = PersistedExecResult {
                operation_id: result.operation_id.clone(),
                request_id: result.request_id,
                stdout: result.stdout,
                stderr: result.stderr,
                exit_code: if result.error.is_some() {
                    None
                } else {
                    Some(result.exit_code)
                },
                error: result.error,
                attestation: result.attestation,
            };
            let public = ExecRecord {
                operation_id: record.operation_id.clone(),
                request_id: record.request_id,
                stdout: record.stdout.clone(),
                stderr: record.stderr.clone(),
                exit_code: record.exit_code,
                error: record.error.clone(),
                attestation: record.attestation.clone(),
            };
            state.exec_results.push(record);
            let completed_at = unix_now_ms();
            let operation = &mut state.operations[operation_index];
            operation.phase = if public.error.is_some() {
                OperationPhase::Failed
            } else {
                OperationPhase::Succeeded
            };
            operation.error.clone_from(&public.error);
            operation.terminal_at_unix_ms = Some(completed_at);
            let updated_op = operation.clone();
            // Refresh last_activity_unix_ms on exec completion (without bumping revision)
            // so a long-running Exec does not get autopaused immediately after finishing.
            if let Some(sb) = state
                .sandboxes
                .iter_mut()
                .find(|sb| sb.tenant == key.tenant && sb.sandbox == key.sandbox.as_str())
                && sb.observed == SandboxStateWire::Running
            {
                sb.last_activity_unix_ms = sb.last_activity_unix_ms.max(completed_at);
            }
            push_operation_transitioned_audit(state, &updated_op);
            Ok(public)
        })
    }

    /// Fails closed for runtimes that were owned by a node process which has
    /// restarted without a reattach protocol.
    ///
    /// The node assignment is released only after the observed state is marked
    /// failed. A scheduler can then place a fresh restore or launch operation
    /// without treating an in-memory runtime map as durable truth.
    ///
    /// # Errors
    ///
    /// Returns a store error when the reconciliation cannot be committed.
    pub fn reconcile_node_restart(&mut self, node: &NodeId) -> Result<u64, ControlError> {
        self.reconcile_node_restart_at(node, unix_now_ms())
    }

    /// Deterministic timestamp variant of [`Self::reconcile_node_restart`].
    ///
    /// # Errors
    ///
    /// Returns a store error when the reconciliation cannot be committed.
    pub fn reconcile_node_restart_at(
        &mut self,
        node: &NodeId,
        at_unix_ms: u64,
    ) -> Result<u64, ControlError> {
        if let Some(affected) = self.store.try_reconcile_node_restart_at(node, at_unix_ms)? {
            return Ok(affected);
        }
        let empty = HashSet::new();
        Ok(self
            .reconcile_node_restart_preserving_at(node, &empty, at_unix_ms)?
            .failed_sandboxes)
    }

    /// Reconciles a restarted worker node while preserving live sandboxes that
    /// the worker successfully reattached (`preserved_sandboxes`).
    ///
    /// Any `Running` or `Paused` sandbox assigned to `node` whose ID is listed in
    /// `preserved_sandboxes` stays intact and emits a `node.reattached` audit
    /// event; every other non-terminal sandbox on `node` fails closed identically
    /// to [`Self::reconcile_node_restart`].
    ///
    /// # Errors
    ///
    /// Returns a store error when the reconciliation cannot be committed.
    pub fn reconcile_node_restart_preserving(
        &mut self,
        node: &NodeId,
        preserved_sandboxes: &HashSet<String>,
    ) -> Result<NodeRestartReconcileReport, ControlError> {
        self.reconcile_node_restart_preserving_at(node, preserved_sandboxes, unix_now_ms())
    }

    /// Deterministic timestamp variant of [`Self::reconcile_node_restart_preserving`].
    ///
    /// # Errors
    ///
    /// Returns a store error when the reconciliation cannot be committed.
    #[allow(clippy::too_many_lines)]
    pub fn reconcile_node_restart_preserving_at(
        &mut self,
        node: &NodeId,
        preserved_sandboxes: &HashSet<String>,
        at_unix_ms: u64,
    ) -> Result<NodeRestartReconcileReport, ControlError> {
        if let Some(report) = self.store.try_reconcile_node_restart_preserving_at(
            node,
            preserved_sandboxes,
            at_unix_ms,
        )? {
            return Ok(report);
        }
        self.mutate(|state| {
            let mut failed_sandboxes = 0_u64;
            let mut preserved = Vec::new();
            let mut preserved_audits = Vec::new();
            let mut affected_keys = HashSet::new();
            let mut metering_transitions = Vec::new();
            for sandbox in &mut state.sandboxes {
                if sandbox.assigned_node.as_deref() != Some(node.0.as_str())
                    || matches!(
                        sandbox.observed,
                        SandboxStateWire::Stopped | SandboxStateWire::Failed
                    )
                {
                    continue;
                }
                if preserved_sandboxes.contains(&sandbox.sandbox)
                    && matches!(
                        sandbox.observed,
                        SandboxStateWire::Running | SandboxStateWire::Paused
                    )
                {
                    preserved.push(sandbox.sandbox.clone());
                    preserved_audits.push((
                        sandbox.tenant.clone(),
                        sandbox.sandbox.clone(),
                        sandbox.observed,
                        sandbox.runtime_generation,
                        sandbox.fence_token,
                    ));
                    continue;
                }
                affected_keys.insert((sandbox.tenant.clone(), sandbox.sandbox.clone()));
                sandbox.observed = SandboxStateWire::Failed;
                sandbox.desired = DesiredState::Stopped;
                sandbox.assigned_node = None;
                sandbox.runtime_generation = sandbox.runtime_generation.saturating_add(1);
                sandbox.fence_token = sandbox.fence_token.saturating_add(1);
                sandbox.revision = sandbox.revision.saturating_add(1);
                metering_transitions.push((
                    sandbox.tenant.clone(),
                    sandbox.sandbox.clone(),
                    sandbox.spec.vcpu_count,
                    sandbox.spec.memory_mib,
                    sandbox.runtime_generation,
                    sandbox.fence_token,
                ));
                failed_sandboxes = failed_sandboxes.saturating_add(1);
            }
            for (tenant, sandbox, observed, generation, fence_token) in preserved_audits {
                state.next_sequence = state.next_sequence.saturating_add(1);
                let event = AuditEvent {
                    event_id: format!("audit-{}", state.next_sequence),
                    at_unix_ms,
                    tenant,
                    sandbox,
                    action: "node.reattached".into(),
                    actor: "control-plane".into(),
                    operation_id: None,
                    details: serde_json::json!({
                        "node_id": node.0,
                        "observed": observed,
                        "generation": generation,
                        "fence_token": fence_token,
                    }),
                };
                state.audit_events.push(event);
            }
            if !affected_keys.is_empty() {
                let mut transitioned = Vec::new();
                for operation in &mut state.operations {
                    if matches!(
                        operation.phase,
                        OperationPhase::Pending | OperationPhase::Running
                    ) && affected_keys
                        .contains(&(operation.tenant.clone(), operation.sandbox.clone()))
                    {
                        operation.phase = OperationPhase::Failed;
                        operation.error =
                            Some("node agent restarted before runtime reattach".into());
                        operation.terminal_at_unix_ms = Some(at_unix_ms);
                        transitioned.push(operation.clone());
                    }
                }
                for operation in &transitioned {
                    push_operation_transitioned_audit_at(state, operation, at_unix_ms);
                }
                for (tenant, sandbox, vcpu_count, memory_mib, generation, fence_token) in
                    metering_transitions
                {
                    push_metering_state_transition_audit(
                        state,
                        &tenant,
                        &sandbox,
                        None,
                        SandboxStateWire::Failed,
                        vcpu_count,
                        memory_mib,
                        generation,
                        fence_token,
                        at_unix_ms,
                    );
                }
            }
            if failed_sandboxes > 0
                && let Some(persisted_node) =
                    state.nodes.iter_mut().find(|n| n.id == node.0.as_str())
            {
                persisted_node.unexpected_restart_count = persisted_node
                    .unexpected_restart_count
                    .saturating_add(failed_sandboxes);
                persisted_node.last_unexpected_restart_unix_ms = Some(at_unix_ms);
            }
            fail_building_templates_for_node(
                &mut state.templates,
                node.0.as_str(),
                "builder node restarted before template build completed",
                at_unix_ms,
            );
            Ok(NodeRestartReconcileReport {
                failed_sandboxes,
                preserved_sandboxes: preserved,
            })
        })
    }

    /// Lists sandboxes in deterministic `(tenant, sandbox)` keyset order with
    /// tenant, status, node, and label filtering plus cursor pagination.
    ///
    /// # Errors
    ///
    /// Returns a store error when the state cannot be loaded or the cursor is invalid.
    pub fn list_sandboxes_page(
        &self,
        filter: &SandboxListFilter,
    ) -> Result<SandboxListPage, ControlError> {
        if let Some(page) = self.store.try_list_sandboxes_page(filter)? {
            return Ok(page);
        }
        let cursor_pair = match filter.cursor.as_deref() {
            Some(raw) => Some(decode_sandbox_cursor(raw).ok_or_else(|| {
                ControlError::InvalidSpec(format!("invalid sandbox list cursor: {raw:?}"))
            })?),
            None => None,
        };
        let state = self.store.load()?;
        let limit = filter.effective_limit();
        let mut matched: Vec<PersistedSandbox> = state
            .sandboxes
            .into_iter()
            .filter(|sb| sandbox_matches_filter(sb, filter))
            .filter(|sb| {
                cursor_pair
                    .is_none_or(|(ct, cs)| (sb.tenant.as_str(), sb.sandbox.as_str()) > (ct, cs))
            })
            .collect();
        matched.sort_by(|a, b| {
            a.tenant
                .cmp(&b.tenant)
                .then_with(|| a.sandbox.cmp(&b.sandbox))
        });
        let next_cursor = if matched.len() > limit {
            matched.truncate(limit);
            matched
                .last()
                .map(|sb| encode_sandbox_cursor(&sb.tenant, &sb.sandbox))
        } else {
            None
        };
        Ok(SandboxListPage {
            sandboxes: matched,
            next_cursor,
        })
    }

    /// Lists durable operations newest-first with tenant, sandbox, kind, and
    /// phase filtering plus cursor pagination.
    ///
    /// # Errors
    ///
    /// Returns a store error when the state cannot be loaded or the cursor is invalid.
    pub fn list_operations_page(
        &self,
        filter: &OperationListFilter,
    ) -> Result<OperationListPage, ControlError> {
        if let Some(page) = self.store.try_list_operations_page(filter)? {
            return Ok(page);
        }
        let cursor_pair = match filter.cursor.as_deref() {
            Some(raw) => Some(decode_operation_cursor(raw).ok_or_else(|| {
                ControlError::InvalidSpec(format!("invalid operation list cursor: {raw:?}"))
            })?),
            None => None,
        };
        let state = self.store.load()?;
        let limit = filter.effective_limit();
        let mut matched: Vec<(u64, PersistedOperation)> = state
            .operations
            .into_iter()
            .enumerate()
            .filter_map(|(idx, op)| {
                let order = u64::try_from(idx).unwrap_or(u64::MAX);
                if !operation_matches_filter(&op, filter) {
                    return None;
                }
                if let Some((c_order, c_id)) = cursor_pair
                    && (order, op.id.as_str()) >= (c_order, c_id)
                {
                    return None;
                }
                Some((order, op))
            })
            .collect();
        matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.id.cmp(&a.1.id)));
        let next_cursor = if matched.len() > limit {
            matched.truncate(limit);
            matched
                .last()
                .map(|(order, op)| encode_operation_cursor(*order, &op.id))
        } else {
            None
        };
        Ok(OperationListPage {
            operations: matched.into_iter().map(|(_, op)| op).collect(),
            next_cursor,
        })
    }

    /// Alias for [`Self::reconcile_node_restart_at`] for deterministic metering tests.
    ///
    /// # Errors
    ///
    /// Returns a store error when the reconciliation cannot be committed.
    pub fn mark_node_restarted_at(
        &mut self,
        node: &NodeId,
        at_unix_ms: u64,
    ) -> Result<u64, ControlError> {
        self.reconcile_node_restart_at(node, at_unix_ms)
    }

    /// Selectively reconciles a Track A zero-pause worker restart (ADR-012).
    ///
    /// Any active sandbox assigned to `node` whose `(tenant, sandbox,
    /// runtime_generation, fence_token)` matches an entry in `reattached` stays
    /// uninterrupted with zero generation bump; any sandbox missing from
    /// `reattached` (or with a mismatched fence) fails closed cleanly.
    ///
    /// # Errors
    ///
    /// Returns a store error when the reconciliation cannot be committed.
    #[allow(clippy::too_many_lines)]
    pub fn reconcile_node_reattach(
        &mut self,
        node: &NodeId,
        reattached: &[ReattachedSandbox],
        at_unix_ms: u64,
    ) -> Result<ReattachReconciliationReport, ControlError> {
        let verified: HashSet<(&str, &str, u64, u64)> = reattached
            .iter()
            .filter(|r| {
                matches!(
                    r.observed,
                    SandboxStateWire::Running | SandboxStateWire::Paused
                )
            })
            .map(|r| {
                (
                    r.tenant.as_str(),
                    r.sandbox.as_str(),
                    r.generation,
                    r.fence_token,
                )
            })
            .collect();
        self.mutate(|state| {
            let mut preserved_count = 0_u64;
            let mut failed_closed_count = 0_u64;
            let mut failed_keys = HashSet::new();
            let mut metering_transitions = Vec::new();

            for sandbox in &mut state.sandboxes {
                if sandbox.assigned_node.as_deref() != Some(node.0.as_str())
                    || matches!(
                        sandbox.observed,
                        SandboxStateWire::Stopped | SandboxStateWire::Failed
                    )
                {
                    continue;
                }
                if verified.contains(&(
                    sandbox.tenant.as_str(),
                    sandbox.sandbox.as_str(),
                    sandbox.runtime_generation,
                    sandbox.fence_token,
                )) {
                    preserved_count = preserved_count.saturating_add(1);
                    continue;
                }
                failed_keys.insert((sandbox.tenant.clone(), sandbox.sandbox.clone()));
                sandbox.observed = SandboxStateWire::Failed;
                sandbox.desired = DesiredState::Stopped;
                sandbox.assigned_node = None;
                sandbox.runtime_generation = sandbox.runtime_generation.saturating_add(1);
                sandbox.fence_token = sandbox.fence_token.saturating_add(1);
                sandbox.revision = sandbox.revision.saturating_add(1);
                metering_transitions.push((
                    sandbox.tenant.clone(),
                    sandbox.sandbox.clone(),
                    sandbox.spec.vcpu_count,
                    sandbox.spec.memory_mib,
                    sandbox.runtime_generation,
                    sandbox.fence_token,
                ));
                failed_closed_count = failed_closed_count.saturating_add(1);
            }

            if !failed_keys.is_empty() {
                let mut transitioned = Vec::new();
                for operation in &mut state.operations {
                    if matches!(
                        operation.phase,
                        OperationPhase::Pending | OperationPhase::Running
                    ) && failed_keys
                        .contains(&(operation.tenant.clone(), operation.sandbox.clone()))
                    {
                        operation.phase = OperationPhase::Failed;
                        operation.error =
                            Some("node restarted without verified shim reattach".into());
                        transitioned.push(operation.clone());
                    }
                }
                for operation in &transitioned {
                    push_operation_transitioned_audit_at(state, operation, at_unix_ms);
                }
                for (tenant, sandbox, vcpu_count, memory_mib, generation, fence_token) in
                    metering_transitions
                {
                    push_metering_state_transition_audit(
                        state,
                        &tenant,
                        &sandbox,
                        None,
                        SandboxStateWire::Failed,
                        vcpu_count,
                        memory_mib,
                        generation,
                        fence_token,
                        at_unix_ms,
                    );
                }
            }
            if failed_closed_count > 0
                && let Some(persisted_node) =
                    state.nodes.iter_mut().find(|n| n.id == node.0.as_str())
            {
                persisted_node.unexpected_restart_count = persisted_node
                    .unexpected_restart_count
                    .saturating_add(failed_closed_count);
                persisted_node.last_unexpected_restart_unix_ms = Some(at_unix_ms);
            }
            fail_building_templates_for_node(
                &mut state.templates,
                node.0.as_str(),
                "builder node restarted before template build completed",
                at_unix_ms,
            );

            if preserved_count > 0 || failed_closed_count > 0 {
                state.next_sequence = state.next_sequence.saturating_add(1);
                state.audit_events.push(AuditEvent {
                    event_id: format!("audit-{}", state.next_sequence),
                    at_unix_ms,
                    tenant: "_system".to_owned(),
                    sandbox: node.as_str().to_owned(),
                    action: "node.reattach_reconciled".to_owned(),
                    actor: node.as_str().to_owned(),
                    operation_id: None,
                    details: json!({
                        "node_id": node.as_str(),
                        "preserved_count": preserved_count,
                        "failed_closed_count": failed_closed_count,
                    }),
                });
            }

            Ok(ReattachReconciliationReport {
                preserved_count,
                failed_closed_count,
            })
        })
    }

    /// Assigns a sandbox to a registered node and advances its fencing token.
    ///
    /// # Errors
    ///
    /// Returns an error when the node is unknown, the revision is stale, or
    /// metadata cannot be committed.
    #[allow(clippy::too_many_lines)]
    pub fn assign_node(
        &mut self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
    ) -> Result<NodeCommand, ControlError> {
        if let Some(command) =
            self.store
                .try_assign_node(key, node, expected_revision, &idempotency_key)?
        {
            return Ok(command);
        }
        self.mutate(|state| {
            if let Some(existing) = state
                .idempotency
                .iter()
                .find(|entry| entry.tenant == key.tenant && entry.key == idempotency_key.0)
            {
                let operation = state
                    .operations
                    .iter()
                    .find(|operation| operation.id == existing.operation_id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no operation".into())
                    })?;
                if !matches!(
                    operation.kind,
                    OperationKind::Start | OperationKind::Restore
                ) {
                    return Err(ControlError::IdempotencyConflict);
                }
                let command_kind = operation.command.clone().ok_or_else(|| {
                    ControlError::InvalidNodeState("assignment operation has no command".into())
                })?;
                return Ok(NodeCommand {
                    operation_id: operation.id.clone(),
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation: operation.generation,
                    fence_token: operation.fence_token,
                    kind: command_kind,
                });
            }
            let (target_pool, target_lifecycle, target_role, target_az) = state
                .nodes
                .iter()
                .find(|entry| entry.id == node.0)
                .map(|entry| {
                    (
                        entry.pool_id().to_owned(),
                        entry.lifecycle_state,
                        entry.role,
                        entry.availability_zone.clone(),
                    )
                })
                .ok_or_else(|| ControlError::NodeNotFound(node.clone()))?;
            if target_role.is_cache_only() {
                return Err(ControlError::InvalidNodeState(format!(
                    "node {} has role cache_only and cannot accept sandbox assignments",
                    node.0
                )));
            }
            if matches!(
                target_lifecycle,
                NodeLifecycleState::Drained | NodeLifecycleState::Retired
            ) {
                return Err(ControlError::InvalidNodeState(format!(
                    "node {} is {} and cannot accept sandbox assignments",
                    node.0,
                    target_lifecycle.as_str()
                )));
            }
            let sandbox_index = state
                .sandboxes
                .iter()
                .position(|sandbox| {
                    sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str()
                })
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            if !is_assignable_sandbox_state(state.sandboxes[sandbox_index].observed) {
                return Err(ControlError::InvalidNodeState(format!(
                    "cannot assign sandbox {} in state {:?}",
                    key.sandbox, state.sandboxes[sandbox_index].observed
                )));
            }
            let sandbox_pool = state.sandboxes[sandbox_index].pool_id();
            if !state.sandboxes[sandbox_index].allows_pool(&target_pool) {
                return Err(ControlError::InvalidNodeState(format!(
                    "cross-pool assignment rejected: sandbox {} requires pool {sandbox_pool}, node {} belongs to pool {target_pool}",
                    key.sandbox, node.0
                )));
            }
            if let Some(aa) = state.sandboxes[sandbox_index].policy.anti_affinity.as_ref()
                && aa.enforcement == AntiAffinityEnforcement::Hard
            {
                let peers = state.active_anti_affinity_peers(
                    &key.tenant,
                    aa.normalized_key(),
                    Some(key.sandbox.as_str()),
                );
                if let mabox_core::fsm::postgres_ha::AntiAffinityDecision::Rejected(reason) =
                    mabox_core::fsm::postgres_ha::evaluate_anti_affinity_candidate(
                        aa,
                        &node.0,
                        target_az.as_deref(),
                        placement_role_from_node_role(target_role),
                        &peers,
                    )
                {
                    return Err(ControlError::InvalidNodeState(
                        format_anti_affinity_rejection(key.sandbox.as_str(), &node.0, aa, reason),
                    ));
                }
            }
            if state.sandboxes[sandbox_index].revision != expected_revision {
                return Err(ControlError::RevisionConflict {
                    expected: expected_revision,
                    actual: state.sandboxes[sandbox_index].revision,
                });
            }
            let (generation, fence_token, operation_kind, command_kind) = {
                let sandbox = &mut state.sandboxes[sandbox_index];
                if sandbox.fence_token > 0 {
                    sandbox.runtime_generation = sandbox.runtime_generation.saturating_add(1);
                }
                sandbox.desired = DesiredState::Running;
                sandbox.assigned_node = Some(node.0.clone());
                sandbox.pending_assignment = false;
                // Re-assignment is also the recovery transition after a
                // failed node or restore. Keep the public state honest while
                // the replacement node materializes the runtime.
                sandbox.observed = SandboxStateWire::Creating;
                sandbox.fence_token = sandbox.fence_token.saturating_add(1);
                sandbox.revision = sandbox.revision.saturating_add(1);
                let (operation_kind, command_kind) = sandbox.checkpoint.as_ref().map_or(
                    (OperationKind::Start, NodeCommandKind::Start),
                    |checkpoint| {
                        (
                            OperationKind::Restore,
                            NodeCommandKind::Restore {
                                checkpoint: checkpoint.clone(),
                            },
                        )
                    },
                );
                (
                    sandbox.runtime_generation,
                    sandbox.fence_token,
                    operation_kind,
                    command_kind,
                )
            };
            let operation_id = state.next_operation_id();
            let operation = PersistedOperation {
                id: operation_id.clone(),
                kind: operation_kind,
                tenant: key.tenant.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                phase: OperationPhase::Running,
                generation,
                fence_token,
                command: Some(command_kind.clone()),
                error: None,
                terminal_at_unix_ms: None,
                node_id: Some(node.0.clone()),
            };
            for op in &mut state.operations {
                if op.tenant == key.tenant
                    && op.sandbox == key.sandbox.as_str()
                    && op.kind == OperationKind::Create
                    && op.phase == OperationPhase::Pending
                {
                    op.phase = OperationPhase::Succeeded;
                    op.terminal_at_unix_ms = Some(unix_now_ms());
                    if op.node_id.is_none() {
                        op.node_id = Some(node.0.clone());
                    }
                }
            }
            push_operation_requested_audit(state, &operation);
            state.operations.push(operation);
            state.idempotency.push(PersistedIdempotency {
                tenant: key.tenant.clone(),
                key: idempotency_key.0,
                operation_id: operation_id.clone(),
            });
            Ok(NodeCommand {
                operation_id,
                sandbox: key.sandbox.as_str().to_owned(),
                generation,
                fence_token,
                kind: command_kind,
            })
        })
    }

    /// Assigns a sandbox with an existing checkpoint for an explicit restore.
    ///
    /// This keeps the public restore operation distinct from a first launch
    /// while reusing the same node fencing and idempotency path.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox has no checkpoint or assignment
    /// cannot be committed.
    pub fn restore(
        &mut self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
    ) -> Result<NodeCommand, ControlError> {
        self.restore_checkpoint(key, node, expected_revision, idempotency_key, None)
    }

    /// Assigns a sandbox to restore either its latest checkpoint (`None`) or a
    /// specific historical `checkpoint_id` (`Some(...)`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::MissingCheckpoint`] when the requested checkpoint
    /// does not exist, [`ControlError::InvalidNodeState`] when the checkpoint is
    /// being deleted or pool constraints fail, or revision/idempotency errors.
    #[allow(clippy::too_many_lines)]
    pub fn restore_checkpoint(
        &mut self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
        checkpoint_id: Option<&str>,
    ) -> Result<NodeCommand, ControlError> {
        self.restore_checkpoint_with_options(
            key,
            node,
            expected_revision,
            idempotency_key,
            checkpoint_id,
            &RestoreOptions::default(),
        )
    }

    /// Assigns a sandbox to restore a checkpoint with optional [`RestoreOptions`]
    /// (`restore_mode` and VM shape resize overrides).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::MissingCheckpoint`] when the checkpoint is
    /// missing, [`ControlError::InvalidNodeState`] when resizing under strict
    /// memory restore or pool constraints fail, or revision/idempotency errors.
    #[allow(clippy::too_many_lines)]
    pub fn restore_checkpoint_with_options(
        &mut self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
        checkpoint_id: Option<&str>,
        options: &RestoreOptions,
    ) -> Result<NodeCommand, ControlError> {
        if let Some(cp_id) = checkpoint_id {
            validate_checkpoint_id(cp_id)?;
        }
        let state = self.store.load()?;
        if state
            .idempotency
            .iter()
            .any(|entry| entry.tenant == key.tenant && entry.key == idempotency_key.0)
        {
            return self.assign_node(key, node, expected_revision, idempotency_key);
        }
        let current_sb = find_sandbox(&state, key)?;
        let resolved = resolve_sandbox_checkpoint_in_state(
            &state,
            &key.tenant,
            key.sandbox.as_str(),
            current_sb.checkpoint.as_ref(),
            checkpoint_id,
        )?;
        if checkpoint_id.is_none() && options.is_empty() {
            return self.assign_node(key, node, expected_revision, idempotency_key);
        }
        // Atomically validate/apply RestoreOptions + update sandbox.checkpoint + assign + emit Restore command.
        self.mutate(|state| {
            if let Some(existing) = state
                .idempotency
                .iter()
                .find(|entry| entry.tenant == key.tenant && entry.key == idempotency_key.0)
            {
                let operation = state
                    .operations
                    .iter()
                    .find(|operation| operation.id == existing.operation_id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no operation".into())
                    })?;
                if operation.kind != OperationKind::Restore {
                    return Err(ControlError::IdempotencyConflict);
                }
                let command_kind = operation.command.clone().ok_or_else(|| {
                    ControlError::InvalidNodeState("restore operation has no command".into())
                })?;
                return Ok(NodeCommand {
                    operation_id: operation.id.clone(),
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation: operation.generation,
                    fence_token: operation.fence_token,
                    kind: command_kind,
                });
            }
            let (target_pool, target_lifecycle, target_role, target_az) = state
                .nodes
                .iter()
                .find(|entry| entry.id == node.0)
                .map(|entry| {
                    (
                        entry.pool_id().to_owned(),
                        entry.lifecycle_state,
                        entry.role,
                        entry.availability_zone.clone(),
                    )
                })
                .ok_or_else(|| ControlError::NodeNotFound(node.clone()))?;
            if target_role.is_cache_only() {
                return Err(ControlError::InvalidNodeState(format!(
                    "node {} has role cache_only and cannot accept sandbox restores",
                    node.0
                )));
            }
            if matches!(
                target_lifecycle,
                NodeLifecycleState::Drained | NodeLifecycleState::Retired
            ) {
                return Err(ControlError::InvalidNodeState(format!(
                    "node {} is {} and cannot accept sandbox restores",
                    node.0,
                    target_lifecycle.as_str()
                )));
            }
            let sandbox_index = state
                .sandboxes
                .iter()
                .position(|sandbox| {
                    sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str()
                })
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            if !is_assignable_sandbox_state(state.sandboxes[sandbox_index].observed) {
                return Err(ControlError::InvalidNodeState(format!(
                    "cannot restore sandbox {} in state {:?}",
                    key.sandbox, state.sandboxes[sandbox_index].observed
                )));
            }
            let sandbox_pool = state.sandboxes[sandbox_index].pool_id();
            if !state.sandboxes[sandbox_index].allows_pool(&target_pool) {
                return Err(ControlError::InvalidNodeState(format!(
                    "cross-pool restore rejected: sandbox {} requires pool {sandbox_pool}, node {} belongs to pool {target_pool}",
                    key.sandbox, node.0
                )));
            }
            if state.sandboxes[sandbox_index].revision != expected_revision {
                return Err(ControlError::RevisionConflict {
                    expected: expected_revision,
                    actual: state.sandboxes[sandbox_index].revision,
                });
            }
            let resolved_cp = resolve_sandbox_checkpoint_in_state(
                state,
                &key.tenant,
                key.sandbox.as_str(),
                state.sandboxes[sandbox_index].checkpoint.as_ref(),
                Some(resolved.checkpoint_id.as_str()),
            )?;
            let snapshot_kind = state
                .checkpoints
                .iter()
                .find(|cp| {
                    cp.tenant == key.tenant
                        && cp.sandbox == resolved_cp.source_sandbox
                        && cp.checkpoint_id == resolved_cp.checkpoint_id
                })
                .map_or(CheckpointKind::FullMemoryAndDisk, |cp| cp.snapshot_kind);
            let mut next_spec = state.sandboxes[sandbox_index].spec.clone();
            let mut next_policy = state.sandboxes[sandbox_index].policy.clone();
            options.validate_and_apply_for_snapshot_kind(
                &mut next_spec,
                &mut next_policy,
                snapshot_kind,
            )?;
            if let Some(aa) = next_policy.anti_affinity.as_ref()
                && aa.enforcement == AntiAffinityEnforcement::Hard
            {
                let peers = state.active_anti_affinity_peers(
                    &key.tenant,
                    aa.normalized_key(),
                    Some(key.sandbox.as_str()),
                );
                if let mabox_core::fsm::postgres_ha::AntiAffinityDecision::Rejected(reason) =
                    mabox_core::fsm::postgres_ha::evaluate_anti_affinity_candidate(
                        aa,
                        &node.0,
                        target_az.as_deref(),
                        placement_role_from_node_role(target_role),
                        &peers,
                    )
                {
                    return Err(ControlError::InvalidNodeState(
                        format_anti_affinity_rejection(key.sandbox.as_str(), &node.0, aa, reason),
                    ));
                }
            }
            let (generation, fence_token, command_kind) = {
                let sandbox = &mut state.sandboxes[sandbox_index];
                sandbox.spec = next_spec;
                sandbox.policy = next_policy;
                if sandbox.fence_token > 0 {
                    sandbox.runtime_generation = sandbox.runtime_generation.saturating_add(1);
                }
                sandbox.desired = DesiredState::Running;
                sandbox.assigned_node = Some(node.0.clone());
                sandbox.pending_assignment = false;
                sandbox.observed = SandboxStateWire::Creating;
                sandbox.checkpoint = Some(resolved_cp.clone());
                sandbox.fence_token = sandbox.fence_token.saturating_add(1);
                sandbox.revision = sandbox.revision.saturating_add(1);
                (
                    sandbox.runtime_generation,
                    sandbox.fence_token,
                    NodeCommandKind::Restore {
                        checkpoint: resolved_cp,
                    },
                )
            };
            let operation_id = state.next_operation_id();
            let operation = PersistedOperation {
                id: operation_id.clone(),
                kind: OperationKind::Restore,
                tenant: key.tenant.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                phase: OperationPhase::Running,
                generation,
                fence_token,
                command: Some(command_kind.clone()),
                error: None,
                terminal_at_unix_ms: None,
                node_id: Some(node.0.clone()),
            };
            for op in &mut state.operations {
                if op.tenant == key.tenant
                    && op.sandbox == key.sandbox.as_str()
                    && op.kind == OperationKind::Create
                    && op.phase == OperationPhase::Pending
                {
                    op.phase = OperationPhase::Succeeded;
                    op.terminal_at_unix_ms = Some(unix_now_ms());
                    if op.node_id.is_none() {
                        op.node_id = Some(node.0.clone());
                    }
                }
            }
            push_operation_requested_audit(state, &operation);
            state.operations.push(operation);
            state.idempotency.push(PersistedIdempotency {
                tenant: key.tenant.clone(),
                key: idempotency_key.0,
                operation_id: operation_id.clone(),
            });
            Ok(NodeCommand {
                operation_id,
                sandbox: key.sandbox.as_str().to_owned(),
                generation,
                fence_token,
                kind: command_kind,
            })
        })
    }

    /// Requests a pause plus memory-and-disk checkpoint on the assigned node.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is not assigned, the revision is
    /// stale, or the idempotency key conflicts.
    pub fn pause(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
        checkpoint_id: impl Into<String>,
    ) -> Result<OperationRef, ControlError> {
        self.request_node_command(
            key,
            expected_revision,
            idempotency_key,
            OperationKind::Snapshot,
            DesiredState::Paused,
            NodeCommandKind::Snapshot {
                checkpoint_id: checkpoint_id.into(),
            },
        )
    }

    /// Requests a zero-pause, zero-egress-fence live disk-only snapshot on the
    /// assigned node while keeping `DesiredState::Running`.
    ///
    /// # Errors
    ///
    /// Returns an error when the checkpoint ID or metadata is invalid, the
    /// sandbox is not running or assigned, the revision is stale, or the
    /// idempotency key conflicts.
    pub fn live_disk_snapshot(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
        checkpoint_id: impl Into<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<OperationRef, ControlError> {
        let checkpoint_id = checkpoint_id.into();
        validate_checkpoint_id(&checkpoint_id)?;
        validate_checkpoint_metadata(&metadata)?;
        self.request_node_command(
            key,
            expected_revision,
            idempotency_key,
            OperationKind::LiveDiskSnapshot,
            DesiredState::Running,
            NodeCommandKind::LiveDiskSnapshot {
                checkpoint_id,
                metadata,
            },
        )
    }

    /// Requests resumption of a paused runtime.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is not assigned, the revision is
    /// stale, or the idempotency key conflicts.
    pub fn resume(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
    ) -> Result<OperationRef, ControlError> {
        self.request_node_command(
            key,
            expected_revision,
            idempotency_key,
            OperationKind::Resume,
            DesiredState::Running,
            NodeCommandKind::Resume,
        )
    }

    /// Requests destruction of a runtime and release of its node resources.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is not assigned, the revision is
    /// stale, or the idempotency key conflicts.
    pub fn destroy(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
    ) -> Result<OperationRef, ControlError> {
        self.request_node_command(
            key,
            expected_revision,
            idempotency_key,
            OperationKind::Destroy,
            DesiredState::Stopped,
            NodeCommandKind::Destroy,
        )
    }

    /// Applies a node observation, rejecting old assignments before touching state.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is unknown, the fence is stale, or
    /// metadata cannot be committed.
    pub fn apply_node_event(
        &mut self,
        key: &SandboxKey,
        event: NodeEvent,
    ) -> Result<SandboxRecord, ControlError> {
        self.apply_node_event_at(key, event, unix_now_ms())
    }

    /// Deterministic timestamp variant of [`Self::apply_node_event`].
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is unknown, the fence is stale, or
    /// metadata cannot be committed.
    #[allow(clippy::too_many_lines)]
    pub fn apply_node_event_at(
        &mut self,
        key: &SandboxKey,
        event: NodeEvent,
        at_unix_ms: u64,
    ) -> Result<SandboxRecord, ControlError> {
        if let Some(record) = self
            .store
            .try_apply_node_event_at(key, &event, at_unix_ms)?
        {
            return Ok(record);
        }
        self.mutate(|state| {
            let NodeEvent {
                operation_id,
                sandbox: event_sandbox,
                generation,
                fence_token,
                observed,
                checkpoint,
                error,
                ..
            } = event;
            if event_sandbox != key.sandbox.as_str() {
                return Err(ControlError::InvalidNodeState(
                    "node event sandbox does not match the target".into(),
                ));
            }
            let operation_index = state
                .operations
                .iter()
                .position(|operation| operation.id == operation_id)
                .ok_or_else(|| {
                    ControlError::InvalidNodeState(
                        "node event references an unknown operation".into(),
                    )
                })?;
            let operation = &state.operations[operation_index];
            if operation.tenant != key.tenant || operation.sandbox != key.sandbox.as_str() {
                return Err(ControlError::InvalidNodeState(
                    "node event operation does not belong to the target".into(),
                ));
            }
            let sandbox_index = state
                .sandboxes
                .iter()
                .position(|sandbox| {
                    sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str()
                })
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            let sandbox = &state.sandboxes[sandbox_index];
            if mabox_core::fsm::sandbox::validate_node_event_fences(
                mabox_core::fsm::FenceStamp::new(sandbox.runtime_generation, sandbox.fence_token),
                mabox_core::fsm::FenceStamp::new(operation.generation, operation.fence_token),
                mabox_core::fsm::FenceStamp::new(generation, fence_token),
            )
            .is_err()
            {
                return Err(ControlError::StaleFence {
                    expected_generation: sandbox.runtime_generation,
                    expected_fence: sandbox.fence_token,
                });
            }
            if mabox_core::fsm::sandbox::validate_exec_completion(matches!(
                operation.phase,
                OperationPhase::Succeeded | OperationPhase::Failed
            ))
            .is_err()
            {
                return sandbox.to_public();
            }
            let prev_observed = sandbox.observed;
            let is_wake = matches!(
                operation.kind,
                OperationKind::Resume | OperationKind::Restore
            );
            let is_live_disk_snapshot = operation.kind == OperationKind::LiveDiskSnapshot;
            let live_snapshot_metadata =
                extract_live_disk_snapshot_metadata(operation.command.as_ref());
            let effects = mabox_core::fsm::sandbox::evaluate_node_event_transition_with_op(
                prev_observed.into(),
                observed.into(),
                error.is_some(),
                is_wake,
                is_live_disk_snapshot,
            )
            .map_err(|err| map_node_event_fsm_error(err, observed))?;
            let mut updated_sandbox = sandbox.clone();
            updated_sandbox.observed = observed;
            if let Some(desired_state) = effects.revert_desired_to {
                match desired_state {
                    SandboxState::Running => updated_sandbox.desired = DesiredState::Running,
                    SandboxState::Paused => updated_sandbox.desired = DesiredState::Paused,
                    SandboxState::Stopped => updated_sandbox.desired = DesiredState::Stopped,
                    SandboxState::Creating
                    | SandboxState::Dormant
                    | SandboxState::Stopping
                    | SandboxState::Failed => {}
                }
            }
            if effects.refresh_activity {
                updated_sandbox.last_activity_unix_ms = at_unix_ms;
            }
            if checkpoint.is_some() {
                updated_sandbox.checkpoint.clone_from(&checkpoint);
            }
            if effects.record_active_checkpoint
                && let Some(cp) = &checkpoint
            {
                let pool = updated_sandbox.pool_id().to_owned();
                let node_id = updated_sandbox.assigned_node.clone();
                let snapshot_kind = if is_live_disk_snapshot {
                    CheckpointKind::DiskOnly
                } else {
                    CheckpointKind::FullMemoryAndDisk
                };
                let compat_class_id = if is_live_disk_snapshot {
                    None
                } else {
                    updated_sandbox.policy.required_compat_class.clone()
                };
                let derived_gpu_compat = if is_live_disk_snapshot {
                    None
                } else {
                    node_id
                        .as_deref()
                        .and_then(|nid| state.nodes.iter().find(|n| n.id == nid))
                        .and_then(|node| {
                            node.derive_gpu_checkpoint_compat(updated_sandbox.policy.gpu_count)
                        })
                };
                if let Some(existing) = state.checkpoints.iter_mut().find(|entry| {
                    entry.tenant == key.tenant
                        && entry.sandbox == cp.source_sandbox
                        && entry.checkpoint_id == cp.checkpoint_id
                }) {
                    existing.status = CheckpointStatus::Active;
                    existing.deleted_unix_ms = None;
                    existing.error = None;
                    existing.snapshot_kind = snapshot_kind;
                    if !live_snapshot_metadata.is_empty() {
                        existing.metadata = live_snapshot_metadata;
                    }
                    if is_live_disk_snapshot {
                        existing.compat_class_id = None;
                    }
                    if existing.node_id.is_none() {
                        existing.node_id = node_id;
                    }
                    if existing.gpu_compat.is_none() {
                        existing.gpu_compat = derived_gpu_compat;
                    }
                    if existing.attestation.is_none() && event.attestation.is_some() {
                        existing.attestation.clone_from(&event.attestation);
                    }
                } else {
                    state.checkpoints.push(CheckpointRecord {
                        tenant: key.tenant.clone(),
                        sandbox: cp.source_sandbox.clone(),
                        checkpoint_id: cp.checkpoint_id.clone(),
                        status: CheckpointStatus::Active,
                        pool,
                        node_id,
                        storage_bytes: None,
                        compat_class_id,
                        gpu_compat: derived_gpu_compat,
                        created_unix_ms: at_unix_ms,
                        deleted_unix_ms: None,
                        error: None,
                        remote_state: CheckpointRemoteState::Durable,
                        durable_unix_ms: None,
                        snapshot_kind,
                        metadata: live_snapshot_metadata,
                        attestation: event.attestation.clone(),
                    });
                }
            }
            let prev_assigned_node = updated_sandbox.assigned_node.clone();
            if effects.clear_assigned_node {
                updated_sandbox.assigned_node = None;
            }
            updated_sandbox.revision = updated_sandbox.revision.saturating_add(1);
            let vcpu_count = updated_sandbox.spec.vcpu_count;
            let memory_mib = updated_sandbox.spec.memory_mib;
            let sb_generation = updated_sandbox.runtime_generation;
            let sb_fence_token = updated_sandbox.fence_token;
            let public = updated_sandbox.to_public()?;
            state.sandboxes[sandbox_index] = updated_sandbox;
            let operation = &mut state.operations[operation_index];
            operation.phase = if error.is_some() {
                OperationPhase::Failed
            } else {
                OperationPhase::Succeeded
            };
            operation.error = error;
            operation.terminal_at_unix_ms = Some(at_unix_ms);
            if operation.node_id.is_none() {
                operation.node_id = prev_assigned_node;
            }
            let updated_op = operation.clone();
            push_operation_transitioned_audit_at(state, &updated_op, at_unix_ms);
            if effects.emit_metering_transition {
                push_metering_state_transition_audit(
                    state,
                    &updated_op.tenant,
                    &updated_op.sandbox,
                    Some(updated_op.id.clone()),
                    observed,
                    vcpu_count,
                    memory_mib,
                    sb_generation,
                    sb_fence_token,
                    at_unix_ms,
                );
            }
            Ok(public)
        })
    }

    #[allow(clippy::too_many_lines)]
    fn request_node_command(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: NodeCommandKind,
    ) -> Result<OperationRef, ControlError> {
        if let NodeCommandKind::LiveDiskSnapshot {
            checkpoint_id,
            metadata,
        } = &command_kind
        {
            validate_checkpoint_id(checkpoint_id)?;
            validate_checkpoint_metadata(metadata)?;
        }
        if let Some(op_ref) = self.store.try_request_node_command(
            key,
            expected_revision,
            &idempotency_key,
            kind,
            desired,
            &command_kind,
        )? {
            return Ok(op_ref);
        }
        self.mutate(|state| {
            if let Some(existing) = state
                .idempotency
                .iter()
                .find(|entry| entry.tenant == key.tenant && entry.key == idempotency_key.0)
            {
                let operation = state
                    .operations
                    .iter()
                    .find(|operation| operation.id == existing.operation_id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no operation".into())
                    })?;
                if operation.kind != kind {
                    return Err(ControlError::IdempotencyConflict);
                }
                let sandbox = find_sandbox(state, key)?;
                return Ok(OperationRef {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.to_public()?,
                    operation: operation.to_public()?,
                    command: operation.command.as_ref().map(|kind| NodeCommand {
                        operation_id: operation.id.clone(),
                        sandbox: sandbox.sandbox.clone(),
                        generation: operation.generation,
                        fence_token: operation.fence_token,
                        kind: kind.clone(),
                    }),
                    replayed: true,
                });
            }
            let sandbox_index = state
                .sandboxes
                .iter()
                .position(|sandbox| {
                    sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str()
                })
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            if state.sandboxes[sandbox_index].revision != expected_revision {
                return Err(ControlError::RevisionConflict {
                    expected: expected_revision,
                    actual: state.sandboxes[sandbox_index].revision,
                });
            }
            if !command_is_valid_for_state(&command_kind, state.sandboxes[sandbox_index].observed) {
                return Err(ControlError::InvalidNodeState(
                    "requested node operation is incompatible with observed sandbox state".into(),
                ));
            }
            if state.sandboxes[sandbox_index].assigned_node.is_none() {
                return Err(ControlError::InvalidNodeState(
                    "sandbox has not been assigned to a node".into(),
                ));
            }
            let sb_gen = state.sandboxes[sandbox_index].runtime_generation;
            let sb_fence = state.sandboxes[sandbox_index].fence_token;
            let mut has_in_flight_destroy = false;
            let mut has_in_flight_other_lifecycle = false;
            for op in &state.operations {
                if op.tenant == key.tenant
                    && op.sandbox == key.sandbox.as_str()
                    && op.generation == sb_gen
                    && op.fence_token == sb_fence
                    && matches!(op.phase, OperationPhase::Pending | OperationPhase::Running)
                    && is_lifecycle_command_op(op.kind)
                {
                    if op.kind == OperationKind::Destroy {
                        has_in_flight_destroy = true;
                    } else {
                        has_in_flight_other_lifecycle = true;
                    }
                }
            }
            let preemption = mabox_core::fsm::sandbox::evaluate_lifecycle_op_preemption(
                kind == OperationKind::Destroy,
                has_in_flight_destroy,
                has_in_flight_other_lifecycle,
            );
            if preemption == mabox_core::fsm::sandbox::LifecyclePreemptionDecision::RejectConflict {
                return Err(ControlError::InvalidNodeState(
                    "conflicting lifecycle operation is already in flight for sandbox".into(),
                ));
            }
            let mut updated_sandbox = state.sandboxes[sandbox_index].clone();
            if preemption
                == mabox_core::fsm::sandbox::LifecyclePreemptionDecision::PreemptAndBumpFence
            {
                for op in &mut state.operations {
                    if op.tenant == key.tenant
                        && op.sandbox == key.sandbox.as_str()
                        && op.generation == sb_gen
                        && op.fence_token == sb_fence
                        && matches!(op.phase, OperationPhase::Pending | OperationPhase::Running)
                        && is_lifecycle_command_op(op.kind)
                        && op.kind != OperationKind::Destroy
                    {
                        op.phase = OperationPhase::Failed;
                        op.error = Some("preempted by destroy".to_owned());
                    }
                }
                updated_sandbox.fence_token = updated_sandbox.fence_token.saturating_add(1);
            }
            updated_sandbox.desired = desired;
            updated_sandbox.revision = updated_sandbox.revision.saturating_add(1);
            let public_sandbox = updated_sandbox.to_public()?;
            let generation = updated_sandbox.runtime_generation;
            let fence_token = updated_sandbox.fence_token;
            let sandbox_name = updated_sandbox.sandbox.clone();
            let operation_id = state.next_operation_id();
            let operation = PersistedOperation {
                id: operation_id.clone(),
                kind,
                tenant: key.tenant.clone(),
                sandbox: sandbox_name,
                phase: OperationPhase::Running,
                generation,
                fence_token,
                command: Some(command_kind.clone()),
                error: None,
                terminal_at_unix_ms: None,
                node_id: updated_sandbox.assigned_node.clone(),
            };
            let public_operation = operation.to_public()?;
            push_operation_requested_audit(state, &operation);
            state.sandboxes[sandbox_index] = updated_sandbox;
            state.operations.push(operation);
            state.idempotency.push(PersistedIdempotency {
                tenant: key.tenant.clone(),
                key: idempotency_key.0,
                operation_id: operation_id.clone(),
            });
            Ok(OperationRef {
                operation_id: operation_id.clone(),
                sandbox: public_sandbox,
                operation: public_operation,
                command: Some(NodeCommand {
                    operation_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation,
                    fence_token,
                    kind: command_kind,
                }),
                replayed: false,
            })
        })
    }

    /// Renews a lease explicitly. Expired soft leases may be renewed before the
    /// hard deadline, while a hard-expired sandbox remains terminal.
    ///
    /// # Errors
    ///
    /// Returns an error when the revision is stale, the extension is invalid,
    /// the hard deadline has passed, or metadata cannot be committed.
    pub fn renew_lease(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> Result<SandboxRecord, ControlError> {
        if extension_ms == 0 {
            return Err(ControlError::InvalidSpec(
                "lease extension must be greater than zero".into(),
            ));
        }
        if let Some(record) =
            self.store
                .try_renew_lease(key, expected_revision, extension_ms, now_unix_ms)?
        {
            return Ok(record);
        }
        self.mutate(|state| {
            let sandbox = find_sandbox_mut(state, key)?;
            if sandbox.revision != expected_revision {
                return Err(ControlError::RevisionConflict {
                    expected: expected_revision,
                    actual: sandbox.revision,
                });
            }
            if matches!(
                sandbox.observed,
                SandboxStateWire::Stopped | SandboxStateWire::Failed
            ) {
                return Err(ControlError::InvalidNodeState(format!(
                    "cannot renew lease for terminal sandbox in state {:?}",
                    sandbox.observed
                )));
            }
            sandbox.lease.renew(extension_ms, now_unix_ms)?;
            sandbox.last_activity_unix_ms = now_unix_ms;
            sandbox.revision = sandbox.revision.saturating_add(1);
            sandbox.to_public()
        })
    }

    /// Durably updates a non-terminal sandbox's [`NetworkPolicy`] (including
    /// host-side upstream proxy configuration / sticky session key rotation).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if the network policy is invalid, the sandbox is
    /// missing or terminal, or persistence fails.
    pub fn update_sandbox_network_policy(
        &mut self,
        key: &SandboxKey,
        network: &NetworkPolicy,
        now_unix_ms: u64,
    ) -> Result<SandboxRecord, ControlError> {
        validate_network_policy(network)?;
        self.mutate(|state| {
            let sandbox = find_sandbox_mut(state, key)?;
            if matches!(
                sandbox.observed,
                SandboxStateWire::Stopped | SandboxStateWire::Failed
            ) {
                return Err(ControlError::InvalidNodeState(format!(
                    "cannot update network policy for terminal sandbox in state {:?}",
                    sandbox.observed
                )));
            }
            sandbox.policy.network = network.clone();
            sandbox.last_activity_unix_ms = now_unix_ms;
            sandbox.revision = sandbox.revision.saturating_add(1);
            sandbox.to_public()
        })
    }

    /// Creates a metadata-only child from a checkpoint. The artifact reference
    /// is shared and the child gets an independent runtime generation.
    ///
    /// # Errors
    ///
    /// Returns an error when the source has no checkpoint, the child exists, or
    /// metadata cannot be committed.
    #[allow(clippy::too_many_lines)]
    pub fn fork(
        &mut self,
        source: &SandboxKey,
        child: SandboxKey,
        idempotency_key: IdempotencyKey,
        now_unix_ms: u64,
    ) -> Result<OperationRef, ControlError> {
        self.fork_with_policy(source, child, idempotency_key, now_unix_ms, None)
    }

    /// Creates a metadata-only child from a checkpoint, optionally overriding
    /// the child's runtime [`SandboxPolicy`] so build-time network rules or
    /// parent secrets are never leaked across forks.
    ///
    /// # Errors
    ///
    /// Returns an error when the source has no checkpoint, the child exists,
    /// the policy override is invalid, or metadata cannot be committed.
    pub fn fork_with_policy(
        &mut self,
        source: &SandboxKey,
        child: SandboxKey,
        idempotency_key: IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<SandboxPolicy>,
    ) -> Result<OperationRef, ControlError> {
        self.fork_from_checkpoint(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            None,
        )
    }

    /// Creates a metadata-only child from either the source sandbox's latest
    /// checkpoint (`None`) or a specific historical `checkpoint_id` (`Some(...)`),
    /// optionally overriding the child's runtime [`SandboxPolicy`].
    ///
    /// # Errors
    ///
    /// Returns an error when the requested checkpoint does not exist or is being
    /// deleted, the child exists, the policy override is invalid, or metadata
    /// cannot be committed.
    #[allow(clippy::too_many_lines)]
    pub fn fork_from_checkpoint(
        &mut self,
        source: &SandboxKey,
        child: SandboxKey,
        idempotency_key: IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<SandboxPolicy>,
        checkpoint_id: Option<&str>,
    ) -> Result<OperationRef, ControlError> {
        self.fork_from_checkpoint_with_options(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            checkpoint_id,
            &RestoreOptions::default(),
        )
    }

    /// Forks a new sandbox from `source`'s latest or historical checkpoint with
    /// optional [`RestoreOptions`] (`restore_mode` and VM shape resize).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing source/checkpoint, invalid options,
    /// or idempotency conflicts.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub fn fork_from_checkpoint_with_options(
        &mut self,
        source: &SandboxKey,
        child: SandboxKey,
        idempotency_key: IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<SandboxPolicy>,
        checkpoint_id: Option<&str>,
        options: &RestoreOptions,
    ) -> Result<OperationRef, ControlError> {
        if let Some(cp_id) = checkpoint_id {
            validate_checkpoint_id(cp_id)?;
        }
        let normalized_override = match policy_override {
            Some(mut policy) => {
                policy.validate()?;
                policy.ensure_secret_placeholders();
                Some(policy)
            }
            None => None,
        };
        if normalized_override.is_none()
            && checkpoint_id.is_none()
            && options.is_empty()
            && let Some(op_ref) =
                self.store
                    .try_fork(source, &child, &idempotency_key, now_unix_ms)?
        {
            return Ok(op_ref);
        }
        self.mutate(|state| {
            if let Some(existing) = state
                .idempotency
                .iter()
                .find(|entry| entry.tenant == child.tenant && entry.key == idempotency_key.0)
            {
                let operation = state
                    .operations
                    .iter()
                    .find(|operation| operation.id == existing.operation_id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState(
                            "fork idempotency record has no operation".into(),
                        )
                    })?;
                let sandbox = state
                    .sandboxes
                    .iter()
                    .find(|sandbox| {
                        sandbox.tenant == child.tenant && sandbox.sandbox == child.sandbox.as_str()
                    })
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState(
                            "fork idempotency record has no sandbox".into(),
                        )
                    })?;
                return Ok(OperationRef {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.to_public()?,
                    operation: operation.to_public()?,
                    command: operation.command.as_ref().map(|kind| NodeCommand {
                        operation_id: operation.id.clone(),
                        sandbox: sandbox.sandbox.clone(),
                        generation: operation.generation,
                        fence_token: operation.fence_token,
                        kind: kind.clone(),
                    }),
                    replayed: true,
                });
            }
            if state.sandboxes.iter().any(|entry| {
                entry.tenant == child.tenant && entry.sandbox == child.sandbox.as_str()
            }) {
                return Err(ControlError::AlreadyExists(child.clone()));
            }
            // Forked runtimes use the child sandbox identifier for local
            // writable layers, pins, and remote checkpoint namespaces. Do
            // not allow a cross-tenant child to alias an existing namespace.
            if state
                .sandboxes
                .iter()
                .any(|entry| entry.sandbox == child.sandbox.as_str())
            {
                return Err(ControlError::AlreadyExists(child.clone()));
            }
            if source.tenant != child.tenant {
                return Err(ControlError::InvalidNodeState(format!(
                    "cross-tenant fork is forbidden: source tenant {:?} != child tenant {:?}",
                    source.tenant, child.tenant
                )));
            }
            let source_record = find_sandbox(state, source)?.clone();
            let is_dormant_fork =
                source_record.observed == SandboxStateWire::Dormant && checkpoint_id.is_none();
            let (checkpoint, snapshot_kind) = if is_dormant_fork {
                (None, CheckpointKind::DiskOnly)
            } else {
                let cp = resolve_sandbox_checkpoint_in_state(
                    state,
                    &source.tenant,
                    source.sandbox.as_str(),
                    source_record.checkpoint.as_ref(),
                    checkpoint_id,
                )?;
                let kind = state
                    .checkpoints
                    .iter()
                    .find(|rec| {
                        rec.tenant == source.tenant
                            && rec.sandbox == cp.source_sandbox
                            && rec.checkpoint_id == cp.checkpoint_id
                    })
                    .map_or(CheckpointKind::FullMemoryAndDisk, |rec| rec.snapshot_kind);
                (Some(cp), kind)
            };
            let source_fence = source_record.fence_token;
            let source_assigned_node = source_record.assigned_node.clone();
            let mut child_record = source_record;
            child.tenant.clone_into(&mut child_record.tenant);
            child.sandbox.as_str().clone_into(&mut child_record.sandbox);
            child_record.observed = SandboxStateWire::Creating;
            child_record.desired = DesiredState::Running;
            child_record.runtime_generation = child_record.runtime_generation.saturating_add(1);
            child_record.fence_token = 0;
            child_record.assigned_node = None;
            child_record.pending_assignment = false;
            child_record.restore_outcome = None;
            child_record.revision = 1;
            child_record.checkpoint = checkpoint;
            if let Some(mut override_policy) = normalized_override.clone() {
                // Keep pool affinity consistent with the checkpoint's object store pool.
                if override_policy.pool.trim().is_empty()
                    || is_default_pool_id(&override_policy.pool)
                {
                    override_policy.pool.clone_from(&child_record.policy.pool);
                }
                child_record.policy = override_policy;
            }
            if is_dormant_fork {
                child_record.policy.lazy_compute = true;
            }
            child_record.policy.prepare_for_fork(
                child.sandbox.as_str(),
                child_record.runtime_generation,
                normalized_override.is_some(),
            );
            if is_dormant_fork {
                child_record.policy.labels.insert(
                    DORMANT_FORK_SOURCE_LABEL.to_owned(),
                    source.sandbox.as_str().to_owned(),
                );
                child_record.policy.labels.insert(
                    DORMANT_FORK_SOURCE_FENCE_LABEL.to_owned(),
                    source_fence.to_string(),
                );
                if let Some(node_id) = source_assigned_node {
                    child_record
                        .policy
                        .labels
                        .insert(DORMANT_FORK_SOURCE_NODE_LABEL.to_owned(), node_id);
                }
            }
            options.validate_and_apply_for_snapshot_kind(
                &mut child_record.spec,
                &mut child_record.policy,
                snapshot_kind,
            )?;
            if let Some(net_id) = child_record.policy.network.private_network_id.as_deref()
                && !state
                    .private_networks
                    .iter()
                    .any(|n| n.tenant == child.tenant && n.network_id == net_id)
            {
                return Err(ControlError::PrivateNetworkNotFound {
                    tenant: child.tenant.clone(),
                    network_id: net_id.to_owned(),
                });
            }
            child_record.lease = LeaseRecord::from_spec(&child_record.spec.to_spec()?, now_unix_ms);
            child_record.last_activity_unix_ms = now_unix_ms;
            let public_sandbox = child_record.to_public()?;
            let operation_id = state.next_operation_id();
            let operation = PersistedOperation {
                id: operation_id.clone(),
                kind: OperationKind::Fork,
                tenant: child.tenant.clone(),
                sandbox: child.sandbox.as_str().to_owned(),
                // Fork is a metadata operation. The child runtime restore is
                // a separate assignment operation, so the fork itself is
                // complete once the durable child reference is committed.
                phase: OperationPhase::Succeeded,
                generation: child_record.runtime_generation,
                fence_token: 0,
                command: None,
                error: None,
                terminal_at_unix_ms: Some(now_unix_ms),
                node_id: None,
            };
            let public_operation = operation.to_public()?;
            push_operation_requested_audit(state, &operation);
            state.sandboxes.push(child_record);
            state.operations.push(operation);
            state.idempotency.push(PersistedIdempotency {
                tenant: child.tenant,
                key: idempotency_key.0,
                operation_id: operation_id.clone(),
            });
            Ok(OperationRef {
                operation_id,
                sandbox: public_sandbox,
                operation: public_operation,
                command: None,
                replayed: false,
            })
        })
    }

    /// Upserts a durable [`TemplateRecord`] into control state.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when template id or spec is invalid,
    /// or [`ControlError::Store`] on persistence failure.
    pub fn upsert_template(
        &mut self,
        record: &TemplateRecord,
    ) -> Result<TemplateRecord, ControlError> {
        validate_template_id(&record.template_id)?;
        if let Some(alias) = &record.alias {
            validate_template_id(alias)?;
        }
        record.spec.validate()?;
        self.mutate(|state| {
            let mut normalized = record.clone();
            let require_ready = normalized.status == TemplateStatus::Pending;
            if let Some(parent) = resolve_and_validate_incremental_parent(
                &normalized,
                &state.templates,
                require_ready,
            )? {
                let parent_cloned = parent.clone();
                normalize_template_record_with_parent(&mut normalized, &parent_cloned);
            }
            if let Some(existing) = state
                .templates
                .iter_mut()
                .find(|t| t.tenant == normalized.tenant && t.template_id == normalized.template_id)
            {
                *existing = normalized.clone();
            } else {
                state.templates.push(normalized.clone());
            }
            Ok(normalized)
        })
    }

    /// Looks up a template by `(tenant, template_id_or_alias)`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] if control state cannot be loaded.
    pub fn get_template(
        &self,
        tenant: &str,
        id_or_alias: &str,
    ) -> Result<Option<TemplateRecord>, ControlError> {
        let state = self.store.load()?;
        Ok(state.templates.into_iter().find(|t| {
            t.tenant == tenant
                && (t.template_id == id_or_alias || t.alias.as_deref() == Some(id_or_alias))
        }))
    }

    /// Lists all templates, optionally filtered by tenant.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] if control state cannot be loaded.
    pub fn list_templates(
        &self,
        tenant: Option<&str>,
    ) -> Result<Vec<TemplateRecord>, ControlError> {
        let state = self.store.load()?;
        Ok(state
            .templates
            .into_iter()
            .filter(|t| tenant.is_none_or(|want| t.tenant == want))
            .collect())
    }

    /// Deletes a template by `(tenant, template_id_or_alias)` and returns the
    /// removed record if it existed.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] if control state cannot be committed.
    pub fn delete_template(
        &mut self,
        tenant: &str,
        id_or_alias: &str,
    ) -> Result<Option<TemplateRecord>, ControlError> {
        self.mutate(|state| {
            let pos = state.templates.iter().position(|t| {
                t.tenant == tenant
                    && (t.template_id == id_or_alias || t.alias.as_deref() == Some(id_or_alias))
            });
            let Some(idx) = pos else {
                return Ok(None);
            };
            let target_id = state.templates[idx].template_id.clone();
            check_template_delete_safety(tenant, &target_id, &state.templates)?;
            Ok(Some(state.templates.remove(idx)))
        })
    }

    /// Allocates a two-phase [`TemplateBuildRecord`] (in `Waiting` or immediately
    /// `Queued` when `input.auto_start == true`) without touching any live `Ready`
    /// template artifacts (`INV-S23`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`], [`ControlError::InvalidNodeState`],
    /// or [`ControlError::Store`].
    pub fn create_template_build(
        &mut self,
        input: &CreateTemplateBuildInput,
        now_unix_ms: u64,
    ) -> Result<(TemplateRecord, TemplateBuildRecord), ControlError> {
        self.mutate(|state| {
            let existing = state
                .templates
                .iter()
                .find(|t| t.tenant == input.tenant && t.template_id == input.template_id)
                .cloned();
            let (updated, build) = allocate_template_build_on_record(
                existing.as_ref(),
                input,
                &state.templates,
                now_unix_ms,
            )?;
            if let Some(slot) = state
                .templates
                .iter_mut()
                .find(|t| t.tenant == updated.tenant && t.template_id == updated.template_id)
            {
                *slot = updated.clone();
            } else {
                state.templates.push(updated.clone());
            }
            Ok((updated, build))
        })
    }

    /// Starts (enqueues) a Phase 1 `Waiting`/`Uploading` template build, acquiring
    /// parent/step-cache GC pins (`INV-S23`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`], [`ControlError::InvalidNodeState`],
    /// or [`ControlError::Store`].
    pub fn start_template_build(
        &mut self,
        tenant: &str,
        template_id: &str,
        build_id: &str,
        now_unix_ms: u64,
    ) -> Result<(TemplateRecord, TemplateBuildRecord), ControlError> {
        self.mutate(|state| {
            let snapshot_templates = state.templates.clone();
            let tmpl = state
                .templates
                .iter_mut()
                .find(|t| {
                    t.tenant == tenant
                        && (t.template_id == template_id || t.alias.as_deref() == Some(template_id))
                })
                .ok_or_else(|| {
                    ControlError::InvalidSpec(format!("template {tenant}/{template_id} not found"))
                })?;
            let started =
                start_template_build_on_record(tmpl, build_id, &snapshot_templates, now_unix_ms)?;
            Ok((tmpl.clone(), started))
        })
    }

    /// Explicitly cancels a two-phase template build prior to `Publishing`
    /// (`INV-S23`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when missing, [`ControlError::InvalidNodeState`]
    /// when `Publishing`/terminal (HTTP `409 Conflict`), or [`ControlError::Store`].
    pub fn cancel_template_build(
        &mut self,
        tenant: &str,
        template_id: &str,
        build_id: &str,
        reason: Option<&str>,
        now_unix_ms: u64,
    ) -> Result<(TemplateRecord, TemplateBuildRecord), ControlError> {
        self.mutate(|state| {
            let tmpl = state
                .templates
                .iter_mut()
                .find(|t| {
                    t.tenant == tenant
                        && (t.template_id == template_id || t.alias.as_deref() == Some(template_id))
                })
                .ok_or_else(|| {
                    ControlError::InvalidSpec(format!("template {tenant}/{template_id} not found"))
                })?;
            let cancelled = cancel_template_build_on_record(tmpl, build_id, reason, now_unix_ms)?;
            Ok((tmpl.clone(), cancelled))
        })
    }

    /// Reaps expired `Waiting`/`Uploading` orphan allocations and expired-lease
    /// `Building` jobs across all templates (`INV-L10`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] if control state cannot be committed.
    pub fn reap_expired_template_builds(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<Vec<TemplateBuildRecord>, ControlError> {
        self.mutate(|state| {
            let mut reaped = Vec::new();
            for tmpl in &mut state.templates {
                reaped.extend(reap_expired_template_builds_on_record(tmpl, now_unix_ms));
            }
            Ok(reaped)
        })
    }

    /// Atomically claims up to `max_claims` `Pending`/`Queued` template builds
    /// belonging to `pool` for `node_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] if control state cannot be committed.
    pub fn claim_pending_template_builds(
        &mut self,
        node_id: &str,
        pool: &str,
        max_claims: usize,
        now_unix_ms: u64,
    ) -> Result<Vec<NodeTemplateBuildDispatch>, ControlError> {
        self.mutate(|state| {
            let mut claimed_raw = Vec::new();
            for tmpl in &mut state.templates {
                while claimed_raw.len() < max_claims {
                    if let Some(dispatch) = claim_queued_template_build_on_record(
                        tmpl,
                        node_id,
                        pool,
                        now_unix_ms,
                        DEFAULT_BUILD_WORKER_LEASE_MS,
                    ) {
                        claimed_raw.push(dispatch);
                    } else {
                        break;
                    }
                }
                if claimed_raw.len() >= max_claims {
                    break;
                }
            }
            let mut claimed = Vec::with_capacity(claimed_raw.len());
            for raw in claimed_raw {
                let parent = raw.base_template_id.as_deref().and_then(|parent_id| {
                    state
                        .templates
                        .iter()
                        .find(|t| {
                            t.tenant == raw.tenant
                                && (t.template_id == parent_id
                                    || t.alias.as_deref() == Some(parent_id))
                        })
                        .map(ResolvedParentTemplate::from_record)
                });
                claimed.push(NodeTemplateBuildDispatch {
                    tenant: raw.tenant,
                    template_id: raw.template_id,
                    version: raw.version,
                    build_id: raw.build_id,
                    build_epoch: raw.build_epoch,
                    spec: raw.spec,
                    parent,
                });
            }
            Ok(claimed)
        })
    }

    /// Applies a worker [`TemplateBuildEvent`] onto the matching durable template.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when the template does not exist,
    /// or [`ControlError::Store`] on persistence failure.
    pub fn apply_template_build_event(
        &mut self,
        event: &TemplateBuildEvent,
    ) -> Result<TemplateRecord, ControlError> {
        self.mutate(|state| {
            let tmpl = state
                .templates
                .iter_mut()
                .find(|t| t.tenant == event.tenant && t.template_id == event.template_id)
                .ok_or_else(|| {
                    ControlError::InvalidSpec(format!(
                        "template {}/{} not found",
                        event.tenant, event.template_id
                    ))
                })?;
            apply_template_build_event(tmpl, event);
            Ok(tmpl.clone())
        })
    }

    /// Upserts a durable [`CheckpointRecord`] into control state.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when `checkpoint_id` is invalid,
    /// or [`ControlError::Store`] on persistence failure.
    pub fn upsert_checkpoint(
        &mut self,
        record: &CheckpointRecord,
    ) -> Result<CheckpointRecord, ControlError> {
        validate_checkpoint_id(&record.checkpoint_id)?;
        self.mutate(|state| {
            if let Some(existing) = state.checkpoints.iter_mut().find(|cp| {
                cp.tenant == record.tenant
                    && cp.sandbox == record.sandbox
                    && cp.checkpoint_id == record.checkpoint_id
            }) {
                let created = existing.created_unix_ms.min(record.created_unix_ms);
                *existing = record.clone();
                existing.created_unix_ms = created;
                Ok(existing.clone())
            } else {
                state.checkpoints.push(record.clone());
                Ok(record.clone())
            }
        })
    }

    /// Lists tracked checkpoints filtered by optional `tenant` and `sandbox`,
    /// ordered newest-first.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] if control state cannot be loaded.
    pub fn list_checkpoints(
        &self,
        tenant: Option<&str>,
        sandbox: Option<&str>,
    ) -> Result<Vec<CheckpointRecord>, ControlError> {
        let state = self.store.load()?;
        let mut out: Vec<CheckpointRecord> = state
            .checkpoints
            .into_iter()
            .filter(|cp| {
                tenant.is_none_or(|t| cp.tenant == t) && sandbox.is_none_or(|s| cp.sandbox == s)
            })
            .collect();
        out.sort_by(|a, b| {
            b.created_unix_ms
                .cmp(&a.created_unix_ms)
                .then_with(|| a.checkpoint_id.cmp(&b.checkpoint_id))
        });
        Ok(out)
    }

    /// Fetches one tracked checkpoint by `(tenant, sandbox, checkpoint_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] if control state cannot be loaded.
    pub fn get_checkpoint(
        &self,
        tenant: &str,
        sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<Option<CheckpointRecord>, ControlError> {
        let state = self.store.load()?;
        Ok(state.checkpoints.into_iter().find(|cp| {
            cp.tenant == tenant && cp.sandbox == sandbox && cp.checkpoint_id == checkpoint_id
        }))
    }

    /// Marks a checkpoint `Deleting` after verifying fail-closed pin safety
    /// (rejects if pinned by any active template, non-`Stopped` sandbox, or
    /// in-flight `Restore` operation).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`], [`ControlError::MissingCheckpoint`],
    /// [`ControlError::InvalidNodeState`] (pinned), or [`ControlError::Store`].
    pub fn request_delete_checkpoint(
        &mut self,
        tenant: &str,
        sandbox: &str,
        checkpoint_id: &str,
        now_unix_ms: u64,
    ) -> Result<CheckpointRecord, ControlError> {
        validate_checkpoint_id(checkpoint_id)?;
        self.mutate(|state| {
            check_checkpoint_delete_safety_for_tenant(state, tenant, sandbox, checkpoint_id)?;
            let cp = state
                .checkpoints
                .iter_mut()
                .find(|entry| {
                    entry.tenant == tenant
                        && entry.sandbox == sandbox
                        && entry.checkpoint_id == checkpoint_id
                })
                .ok_or_else(|| {
                    SandboxId::new(sandbox.to_owned())
                        .ok()
                        .and_then(|sb_id| SandboxKey::new(tenant, sb_id).ok())
                        .map_or_else(
                            || {
                                ControlError::InvalidSpec(format!(
                                    "checkpoint {tenant}/{sandbox}/{checkpoint_id} not found"
                                ))
                            },
                            ControlError::MissingCheckpoint,
                        )
                })?;
            cp.status = CheckpointStatus::Deleting;
            cp.deleted_unix_ms = Some(now_unix_ms);
            cp.error = None;
            Ok(cp.clone())
        })
    }

    /// Returns up to `max_items` checkpoints in `Deleting` status belonging to
    /// `pool` so a worker node can remove their manifests and trigger GC.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] if control state cannot be loaded.
    pub fn pending_checkpoint_deletes(
        &self,
        pool: &str,
        max_items: usize,
    ) -> Result<Vec<NodeCheckpointDeleteDispatch>, ControlError> {
        let target_pool = normalize_pool_id(pool);
        let state = self.store.load()?;
        Ok(state
            .checkpoints
            .into_iter()
            .filter(|cp| {
                cp.status == CheckpointStatus::Deleting
                    && normalize_pool_id(&cp.pool) == target_pool
            })
            .take(max_items)
            .map(|cp| {
                let (target_node_id, local_only) = match cp.remote_state {
                    CheckpointRemoteState::LocalOnly { owner_node_id } => {
                        (Some(owner_node_id), true)
                    }
                    _ => (None, false),
                };
                NodeCheckpointDeleteDispatch {
                    tenant: cp.tenant,
                    source_sandbox: cp.sandbox,
                    checkpoint_id: cp.checkpoint_id,
                    pool: cp.pool,
                    target_node_id,
                    local_only,
                }
            })
            .collect())
    }

    /// Commits a worker [`CheckpointDeleteEvent`]: removes the `Deleting` record
    /// when `event.deleted` is true (plus writes an audit event), or records the
    /// worker error when deletion failed.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] on persistence failure.
    pub fn apply_checkpoint_delete_event(
        &mut self,
        event: &CheckpointDeleteEvent,
    ) -> Result<Option<CheckpointRecord>, ControlError> {
        self.mutate(|state| {
            let Some(pos) = state.checkpoints.iter().position(|cp| {
                cp.tenant == event.tenant
                    && cp.sandbox == event.source_sandbox
                    && cp.checkpoint_id == event.checkpoint_id
            }) else {
                return Ok(None);
            };
            match mabox_core::fsm::checkpoint::evaluate_checkpoint_delete_event(
                state.checkpoints[pos].status.as_fsm_status(),
                event.deleted,
            ) {
                Ok(mabox_core::fsm::checkpoint::CheckpointDeleteOutcome::FinalizeDeleted) => {
                    let mut removed = state.checkpoints.remove(pos);
                    removed.deleted_unix_ms = Some(event.at_unix_ms);
                    removed.error = None;
                    state.next_sequence = state.next_sequence.saturating_add(1);
                    state.audit_events.push(AuditEvent {
                        event_id: format!("audit-{}", state.next_sequence),
                        at_unix_ms: event.at_unix_ms,
                        tenant: event.tenant.clone(),
                        sandbox: event.source_sandbox.clone(),
                        action: "checkpoint.deleted".to_owned(),
                        actor: event.node_id.clone(),
                        operation_id: None,
                        details: json!({
                            "checkpoint_id": event.checkpoint_id,
                            "gc_deleted_blobs": event.gc_deleted_blobs,
                        }),
                    });
                    Ok(Some(removed))
                }
                Ok(mabox_core::fsm::checkpoint::CheckpointDeleteOutcome::KeepDeletingWithError) => {
                    let cp = &mut state.checkpoints[pos];
                    cp.error.clone_from(&event.error);
                    Ok(Some(cp.clone()))
                }
                Err(_) => Err(ControlError::InvalidNodeState(format!(
                    "cannot finalize delete for checkpoint {}/{}/{} in status {:?}",
                    event.tenant,
                    event.source_sandbox,
                    event.checkpoint_id,
                    state.checkpoints[pos].status
                ))),
            }
        })
    }

    /// Updates (or records) the [`CheckpointRemoteState`] of a checkpoint
    /// (`Uploading` -> `Durable` or `Failed`), preventing out-of-order
    /// `Uploading` reports from regressing a confirmed `Durable` checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] on persistence failure.
    #[allow(clippy::too_many_lines)]
    pub fn apply_checkpoint_durability_event(
        &mut self,
        event: &CheckpointDurabilityEvent,
    ) -> Result<Option<CheckpointRecord>, ControlError> {
        self.mutate(|state| {
            let pos = state.checkpoints.iter().position(|cp| {
                (event.tenant.is_empty() || cp.tenant == event.tenant)
                    && cp.sandbox == event.source_sandbox
                    && cp.checkpoint_id == event.checkpoint_id
            });
            let updated = if let Some(idx) = pos {
                let cp = &mut state.checkpoints[idx];
                match mabox_core::fsm::checkpoint::evaluate_checkpoint_durability_transition(
                    cp.status.as_fsm_status(),
                    cp.durable_unix_ms.is_some(),
                    event.remote_state.as_fsm_kind(),
                ) {
                    Err(mabox_core::fsm::checkpoint::CheckpointFsmError::DeletingBlocksDurabilityUpdate) => {
                        return Err(ControlError::InvalidNodeState(format!(
                            "cannot update durability for deleting checkpoint {}/{}/{}",
                            cp.tenant, cp.sandbox, cp.checkpoint_id
                        )));
                    }
                    Err(_) => {
                        return Err(ControlError::InvalidNodeState(format!(
                            "invalid durability transition for checkpoint {}/{}/{}",
                            cp.tenant, cp.sandbox, cp.checkpoint_id
                        )));
                    }
                    Ok(mabox_core::fsm::checkpoint::DurabilityTransition::IgnoreMonotonicRegression) => {
                        return Ok(Some(cp.clone()));
                    }
                    Ok(mabox_core::fsm::checkpoint::DurabilityTransition::Apply) => {}
                }
                cp.remote_state = event.remote_state.clone();
                match &event.remote_state {
                    CheckpointRemoteState::Durable => {
                        cp.durable_unix_ms = Some(event.at_unix_ms);
                        cp.error = None;
                    }
                    CheckpointRemoteState::Failed { reason } => {
                        cp.error = Some(reason.clone());
                    }
                    CheckpointRemoteState::Uploading { owner_node_id }
                    | CheckpointRemoteState::LocalOnly { owner_node_id } => {
                        if cp.node_id.is_none() {
                            cp.node_id = Some(owner_node_id.clone());
                        }
                    }
                }
                cp.clone()
            } else if event.tenant.is_empty() {
                // Crash-recovery WAL replay without a cached tenant only updates
                // existing checkpoint records; never fabricate a blank-tenant entry.
                return Ok(None);
            } else {
                // Never resurrect an already-deleted or unknown checkpoint; only allow
                // creating a record during the narrow race where a fast background upload
                // completes before an in-flight Pause/Snapshot/LiveDiskSnapshot event arrives.
                let inflight_snapshot = state.operations.iter().find(|op| {
                    op.tenant == event.tenant
                        && op.sandbox == event.source_sandbox
                        && matches!(op.phase, OperationPhase::Pending | OperationPhase::Running)
                        && matches!(
                            op.kind,
                            OperationKind::Pause
                                | OperationKind::Snapshot
                                | OperationKind::LiveDiskSnapshot
                        )
                });
                let already_deleted = state.audit_events.iter().any(|audit| {
                    audit.tenant == event.tenant
                        && audit.sandbox == event.source_sandbox
                        && audit.action == "checkpoint.deleted"
                        && audit
                            .details
                            .get("checkpoint_id")
                            .and_then(serde_json::Value::as_str)
                            == Some(event.checkpoint_id.as_str())
                });
                let Some(inflight_op) = inflight_snapshot else {
                    return Ok(None);
                };
                if already_deleted {
                    return Ok(None);
                }
                let snapshot_kind = if inflight_op.kind == OperationKind::LiveDiskSnapshot {
                    CheckpointKind::DiskOnly
                } else {
                    CheckpointKind::FullMemoryAndDisk
                };
                let metadata = extract_live_disk_snapshot_metadata(inflight_op.command.as_ref());
                let pool = state
                    .sandboxes
                    .iter()
                    .find(|sb| sb.tenant == event.tenant && sb.sandbox == event.source_sandbox)
                    .map_or_else(default_pool_id, |sb| sb.pool_id().to_owned());
                let rec = CheckpointRecord {
                    tenant: event.tenant.clone(),
                    sandbox: event.source_sandbox.clone(),
                    checkpoint_id: event.checkpoint_id.clone(),
                    status: CheckpointStatus::Active,
                    pool,
                    node_id: Some(event.node_id.clone()),
                    storage_bytes: None,
                    compat_class_id: None,
                    gpu_compat: None,
                    created_unix_ms: event.at_unix_ms,
                    deleted_unix_ms: None,
                    error: match &event.remote_state {
                        CheckpointRemoteState::Failed { reason } => Some(reason.clone()),
                        _ => None,
                    },
                    durable_unix_ms: event.remote_state.is_durable().then_some(event.at_unix_ms),
                    remote_state: event.remote_state.clone(),
                    snapshot_kind,
                    metadata,
                    attestation: None,
                };
                state.checkpoints.push(rec.clone());
                rec
            };

            if !matches!(event.remote_state, CheckpointRemoteState::Uploading { .. }) {
                state.next_sequence = state.next_sequence.saturating_add(1);
                let action = match &event.remote_state {
                    CheckpointRemoteState::Durable => "checkpoint.durable",
                    CheckpointRemoteState::LocalOnly { .. } => "checkpoint.local_only",
                    CheckpointRemoteState::Failed { .. } => "checkpoint.upload_failed",
                    CheckpointRemoteState::Uploading { .. } => unreachable!(),
                };
                state.audit_events.push(AuditEvent {
                    event_id: format!("audit-{}", state.next_sequence),
                    at_unix_ms: event.at_unix_ms,
                    tenant: updated.tenant.clone(),
                    sandbox: event.source_sandbox.clone(),
                    action: action.to_owned(),
                    actor: event.node_id.clone(),
                    operation_id: None,
                    details: json!({
                        "checkpoint_id": event.checkpoint_id,
                        "remote_state": event.remote_state,
                    }),
                });
            }
            Ok(Some(updated))
        })
    }

    /// Creates a new scoped API key record (hash-only) and appends an audit event.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation failure, duplicate `key_id`, or store error.
    pub fn create_api_key(&mut self, record: ApiKeyRecord) -> Result<ApiKeyRecord, ControlError> {
        validate_api_key_record(&record)?;
        self.mutate(|state| {
            if state.api_keys.iter().any(|k| k.key_id == record.key_id) {
                return Err(ControlError::InvalidNodeState(format!(
                    "api key {} already exists",
                    record.key_id
                )));
            }
            state.next_sequence = state.next_sequence.saturating_add(1);
            state.audit_events.push(AuditEvent {
                event_id: format!("audit-{}", state.next_sequence),
                at_unix_ms: record.created_unix_ms,
                tenant: record.tenant.clone(),
                sandbox: record.key_id.clone(),
                action: "api_key.created".to_owned(),
                actor: "control-plane".to_owned(),
                operation_id: None,
                details: json!({
                    "key_id": record.key_id,
                    "role": record.role.as_str(),
                    "tenant": record.tenant,
                }),
            });
            state.api_keys.push(record.clone());
            Ok(record)
        })
    }

    /// Looks up one persisted API key record by `key_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] if loading state fails.
    pub fn get_api_key(&self, key_id: &str) -> Result<Option<ApiKeyRecord>, ControlError> {
        let state = self.store.load()?;
        Ok(state.api_keys.into_iter().find(|k| k.key_id == key_id))
    }

    /// Lists persisted API keys, optionally filtered by `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] if loading state fails.
    pub fn list_api_keys(&self, tenant: Option<&str>) -> Result<Vec<ApiKeyRecord>, ControlError> {
        let state = self.store.load()?;
        let mut list: Vec<ApiKeyRecord> = state
            .api_keys
            .into_iter()
            .filter(|k| tenant.is_none_or(|t| k.tenant == t))
            .collect();
        list.sort_by(|a, b| {
            b.created_unix_ms
                .cmp(&a.created_unix_ms)
                .then_with(|| a.key_id.cmp(&b.key_id))
        });
        Ok(list)
    }

    /// Revokes and removes a persisted API key by `key_id` and appends an audit event.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation or store error.
    pub fn revoke_api_key(
        &mut self,
        key_id: &str,
        now_unix_ms: u64,
    ) -> Result<Option<ApiKeyRecord>, ControlError> {
        validate_api_key_id(key_id)?;
        self.mutate(|state| {
            let Some(pos) = state.api_keys.iter().position(|k| k.key_id == key_id) else {
                return Ok(None);
            };
            let mut removed = state.api_keys.remove(pos);
            removed.revoked = true;
            state.next_sequence = state.next_sequence.saturating_add(1);
            state.audit_events.push(AuditEvent {
                event_id: format!("audit-{}", state.next_sequence),
                at_unix_ms: now_unix_ms,
                tenant: removed.tenant.clone(),
                sandbox: removed.key_id.clone(),
                action: "api_key.revoked".to_owned(),
                actor: "control-plane".to_owned(),
                operation_id: None,
                details: json!({
                    "key_id": removed.key_id,
                    "role": removed.role.as_str(),
                    "tenant": removed.tenant,
                }),
            });
            Ok(Some(removed))
        })
    }

    /// Returns a public sandbox record after a restart or a remote read.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is unknown or metadata cannot be read.
    pub fn get(&self, key: &SandboxKey) -> Result<SandboxRecord, ControlError> {
        self.store
            .get_sandbox(key)?
            .ok_or_else(|| ControlError::NotFound(key.clone()))?
            .to_public()
    }

    /// Returns running sandboxes whose idle policy has reached its pause
    /// deadline. A controller turns these records into normal pause operations
    /// so the lifecycle remains fenced and auditable.
    ///
    /// # Errors
    ///
    /// Returns a store or serialization error when metadata cannot be read.
    pub fn autopause_due(&self, now_unix_ms: u64) -> Result<Vec<SandboxRecord>, ControlError> {
        self.store
            .autopause_due(now_unix_ms)?
            .iter()
            .map(PersistedSandbox::to_public)
            .collect()
    }

    /// Converts autopause candidates whose grace period has elapsed into
    /// ordinary, idempotent pause operations.
    ///
    /// The idle deadline and the grace deadline are deliberately separate.
    /// [`Self::autopause_due`] exposes candidates at the idle deadline for
    /// observability and renewal, while this method is the controller action
    /// that creates a checkpoint only after the grace window closes.
    ///
    /// # Errors
    ///
    /// Returns a control or persistence error when a candidate cannot be
    /// converted into a fenced pause operation.
    pub fn reconcile_autopause(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<Vec<OperationRef>, ControlError> {
        let state_snapshot = self.state()?;
        let mut busy_sandboxes: HashSet<(String, String)> = state_snapshot
            .busy_sandbox_keys_at(now_unix_ms, 60_000)
            .into_iter()
            .map(|(tenant, sandbox)| (tenant.to_owned(), sandbox.to_owned()))
            .collect();
        for (tenant, sandbox) in state_snapshot.in_flight_sandbox_keys() {
            busy_sandboxes.insert((tenant.to_owned(), sandbox.to_owned()));
        }
        let candidates = self.autopause_due(now_unix_ms)?;
        let mut operations = Vec::new();
        for sandbox in candidates {
            if sandbox.assigned_node.is_none()
                || sandbox.desired != DesiredState::Running
                || busy_sandboxes.contains(&(
                    sandbox.key.tenant.clone(),
                    sandbox.key.sandbox.as_str().to_owned(),
                ))
            {
                continue;
            }
            let grace_deadline = sandbox
                .last_activity_unix_ms
                .saturating_add(sandbox.policy.autopause.idle_ttl_ms)
                .saturating_add(sandbox.policy.autopause.grace_period_ms);
            if now_unix_ms < grace_deadline {
                continue;
            }
            let checkpoint_id = format!(
                "autopause-{}-{}-r{}",
                sandbox.key.sandbox, sandbox.last_activity_unix_ms, sandbox.revision
            );
            let idempotency_key = IdempotencyKey::new(format!(
                "autopause-{}-{}-r{}",
                sandbox.key.sandbox, sandbox.last_activity_unix_ms, sandbox.revision
            ))?;
            match self.pause(
                &sandbox.key,
                sandbox.revision,
                idempotency_key,
                checkpoint_id,
            ) {
                Ok(op) => operations.push(op),
                Err(ControlError::RevisionConflict { .. } | ControlError::InvalidNodeState(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(operations)
    }

    /// Returns active sandboxes whose hard lease deadline has elapsed.
    ///
    /// # Errors
    ///
    /// Returns a store or serialization error when metadata cannot be read.
    pub fn expired_leases_due(&self, now_unix_ms: u64) -> Result<Vec<SandboxRecord>, ControlError> {
        self.store
            .expired_leases_due(now_unix_ms)?
            .iter()
            .map(PersistedSandbox::to_public)
            .collect()
    }

    /// Reclaims sandboxes whose hard lease deadline has elapsed.
    ///
    /// Assigned running/paused sandboxes are converted into idempotent
    /// `Destroy` commands; unassigned sandboxes are stopped directly so they
    /// immediately release tenant quotas.
    ///
    /// # Errors
    ///
    /// Returns a control or persistence error when reclamation fails.
    pub fn reconcile_expired_leases(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<Vec<OperationRef>, ControlError> {
        let candidates = self.expired_leases_due(now_unix_ms)?;
        let mut operations = Vec::new();
        for sandbox in candidates {
            if sandbox.desired == DesiredState::Stopped {
                continue;
            }
            // Key by (generation, fence_token) rather than revision so repeated reaper
            // ticks while a Destroy is in flight are strictly idempotent.
            let idem_raw = format!(
                "lease-expire-{}-g{}-f{}",
                sandbox.key.sandbox, sandbox.runtime_generation, sandbox.fence_token
            );
            let idempotency_key = IdempotencyKey::new(idem_raw)?;
            if sandbox.assigned_node.is_some()
                && matches!(
                    sandbox.observed,
                    SandboxState::Running | SandboxState::Paused | SandboxState::Dormant
                )
            {
                match self.destroy(&sandbox.key, sandbox.revision, idempotency_key) {
                    Ok(op) => operations.push(op),
                    Err(
                        ControlError::RevisionConflict { .. } | ControlError::InvalidNodeState(_),
                    ) => {}
                    Err(error) => return Err(error),
                }
            } else {
                let expired = self.expire_unassigned_sandbox(
                    &sandbox.key,
                    sandbox.revision,
                    idempotency_key,
                )?;
                if let Some(op) = expired {
                    operations.push(op);
                }
            }
        }
        Ok(operations)
    }

    /// Advances pending fenced defragmentation restores and initiates pauses for
    /// newly planned low-utilization node migrations.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when metadata cannot be read or committed.
    #[allow(clippy::too_many_lines)]
    pub fn execute_defrag_step(
        &mut self,
        config: &DefragConfig,
        dry_run: bool,
    ) -> Result<DefragExecutionReport, ControlError> {
        let mut restored_operations = Vec::new();
        let mut paused_operations = Vec::new();
        let audit_at = if config.now_unix_ms > 0 {
            config.now_unix_ms
        } else {
            unix_now_ms()
        };

        // Step 1: Advance pending defrag restores for paused sandboxes whose
        // latest defrag plan matches their current generation & fence token.
        if !dry_run {
            let state = self.state()?;
            for pending in state.pending_defrag_restores()? {
                if restored_operations.len() >= config.max_migrations {
                    break;
                }
                match self.restore(
                    &pending.key,
                    &pending.target_node,
                    pending.expected_revision,
                    pending.idempotency_key,
                ) {
                    Ok(cmd) => restored_operations.push(cmd.operation_id),
                    Err(
                        ControlError::RevisionConflict { .. }
                        | ControlError::MissingCheckpoint(_)
                        | ControlError::NodeNotFound(_)
                        | ControlError::InvalidNodeState(_),
                    ) => {}
                    Err(error) => return Err(error),
                }
            }
        }

        // Step 2: Plan and (unless dry_run) initiate fenced pauses for newly
        // planned migrations within the remaining budget.
        let plan_state = self.state()?;
        let remaining_budget = if dry_run {
            config.max_migrations
        } else {
            config
                .max_migrations
                .saturating_sub(restored_operations.len())
        };
        let plan_cfg = DefragConfig {
            max_migrations: remaining_budget,
            ..*config
        };
        let planned = plan_state.plan_defrag(&plan_cfg);

        if !dry_run {
            for plan in &planned {
                let key = SandboxKey::new(
                    plan.tenant.clone(),
                    SandboxId::new(plan.sandbox.clone())
                        .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
                )?;
                let idem = IdempotencyKey::new(format!(
                    "defrag-pause-{}-g{}-r{}",
                    plan.sandbox, plan.current_generation, plan.current_revision
                ))?;
                let checkpoint_id =
                    format!("defrag-g{}-{}", plan.current_generation, plan.target_node);
                match self.pause(&key, plan.current_revision, idem, checkpoint_id.clone()) {
                    Ok(op) => {
                        let op_id = op.operation_id.clone();
                        if !op.replayed {
                            self.record_audit(
                                plan.tenant.clone(),
                                plan.sandbox.clone(),
                                DEFRAG_MIGRATION_PLANNED_ACTION,
                                "control-plane",
                                audit_at,
                                Some(op_id.clone()),
                                json!({
                                    "source_node": plan.source_node,
                                    "target_node": plan.target_node,
                                    "source_generation": plan.current_generation,
                                    "fence_token": plan.current_fence_token,
                                    "checkpoint_id": checkpoint_id,
                                    "transport": plan.transport.as_str(),
                                    "eager_handoff": false,
                                }),
                            )?;
                        }
                        paused_operations.push(op_id);
                    }
                    Err(
                        ControlError::RevisionConflict { .. } | ControlError::InvalidNodeState(_),
                    ) => {}
                    Err(error) => return Err(error),
                }
            }
        }

        let drained_nodes = self.state()?.drained_node_ids();
        Ok(DefragExecutionReport {
            planned,
            paused_operations,
            restored_operations,
            drained_nodes,
        })
    }

    /// Advances pending rebalance restores and initiates fenced idle-first pauses
    /// to shed overcommit sponge overflow, host RAM pressure, or preempting nodes.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when metadata cannot be read or committed.
    #[allow(clippy::too_many_lines)]
    pub fn execute_rebalance_step(
        &mut self,
        config: &RebalanceConfig,
        dry_run: bool,
    ) -> Result<RebalanceExecutionReport, ControlError> {
        let mut restored_operations = Vec::new();
        let mut paused_operations = Vec::new();
        let mut parked_operations = Vec::new();
        let audit_at = if config.now_unix_ms > 0 {
            config.now_unix_ms
        } else {
            unix_now_ms()
        };

        if !dry_run {
            let state = self.state()?;
            for pending in state.pending_defrag_restores()? {
                if restored_operations.len() >= config.max_migrations {
                    break;
                }
                match self.restore(
                    &pending.key,
                    &pending.target_node,
                    pending.expected_revision,
                    pending.idempotency_key,
                ) {
                    Ok(cmd) => restored_operations.push(cmd.operation_id),
                    Err(
                        ControlError::RevisionConflict { .. }
                        | ControlError::MissingCheckpoint(_)
                        | ControlError::NodeNotFound(_)
                        | ControlError::InvalidNodeState(_),
                    ) => {}
                    Err(error) => return Err(error),
                }
            }
        }

        let plan_state = self.state()?;
        let remaining_budget = if dry_run {
            config.max_migrations
        } else {
            config
                .max_migrations
                .saturating_sub(restored_operations.len())
        };
        let plan_cfg = RebalanceConfig {
            max_migrations: remaining_budget,
            ..*config
        };
        let planned = plan_state.plan_rebalance(&plan_cfg);

        if !dry_run {
            for entry in &planned {
                let plan = &entry.migration;
                let key = SandboxKey::new(
                    plan.tenant.clone(),
                    SandboxId::new(plan.sandbox.clone())
                        .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
                )?;
                let idem = IdempotencyKey::new(format!(
                    "rebalance-pause-{}-g{}-r{}",
                    plan.sandbox, plan.current_generation, plan.current_revision
                ))?;
                let checkpoint_id = match entry.action {
                    RebalanceAction::Migrate => format!(
                        "rebalance-{}-g{}-{}",
                        entry.reason.as_str(),
                        plan.current_generation,
                        plan.target_node
                    ),
                    RebalanceAction::ParkInObjectStore => format!(
                        "preempt-park-g{}-r{}",
                        plan.current_generation, plan.current_revision
                    ),
                };
                match self.pause(&key, plan.current_revision, idem, checkpoint_id.clone()) {
                    Ok(op) => {
                        let op_id = op.operation_id.clone();
                        if !op.replayed {
                            let audit_action = match entry.action {
                                RebalanceAction::Migrate => DEFRAG_MIGRATION_PLANNED_ACTION,
                                RebalanceAction::ParkInObjectStore => PREEMPTION_PARKED_ACTION,
                            };
                            self.record_audit(
                                plan.tenant.clone(),
                                plan.sandbox.clone(),
                                audit_action,
                                "control-plane",
                                audit_at,
                                Some(op_id.clone()),
                                json!({
                                    "source_node": plan.source_node,
                                    "target_node": plan.target_node,
                                    "source_generation": plan.current_generation,
                                    "fence_token": plan.current_fence_token,
                                    "checkpoint_id": checkpoint_id,
                                    "reason": entry.reason.as_str(),
                                    "action": entry.action,
                                    "transport": plan.transport.as_str(),
                                    "eager_handoff": matches!(
                                        entry.reason,
                                        RebalanceReason::Draining | RebalanceReason::Preempting
                                    ),
                                }),
                            )?;
                        }
                        match entry.action {
                            RebalanceAction::Migrate => paused_operations.push(op_id),
                            RebalanceAction::ParkInObjectStore => parked_operations.push(op_id),
                        }
                    }
                    Err(
                        ControlError::RevisionConflict { .. } | ControlError::InvalidNodeState(_),
                    ) => {}
                    Err(error) => return Err(error),
                }
            }
        }

        let final_caps = self.state()?.node_capacities();
        let mut overcommitted_nodes: Vec<String> = final_caps
            .iter()
            .filter(|node| node.overcommitted)
            .map(|node| node.id.clone())
            .collect();
        overcommitted_nodes.sort();
        let mut preempting_nodes: Vec<String> = final_caps
            .iter()
            .filter(|node| node.preempting)
            .map(|node| node.id.clone())
            .collect();
        preempting_nodes.sort();
        let mut draining_nodes: Vec<String> = final_caps
            .iter()
            .filter(|node| node.lifecycle_state == NodeLifecycleState::Draining)
            .map(|node| node.id.clone())
            .collect();
        draining_nodes.sort();
        let mut drained_nodes: Vec<String> = final_caps
            .iter()
            .filter(|node| node.lifecycle_state == NodeLifecycleState::Drained)
            .map(|node| node.id.clone())
            .collect();
        drained_nodes.sort();

        Ok(RebalanceExecutionReport {
            planned,
            paused_operations,
            parked_operations,
            restored_operations,
            overcommitted_nodes,
            preempting_nodes,
            draining_nodes,
            drained_nodes,
        })
    }

    /// Transitions a worker node's native release/maintenance lifecycle state
    /// (`Active -> Cordoned -> Draining -> Drained -> Retired`) and persists an
    /// audit record (ADR-012).
    ///
    /// If transitioning to `Draining` while the node already has zero active
    /// sandboxes, the node transitions directly to `Drained`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NodeNotFound`] if the node is unknown or
    /// [`ControlError::Store`] on persistence failure.
    #[allow(clippy::needless_pass_by_value)]
    pub fn set_node_lifecycle_state(
        &mut self,
        node: &NodeId,
        requested_state: NodeLifecycleState,
        reason: Option<String>,
        deadline_unix_ms: Option<u64>,
        now_unix_ms: u64,
    ) -> Result<NodeCapacityView, ControlError> {
        let mut updated_view: Option<NodeCapacityView> = None;
        self.mutate(|state| {
            let active_on_node = state
                .sandboxes
                .iter()
                .filter(|sb| {
                    sb.assigned_node.as_deref() == Some(node.as_str())
                        && sandbox_blocks_node_drain(sb)
                })
                .count();
            let effective_state =
                if requested_state == NodeLifecycleState::Draining && active_on_node == 0 {
                    NodeLifecycleState::Drained
                } else {
                    requested_state
                };
            let Some(entry) = state.nodes.iter_mut().find(|n| n.id == node.0) else {
                return Err(ControlError::NodeNotFound(node.clone()));
            };
            entry.lifecycle_state = effective_state;
            if effective_state == NodeLifecycleState::Active {
                entry.drain_reason = None;
                entry.drain_deadline_unix_ms = None;
            } else {
                if reason.is_some() {
                    entry.drain_reason.clone_from(&reason);
                }
                if deadline_unix_ms.is_some() {
                    entry.drain_deadline_unix_ms = deadline_unix_ms;
                }
            }
            let action = format!("node.{}", effective_state.as_str());
            state.next_sequence = state.next_sequence.saturating_add(1);
            state.audit_events.push(AuditEvent {
                event_id: format!("audit-{}", state.next_sequence),
                at_unix_ms: now_unix_ms,
                tenant: "_system".to_owned(),
                sandbox: node.as_str().to_owned(),
                action,
                actor: "control-plane".to_owned(),
                operation_id: None,
                details: json!({
                    "node_id": node.as_str(),
                    "lifecycle_state": effective_state.as_str(),
                    "reason": reason,
                    "drain_deadline_unix_ms": deadline_unix_ms,
                    "active_sandboxes": active_on_node,
                }),
            });
            updated_view = state.node_capacities().into_iter().find(|v| v.id == node.0);
            Ok(())
        })?;
        updated_view.ok_or_else(|| ControlError::NodeNotFound(node.clone()))
    }

    /// Atomically commits a fenced emergency preemption checkpoint uploaded by
    /// a shutting-down worker during `SIGTERM` / Spot preemption (ADR-012).
    ///
    /// Validates monotonic `(generation, fence_token)` fencing, records the
    /// checkpoint in `sandbox.checkpoint` and the durable checkpoint catalog,
    /// clears `assigned_node` so edge auto-resume or scheduler can restore on
    /// any compatible healthy node, and appends an audit event.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NotFound`] if the sandbox does not exist or
    /// [`ControlError::StaleFence`] if `(generation, fence_token)` does not match.
    #[allow(clippy::too_many_lines)]
    pub fn apply_emergency_checkpoint(
        &mut self,
        report: &EmergencyCheckpointReport,
    ) -> Result<SandboxRecord, ControlError> {
        let key = SandboxKey::new(
            report.tenant.clone(),
            SandboxId::new(report.sandbox.clone())
                .map_err(|e| ControlError::InvalidIdentity(e.to_string()))?,
        )?;
        let mut out: Option<SandboxRecord> = None;
        self.mutate(|state| {
            let Some(sb) = state
                .sandboxes
                .iter_mut()
                .find(|s| s.tenant == key.tenant && s.sandbox == key.sandbox.as_str())
            else {
                return Err(ControlError::NotFound(key.clone()));
            };
            let next_fence = match mabox_core::fsm::sandbox::validate_emergency_checkpoint(
                sb.observed.into(),
                sb.assigned_node.as_deref(),
                &report.node_id,
                mabox_core::fsm::FenceStamp::new(sb.runtime_generation, sb.fence_token),
                mabox_core::fsm::FenceStamp::new(report.generation, report.fence_token),
            ) {
                Ok(bumped) => bumped,
                Err(mabox_core::fsm::sandbox::SandboxFsmError::StaleFence { expected, .. }) => {
                    return Err(ControlError::StaleFence {
                        expected_generation: expected.generation,
                        expected_fence: expected.fence_token,
                    });
                }
                Err(mabox_core::fsm::sandbox::SandboxFsmError::WrongOwnerNode) => {
                    return Err(ControlError::InvalidNodeState(format!(
                        "emergency checkpoint node {:?} does not own sandbox {}",
                        report.node_id, key.sandbox
                    )));
                }
                Err(_) => {
                    return Err(ControlError::InvalidNodeState(format!(
                        "cannot emergency-checkpoint terminal sandbox in state {:?}",
                        sb.observed
                    )));
                }
            };
            sb.desired = DesiredState::Paused;
            sb.observed = SandboxStateWire::Paused;
            sb.checkpoint = Some(report.checkpoint.clone());
            sb.assigned_node = None;
            sb.pending_assignment = false;
            // Bump fence_token when releasing node ownership so delayed events from
            // the preempted node cannot mutate the sandbox after handoff.
            sb.fence_token = next_fence.fence_token;
            if let Some(compat) = report.compat_class_id.as_deref().filter(|s| !s.is_empty()) {
                sb.policy.required_compat_class = Some(compat.to_owned());
            }
            sb.revision = sb.revision.saturating_add(1);
            sb.last_activity_unix_ms = report.at_unix_ms;
            let pool = sb.pool_id().to_owned();
            let gpu_count_for_emergency = sb.policy.gpu_count;
            let compat_id = report
                .compat_class_id
                .clone()
                .or_else(|| sb.policy.required_compat_class.clone());
            let public = sb.to_public()?;
            for op in &mut state.operations {
                if op.tenant == key.tenant
                    && op.sandbox == key.sandbox.as_str()
                    && matches!(op.phase, OperationPhase::Pending | OperationPhase::Running)
                {
                    op.phase = OperationPhase::Failed;
                    op.error = Some("sandbox preempted via emergency checkpoint".into());
                }
            }
            let durable_unix_ms = (!report.local_only_peer_handoff).then_some(report.at_unix_ms);
            let remote_state = if report.local_only_peer_handoff {
                CheckpointRemoteState::LocalOnly {
                    owner_node_id: report.node_id.clone(),
                }
            } else {
                CheckpointRemoteState::Durable
            };
            let derived_gpu_compat = state
                .nodes
                .iter()
                .find(|n| n.id == report.node_id)
                .and_then(|node| node.derive_gpu_checkpoint_compat(gpu_count_for_emergency));
            if let Some(existing) = state.checkpoints.iter_mut().find(|c| {
                c.tenant == key.tenant
                    && c.sandbox == report.checkpoint.source_sandbox
                    && c.checkpoint_id == report.checkpoint.checkpoint_id
            }) {
                existing.status = CheckpointStatus::Active;
                existing.compat_class_id = compat_id;
                if existing.gpu_compat.is_none() {
                    existing.gpu_compat = derived_gpu_compat;
                }
                existing.deleted_unix_ms = None;
                existing.error = None;
                existing.remote_state = remote_state;
                existing.durable_unix_ms = durable_unix_ms;
                existing.node_id = Some(report.node_id.clone());
            } else {
                state.checkpoints.push(CheckpointRecord {
                    tenant: key.tenant.clone(),
                    sandbox: report.checkpoint.source_sandbox.clone(),
                    checkpoint_id: report.checkpoint.checkpoint_id.clone(),
                    status: CheckpointStatus::Active,
                    pool,
                    node_id: Some(report.node_id.clone()),
                    storage_bytes: None,
                    compat_class_id: compat_id,
                    gpu_compat: derived_gpu_compat,
                    created_unix_ms: report.at_unix_ms,
                    deleted_unix_ms: None,
                    error: None,
                    remote_state,
                    durable_unix_ms,
                    snapshot_kind: CheckpointKind::FullMemoryAndDisk,
                    metadata: BTreeMap::new(),
                    attestation: None,
                });
            }
            state.next_sequence = state.next_sequence.saturating_add(1);
            state.audit_events.push(AuditEvent {
                event_id: format!("audit-{}", state.next_sequence),
                at_unix_ms: report.at_unix_ms,
                tenant: key.tenant.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                action: "sandbox.emergency_checkpoint".to_owned(),
                actor: report.node_id.clone(),
                operation_id: None,
                details: json!({
                    "node_id": report.node_id,
                    "generation": report.generation,
                    "fence_token": report.fence_token,
                    "checkpoint_id": report.checkpoint.checkpoint_id,
                    "compat_class_id": report.compat_class_id,
                }),
            });
            out = Some(public);
            Ok(())
        })?;
        out.ok_or(ControlError::NotFound(key))
    }

    /// Registers an immutable release manifest (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] on invalid manifest or conflicting duplicate.
    pub fn register_release(
        &mut self,
        manifest: &ReleaseManifest,
    ) -> Result<ReleaseManifest, ControlError> {
        manifest.validate()?;
        let mut out: Option<ReleaseManifest> = None;
        self.mutate(|state| {
            if let Some(existing) = state
                .releases
                .iter()
                .find(|r| r.release_id == manifest.release_id)
            {
                if existing == manifest {
                    out = Some(existing.clone());
                    return Ok(());
                }
                return Err(ControlError::InvalidSpec(format!(
                    "release_id {:?} already registered with a different immutable manifest",
                    manifest.release_id
                )));
            }
            state.releases.push(manifest.clone());
            state.next_sequence = state.next_sequence.saturating_add(1);
            state.audit_events.push(AuditEvent {
                event_id: format!("audit-{}", state.next_sequence),
                at_unix_ms: manifest.created_unix_ms,
                tenant: "_system".to_owned(),
                sandbox: manifest.release_id.clone(),
                action: "release.registered".to_owned(),
                actor: "control-plane".to_owned(),
                operation_id: None,
                details: json!({
                    "release_id": manifest.release_id,
                    "git_sha": manifest.git_sha,
                    "compat_class_id": manifest.runtime_compat.compat_class_id,
                }),
            });
            out = Some(manifest.clone());
            Ok(())
        })?;
        Ok(out.unwrap_or_else(|| manifest.clone()))
    }

    /// Fetches one registered release manifest by `release_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if state cannot be loaded.
    pub fn get_release(&self, release_id: &str) -> Result<Option<ReleaseManifest>, ControlError> {
        let state = self.state()?;
        Ok(state
            .releases
            .into_iter()
            .find(|r| r.release_id == release_id))
    }

    /// Lists all registered release manifests newest first.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if state cannot be loaded.
    pub fn list_releases(&self) -> Result<Vec<ReleaseManifest>, ControlError> {
        let mut out = self.state()?.releases;
        out.sort_by(|a, b| {
            b.created_unix_ms
                .cmp(&a.created_unix_ms)
                .then_with(|| a.release_id.cmp(&b.release_id))
        });
        Ok(out)
    }

    /// Creates a new native rollout record (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] on missing release, duplicate id, or active pool rollout.
    pub fn create_rollout(
        &mut self,
        rollout: &RolloutRecord,
    ) -> Result<RolloutRecord, ControlError> {
        let norm_pool = normalize_pool_id(&rollout.pool).to_owned();
        self.mutate(|state| {
            if !state
                .releases
                .iter()
                .any(|r| r.release_id == rollout.target_release_id)
            {
                return Err(ControlError::InvalidSpec(format!(
                    "target release {:?} is not registered",
                    rollout.target_release_id
                )));
            }
            if state
                .rollouts
                .iter()
                .any(|r| r.rollout_id == rollout.rollout_id)
            {
                return Err(ControlError::InvalidSpec(format!(
                    "rollout_id {:?} already exists",
                    rollout.rollout_id
                )));
            }
            let existing_pool_statuses: Vec<_> = state
                .rollouts
                .iter()
                .filter(|r| normalize_pool_id(&r.pool) == norm_pool)
                .map(|r| r.status.as_fsm_status())
                .collect();
            if !mabox_core::fsm::rollout::can_create_rollout_on_pool(&existing_pool_statuses) {
                return Err(ControlError::InvalidSpec(format!(
                    "pool {norm_pool:?} already has an active non-terminal rollout"
                )));
            }
            state.rollouts.push(rollout.clone());
            state.next_sequence = state.next_sequence.saturating_add(1);
            state.audit_events.push(AuditEvent {
                event_id: format!("audit-{}", state.next_sequence),
                at_unix_ms: rollout.created_unix_ms,
                tenant: "_system".to_owned(),
                sandbox: rollout.rollout_id.clone(),
                action: "rollout.created".to_owned(),
                actor: "control-plane".to_owned(),
                operation_id: None,
                details: json!({
                    "rollout_id": rollout.rollout_id,
                    "pool": norm_pool,
                    "from_release_id": rollout.from_release_id,
                    "target_release_id": rollout.target_release_id,
                    "effective_strategy": rollout.effective_strategy.as_str(),
                }),
            });
            Ok(())
        })?;
        Ok(rollout.clone())
    }

    /// Fetches one rollout record by `rollout_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if state cannot be loaded.
    pub fn get_rollout(&self, rollout_id: &str) -> Result<Option<RolloutRecord>, ControlError> {
        let state = self.state()?;
        Ok(state
            .rollouts
            .into_iter()
            .find(|r| r.rollout_id == rollout_id))
    }

    /// Lists rollout records, optionally filtered by `pool`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if state cannot be loaded.
    pub fn list_rollouts(&self, pool: Option<&str>) -> Result<Vec<RolloutRecord>, ControlError> {
        let target_pool = pool.map(normalize_pool_id);
        let mut out: Vec<RolloutRecord> = self
            .state()?
            .rollouts
            .into_iter()
            .filter(|r| target_pool.is_none_or(|p| normalize_pool_id(&r.pool) == p))
            .collect();
        out.sort_by(|a, b| {
            b.created_unix_ms
                .cmp(&a.created_unix_ms)
                .then_with(|| a.rollout_id.cmp(&b.rollout_id))
        });
        Ok(out)
    }

    /// Persists an updated rollout record and appends an audit event.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when the rollout does not exist.
    pub fn update_rollout(
        &mut self,
        rollout: &RolloutRecord,
    ) -> Result<RolloutRecord, ControlError> {
        self.mutate(|state| {
            let Some(existing) = state
                .rollouts
                .iter_mut()
                .find(|r| r.rollout_id == rollout.rollout_id)
            else {
                return Err(ControlError::InvalidSpec(format!(
                    "rollout {:?} not found",
                    rollout.rollout_id
                )));
            };
            if existing.status.is_terminal() && rollout.status != existing.status {
                return Err(ControlError::InvalidSpec(format!(
                    "cannot transition terminal rollout {:?} from {} to {}",
                    rollout.rollout_id,
                    existing.status.as_str(),
                    rollout.status.as_str()
                )));
            }
            *existing = rollout.clone();
            let action = if rollout.status == RolloutStatus::RolledBack {
                "rollout.rolled_back"
            } else if rollout.status == RolloutStatus::Succeeded {
                "rollout.succeeded"
            } else {
                "rollout.updated"
            };
            state.next_sequence = state.next_sequence.saturating_add(1);
            state.audit_events.push(AuditEvent {
                event_id: format!("audit-{}", state.next_sequence),
                at_unix_ms: rollout.updated_unix_ms,
                tenant: "_system".to_owned(),
                sandbox: rollout.rollout_id.clone(),
                action: action.to_owned(),
                actor: "control-plane".to_owned(),
                operation_id: None,
                details: json!({
                    "rollout_id": rollout.rollout_id,
                    "pool": rollout.pool,
                    "phase": rollout.phase.as_str(),
                    "status": rollout.status.as_str(),
                    "current_wave_index": rollout.current_wave_index,
                    "rollback_reason": rollout.rollback_reason,
                }),
            });
            Ok(())
        })?;
        Ok(rollout.clone())
    }

    /// Creates (or idempotently replays) a tenant-scoped artifact exchange.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation failure, idempotency conflict, or store failure.
    pub fn create_exchange(
        &mut self,
        request: &CreateExchangeRequest,
    ) -> Result<ExchangeRecord, ControlError> {
        let mut out: Option<ExchangeRecord> = None;
        self.mutate(|state| {
            let existing = state
                .exchanges
                .iter()
                .find(|ex| ex.tenant == request.tenant && ex.exchange_id == request.exchange_id);
            let (record, created_new) = apply_create_exchange(existing, request)?;
            if created_new {
                if let Some(slot) = state
                    .exchanges
                    .iter_mut()
                    .find(|ex| ex.tenant == record.tenant && ex.exchange_id == record.exchange_id)
                {
                    *slot = record.clone();
                } else {
                    state.exchanges.push(record.clone());
                }
            }
            out = Some(record);
            Ok(())
        })?;
        out.ok_or_else(|| ControlError::InvalidSpec("exchange create produced no record".into()))
    }

    /// Fetches one tenant-scoped exchange by `(tenant, exchange_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if state cannot be loaded.
    pub fn get_exchange(
        &self,
        tenant: &str,
        exchange_id: &str,
    ) -> Result<Option<ExchangeRecord>, ControlError> {
        let state = self.state()?;
        Ok(state
            .exchanges
            .into_iter()
            .find(|ex| ex.tenant == tenant && ex.exchange_id == exchange_id))
    }

    /// Lists exchanges, optionally filtered by `tenant`, newest updated first.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if state cannot be loaded.
    pub fn list_exchanges(
        &self,
        tenant: Option<&str>,
    ) -> Result<Vec<ExchangeRecord>, ControlError> {
        let mut out: Vec<ExchangeRecord> = self
            .state()?
            .exchanges
            .into_iter()
            .filter(|ex| tenant.is_none_or(|t| ex.tenant == t))
            .collect();
        out.sort_by(|a, b| {
            b.updated_at_unix_ms
                .cmp(&a.updated_at_unix_ms)
                .then_with(|| a.exchange_id.cmp(&b.exchange_id))
        });
        Ok(out)
    }

    /// Registers one sealed CAS Pack Blob on `(req.tenant, req.exchange_id)` with
    /// idempotency and monotonic `writer_fence` enforcement.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing/expired exchange, stale fence,
    /// idempotency conflict, or invalid pack range metadata.
    pub fn seal_exchange_pack(
        &mut self,
        request: &SealPackRequest,
    ) -> Result<ExchangeRecord, ControlError> {
        let mut out: Option<ExchangeRecord> = None;
        self.mutate(|state| {
            let Some(slot) = state
                .exchanges
                .iter_mut()
                .find(|ex| ex.tenant == request.tenant && ex.exchange_id == request.exchange_id)
            else {
                return Err(ControlError::ExchangeNotFound {
                    tenant: request.tenant.clone(),
                    exchange_id: request.exchange_id.clone(),
                });
            };
            let (updated, mutated) = apply_seal_pack(slot, request)?;
            if mutated {
                *slot = updated.clone();
            }
            out = Some(updated);
            Ok(())
        })?;
        out.ok_or_else(|| ControlError::ExchangeNotFound {
            tenant: request.tenant.clone(),
            exchange_id: request.exchange_id.clone(),
        })
    }

    /// Commits a fenced exchange barrier (optionally registering `final_pack`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing/expired exchange, stale fence,
    /// idempotency conflict, or invalid pack metadata.
    pub fn commit_exchange_barrier(
        &mut self,
        request: &CommitBarrierRequest,
    ) -> Result<ExchangeRecord, ControlError> {
        let mut out: Option<ExchangeRecord> = None;
        self.mutate(|state| {
            let Some(slot) = state
                .exchanges
                .iter_mut()
                .find(|ex| ex.tenant == request.tenant && ex.exchange_id == request.exchange_id)
            else {
                return Err(ControlError::ExchangeNotFound {
                    tenant: request.tenant.clone(),
                    exchange_id: request.exchange_id.clone(),
                });
            };
            let (updated, mutated) = apply_commit_barrier(slot, request)?;
            if mutated {
                *slot = updated.clone();
            }
            out = Some(updated);
            Ok(())
        })?;
        out.ok_or_else(|| ControlError::ExchangeNotFound {
            tenant: request.tenant.clone(),
            exchange_id: request.exchange_id.clone(),
        })
    }

    /// Queries item and partition ranges for an active exchange, attaching live
    /// intra-cluster `peer_hints` from healthy worker heartbeats.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::ExchangeNotFound`] if the exchange is missing or expired.
    pub fn list_exchange_ranges(
        &self,
        query: &ExchangeRangeQuery,
    ) -> Result<ExchangeRangesResponse, ControlError> {
        let state = self.state()?;
        let Some(exchange) = state
            .exchanges
            .iter()
            .find(|ex| ex.tenant == query.tenant && ex.exchange_id == query.exchange_id)
        else {
            return Err(ControlError::ExchangeNotFound {
                tenant: query.tenant.clone(),
                exchange_id: query.exchange_id.clone(),
            });
        };
        build_exchange_ranges_response(exchange, &state.nodes, query)
    }

    /// Drops `(tenant, exchange_id)` and returns the removed record when present.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on store failure.
    pub fn drop_exchange(
        &mut self,
        tenant: &str,
        exchange_id: &str,
        _now_unix_ms: u64,
    ) -> Result<Option<ExchangeRecord>, ControlError> {
        let mut removed: Option<ExchangeRecord> = None;
        self.mutate(|state| {
            if let Some(pos) = state
                .exchanges
                .iter()
                .position(|ex| ex.tenant == tenant && ex.exchange_id == exchange_id)
            {
                removed = Some(state.exchanges.remove(pos));
            }
            Ok(())
        })?;
        Ok(removed)
    }

    /// Creates (or idempotently replays) a tenant-scoped East-West `PrivateNetwork`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid spec, overlapping CIDR, idempotency
    /// conflict, or store failure.
    pub fn create_private_network(
        &mut self,
        request: &CreatePrivateNetworkRequest,
    ) -> Result<PrivateNetworkRecord, ControlError> {
        let mut out: Option<PrivateNetworkRecord> = None;
        self.mutate(|state| {
            let (record, created_new) =
                apply_create_private_network(&state.private_networks, request)?;
            if created_new {
                state.private_networks.push(record.clone());
            }
            out = Some(record);
            Ok(())
        })?;
        out.ok_or_else(|| {
            ControlError::InvalidNodeState("private network creation returned empty record".into())
        })
    }

    /// Looks up one `PrivateNetwork` by `(tenant, network_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if state cannot be loaded.
    pub fn get_private_network(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Result<Option<PrivateNetworkRecord>, ControlError> {
        let state = self.state()?;
        Ok(state
            .private_networks
            .into_iter()
            .find(|n| n.tenant == tenant && n.network_id == network_id))
    }

    /// Lists `PrivateNetwork`s, optionally filtered by `tenant`, newest updated first.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if state cannot be loaded.
    pub fn list_private_networks(
        &self,
        tenant: Option<&str>,
    ) -> Result<Vec<PrivateNetworkRecord>, ControlError> {
        let mut out: Vec<PrivateNetworkRecord> = self
            .state()?
            .private_networks
            .into_iter()
            .filter(|n| tenant.is_none_or(|t| n.tenant == t))
            .collect();
        out.sort_by(|a, b| {
            b.updated_at_unix_ms
                .cmp(&a.updated_at_unix_ms)
                .then_with(|| a.network_id.cmp(&b.network_id))
        });
        Ok(out)
    }

    /// Deletes a tenant-scoped `PrivateNetwork` when no active sandboxes or
    /// services remain attached.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when live members are attached or
    /// store commit fails.
    pub fn delete_private_network(
        &mut self,
        tenant: &str,
        network_id: &str,
    ) -> Result<Option<PrivateNetworkRecord>, ControlError> {
        let mut removed: Option<PrivateNetworkRecord> = None;
        self.mutate(|state| {
            let Some(pos) = state
                .private_networks
                .iter()
                .position(|n| n.tenant == tenant && n.network_id == network_id)
            else {
                return Ok(());
            };
            ensure_private_network_deletable(
                tenant,
                network_id,
                &state.sandboxes,
                &state.services,
            )?;
            removed = Some(state.private_networks.remove(pos));
            Ok(())
        })?;
        Ok(removed)
    }

    /// Clones a tenant-scoped `PrivateNetwork` into a fresh isolated
    /// `target_network_id` (PR preview environment semantics).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::PrivateNetworkNotFound`], [`ControlError::InvalidSpec`],
    /// or [`ControlError::IdempotencyConflict`].
    pub fn clone_private_network(
        &mut self,
        request: &ClonePrivateNetworkRequest,
    ) -> Result<PrivateNetworkRecord, ControlError> {
        let mut out: Option<PrivateNetworkRecord> = None;
        self.mutate(|state| {
            let (record, created_new) =
                apply_clone_private_network(&state.private_networks, request)?;
            if created_new {
                state.private_networks.push(record.clone());
            }
            out = Some(record);
            Ok(())
        })?;
        out.ok_or_else(|| {
            ControlError::InvalidNodeState("private network clone returned empty record".into())
        })
    }

    /// Lists live internal DNS and private IP endpoint bindings for `(tenant, network_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::PrivateNetworkNotFound`] when the network does not exist.
    pub fn list_private_network_endpoints(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Result<Vec<PrivateNetworkEndpoint>, ControlError> {
        let state = self.state()?;
        let Some(network) = state
            .private_networks
            .iter()
            .find(|n| n.tenant == tenant && n.network_id == network_id)
        else {
            return Err(ControlError::PrivateNetworkNotFound {
                tenant: tenant.to_owned(),
                network_id: network_id.to_owned(),
            });
        };
        Ok(build_private_network_endpoints(
            network,
            &state.sandboxes,
            &state.services,
            &state.service_revisions,
            &state.service_replicas,
            &state.nodes,
        ))
    }

    /// Returns scoped [`NodePrivateNetworkSync`] snapshots strictly for
    /// networks active on `node_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if state cannot be loaded.
    pub fn node_private_network_syncs(
        &self,
        node_id: &str,
    ) -> Result<Vec<NodePrivateNetworkSync>, ControlError> {
        let state = self.state()?;
        Ok(build_node_private_network_syncs(
            node_id,
            &state.private_networks,
            &state.sandboxes,
            &state.services,
            &state.service_revisions,
            &state.service_replicas,
            &state.nodes,
        ))
    }

    /// Creates (or idempotently returns) a tenant-scoped persistent volume.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid spec, conflict, or storage error.
    pub fn create_volume(
        &mut self,
        request: &CreateVolumeRequest,
    ) -> Result<VolumeRecord, ControlError> {
        let mut out: Option<VolumeRecord> = None;
        self.mutate(|state| {
            let existing = state
                .volumes
                .iter()
                .find(|v| v.tenant == request.tenant && v.volume_id == request.volume_id);
            let (record, created_new) = apply_create_volume(existing, request)?;
            if created_new {
                state.volumes.push(record.clone());
            }
            out = Some(record);
            Ok(())
        })?;
        out.ok_or_else(|| ControlError::Store(StoreError::Backend("missing volume output".into())))
    }

    /// Fetches one persistent volume by `(tenant, volume_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if state cannot be loaded.
    pub fn get_volume(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<Option<VolumeRecord>, ControlError> {
        let state = self.state()?;
        Ok(state
            .volumes
            .into_iter()
            .find(|v| v.tenant == tenant && v.volume_id == volume_id))
    }

    /// Lists persistent volumes, optionally filtered by `tenant`, newest updated first.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if state cannot be loaded.
    pub fn list_volumes(&self, tenant: Option<&str>) -> Result<Vec<VolumeRecord>, ControlError> {
        let state = self.state()?;
        let mut out: Vec<VolumeRecord> = state
            .volumes
            .into_iter()
            .filter(|v| tenant.is_none_or(|t| v.tenant == t))
            .collect();
        out.sort_by(|a, b| {
            b.updated_unix_ms
                .cmp(&a.updated_unix_ms)
                .then_with(|| a.volume_id.cmp(&b.volume_id))
        });
        Ok(out)
    }

    /// Deletes a tenant-scoped persistent volume when no sandbox attachments remain.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::VolumeConflict`] when still attached, or store error.
    pub fn delete_volume(
        &mut self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<Option<VolumeRecord>, ControlError> {
        let mut removed: Option<VolumeRecord> = None;
        self.mutate(|state| {
            let Some(pos) = state
                .volumes
                .iter()
                .position(|v| v.tenant == tenant && v.volume_id == volume_id)
            else {
                return Ok(());
            };
            ensure_volume_deletable(&state.volumes[pos], tenant)?;
            removed = Some(state.volumes.remove(pos));
            Ok(())
        })?;
        Ok(removed)
    }

    /// Attaches a tenant-scoped persistent volume to a sandbox, advancing `epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::VolumeNotFound`], [`ControlError::VolumeConflict`], or store error.
    pub fn attach_volume(
        &mut self,
        request: &AttachVolumeRequest,
    ) -> Result<VolumeRecord, ControlError> {
        let mut out: Option<VolumeRecord> = None;
        self.mutate(|state| {
            let Some(vol) = state
                .volumes
                .iter_mut()
                .find(|v| v.tenant == request.tenant && v.volume_id == request.volume_id)
            else {
                return Err(ControlError::VolumeNotFound {
                    tenant: request.tenant.clone(),
                    volume_id: request.volume_id.clone(),
                });
            };
            let _ = apply_attach_volume(vol, request)?;
            out = Some(vol.clone());
            Ok(())
        })?;
        out.ok_or_else(|| ControlError::Store(StoreError::Backend("missing volume output".into())))
    }

    /// Detaches a sandbox from a persistent volume, advancing `epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::VolumeNotFound`], [`ControlError::VolumeConflict`], or store error.
    pub fn detach_volume(
        &mut self,
        request: &DetachVolumeRequest,
    ) -> Result<VolumeRecord, ControlError> {
        let mut out: Option<VolumeRecord> = None;
        self.mutate(|state| {
            let Some(vol) = state
                .volumes
                .iter_mut()
                .find(|v| v.tenant == request.tenant && v.volume_id == request.volume_id)
            else {
                return Err(ControlError::VolumeNotFound {
                    tenant: request.tenant.clone(),
                    volume_id: request.volume_id.clone(),
                });
            };
            apply_detach_volume(vol, request)?;
            out = Some(vol.clone());
            Ok(())
        })?;
        out.ok_or_else(|| ControlError::Store(StoreError::Backend("missing volume output".into())))
    }

    /// Detaches all volumes attached to `sandbox_id` upon terminal sandbox transition.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on storage failure.
    pub fn detach_sandbox_volumes(
        &mut self,
        tenant: &str,
        sandbox_id: &str,
        node_id: Option<&str>,
        now_unix_ms: u64,
    ) -> Result<usize, ControlError> {
        let mut count = 0usize;
        self.mutate(|state| {
            for vol in &mut state.volumes {
                if vol.tenant == tenant
                    && apply_detach_sandbox_from_volume(vol, sandbox_id, node_id, now_unix_ms)
                {
                    count = count.saturating_add(1);
                }
            }
            Ok(())
        })?;
        Ok(count)
    }

    /// Returns healthy same-pool, same-AZ Tier-2 `CacheOnly` nodes for worker
    /// heartbeat discovery (Issue #85 Phase 2).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when loading control state fails.
    pub fn list_healthy_cache_nodes(
        &self,
        pool: &str,
        requester_az: Option<&str>,
        exclude_node_id: Option<&str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Result<Vec<CacheNodeInfo>, StoreError> {
        let state = self.store.load()?;
        Ok(state.healthy_cache_nodes_for_az(
            pool,
            requester_az,
            exclude_node_id,
            now_unix_ms,
            max_heartbeat_age_ms,
        ))
    }

    /// Marks an unassigned `Creating` sandbox as durably queued for automatic
    /// placement once worker capacity arrives.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when the sandbox does not exist, its revision
    /// conflicts, or it is no longer unassigned in `Creating`.
    pub fn queue_pending_assignment(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
    ) -> Result<u64, ControlError> {
        self.mutate(|state| {
            let sandbox = state
                .sandboxes
                .iter_mut()
                .find(|sb| sb.tenant == key.tenant && sb.sandbox == key.sandbox.as_str())
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            if sandbox.revision != expected_revision {
                return Err(ControlError::RevisionConflict {
                    expected: expected_revision,
                    actual: sandbox.revision,
                });
            }
            if sandbox.observed != SandboxStateWire::Creating || sandbox.assigned_node.is_some() {
                return Err(ControlError::InvalidNodeState(format!(
                    "sandbox {} is not unassigned in Creating state ({:?})",
                    sandbox.sandbox, sandbox.observed
                )));
            }
            sandbox.pending_assignment = true;
            Ok(sandbox.revision)
        })
    }

    /// Auto-claims durably queued unassigned `Creating` sandboxes onto available
    /// worker nodes using `strategy`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when metadata cannot be read or updated.
    pub fn claim_pending_assignments(
        &mut self,
        strategy: SchedulerStrategy,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Result<Vec<(NodeId, NodeCommand)>, ControlError> {
        let mut state = self.state()?;
        let mut pending_indices: Vec<usize> = state
            .sandboxes
            .iter()
            .enumerate()
            .filter_map(|(idx, sb)| {
                (sb.pending_assignment
                    && sb.observed == SandboxStateWire::Creating
                    && sb.desired == DesiredState::Running
                    && sb.assigned_node.is_none())
                .then_some(idx)
            })
            .collect();
        if pending_indices.is_empty() {
            return Ok(Vec::new());
        }
        pending_indices.sort_by(|&left, &right| {
            state.sandboxes[left]
                .tenant
                .cmp(&state.sandboxes[right].tenant)
                .then_with(|| {
                    state.sandboxes[left]
                        .sandbox
                        .cmp(&state.sandboxes[right].sandbox)
                })
        });

        let mut capacities = state.node_capacities();
        let mut assigned = Vec::with_capacity(pending_indices.len());
        for idx in pending_indices {
            let preferred_artifacts =
                sandbox_preferred_artifacts(&state.sandboxes[idx], None, None);
            let Ok(Some(target)) = state.select_node_for_sandbox_from_capacities(
                &capacities,
                &state.sandboxes[idx],
                None,
                now_unix_ms,
                max_heartbeat_age_ms,
                strategy,
                &preferred_artifacts,
                None,
            ) else {
                continue;
            };
            let tenant = state.sandboxes[idx].tenant.clone();
            let sandbox_name = state.sandboxes[idx].sandbox.clone();
            let revision = state.sandboxes[idx].revision;
            let key = SandboxKey::new(
                tenant,
                SandboxId::new(sandbox_name.clone())
                    .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
            )?;
            let node_id = NodeId::new(target.id.clone())?;
            let idem = IdempotencyKey::new(format!("auto-claim-{sandbox_name}-r{revision}"))?;
            match self.assign_node(&key, &node_id, revision, idem) {
                Ok(cmd) => {
                    state.sandboxes[idx].assigned_node = Some(target.id.clone());
                    state.sandboxes[idx].pending_assignment = false;
                    state.sandboxes[idx].revision = state.sandboxes[idx].revision.saturating_add(1);
                    if let Some(cap) = capacities.iter_mut().find(|n| n.id == target.id) {
                        cap.record_active_sandbox_allocation(&state.sandboxes[idx]);
                    }
                    assigned.push((node_id, cmd));
                }
                Err(ControlError::RevisionConflict { .. } | ControlError::InvalidNodeState(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(assigned)
    }

    /// Lock-free optimistic CAS lease acquisition for multi-replica embedded
    /// control-plane autoscaling. Returns `Ok(Some(idle_since_ms))` when `holder`
    /// owns the lease, or `Ok(None)` when another replica currently holds a live lease.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when durable metadata cannot be read or saved.
    pub fn try_acquire_autoscaler_lease(
        &mut self,
        holder: &str,
        now_unix_ms: u64,
        lease_ttl_ms: u64,
    ) -> Result<Option<BTreeMap<String, u64>>, ControlError> {
        let expires_at =
            mabox_core::fsm::rollout::compute_autoscaler_lease_expiry(now_unix_ms, lease_ttl_ms);
        let mut acquired = None;
        self.mutate(|state| {
            let can_acquire = mabox_core::fsm::rollout::can_acquire_autoscaler_lease(
                &state.autoscaler.lease_holder,
                state.autoscaler.lease_expires_at_unix_ms,
                holder,
                now_unix_ms,
            );
            if can_acquire {
                holder.clone_into(&mut state.autoscaler.lease_holder);
                state.autoscaler.lease_expires_at_unix_ms = expires_at;
                acquired = Some(state.autoscaler.idle_since_ms.clone());
            }
            Ok(())
        })?;
        Ok(acquired)
    }

    /// Persists updated per-node idle cooldown timestamps (surviving stateless
    /// control-plane scale-to-zero restarts) and optionally releases the CAS lease.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when durable metadata cannot be saved.
    pub fn commit_autoscaler_state(
        &mut self,
        holder: &str,
        idle_since_ms: &BTreeMap<String, u64>,
        release_lease: bool,
    ) -> Result<(), ControlError> {
        self.mutate(|state| {
            if mabox_core::fsm::rollout::can_commit_autoscaler_state(
                &state.autoscaler.lease_holder,
                state.autoscaler.lease_expires_at_unix_ms,
                holder,
                release_lease,
            ) {
                state.autoscaler.idle_since_ms = idle_since_ms.clone();
                if release_lease {
                    state.autoscaler.lease_holder.clear();
                    state.autoscaler.lease_expires_at_unix_ms = 0;
                }
            }
            Ok(())
        })
    }

    /// Counts non-terminal (`observed` not `Stopped` or `Failed`) sandboxes
    /// belonging to `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when metadata cannot be read.
    pub fn active_sandbox_count(&self, tenant: &str) -> Result<u64, ControlError> {
        let state = self.store.load()?.normalized();
        let count = state
            .sandboxes
            .iter()
            .filter(|sandbox| {
                sandbox.tenant == tenant
                    && !matches!(
                        sandbox.observed,
                        SandboxStateWire::Stopped | SandboxStateWire::Failed
                    )
            })
            .count() as u64;
        Ok(count)
    }

    #[allow(clippy::too_many_lines)]
    fn expire_unassigned_sandbox(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
    ) -> Result<Option<OperationRef>, ControlError> {
        self.mutate(|state| {
            if let Some(existing) = state
                .idempotency
                .iter()
                .find(|entry| entry.tenant == key.tenant && entry.key == idempotency_key.0)
            {
                let operation = state
                    .operations
                    .iter()
                    .find(|operation| operation.id == existing.operation_id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no operation".into())
                    })?;
                let sandbox = find_sandbox(state, key)?;
                return Ok(Some(OperationRef {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.to_public()?,
                    operation: operation.to_public()?,
                    command: None,
                    replayed: true,
                }));
            }
            let sandbox = find_sandbox_mut(state, key)?;
            if sandbox.revision != expected_revision
                || matches!(
                    sandbox.observed,
                    SandboxStateWire::Stopped | SandboxStateWire::Failed
                )
            {
                return Ok(None);
            }
            sandbox.desired = DesiredState::Stopped;
            sandbox.observed = SandboxStateWire::Stopped;
            sandbox.assigned_node = None;
            // Bump fence_token and fail any in-flight operations so an assigned
            // `Creating` worker finishing late cannot resurrect a hard-expired VM.
            sandbox.fence_token = sandbox.fence_token.saturating_add(1);
            sandbox.revision = sandbox.revision.saturating_add(1);
            let generation = sandbox.runtime_generation;
            let fence_token = sandbox.fence_token;
            let public_sandbox = sandbox.to_public()?;
            for op in &mut state.operations {
                if op.tenant == key.tenant
                    && op.sandbox == key.sandbox.as_str()
                    && matches!(op.phase, OperationPhase::Pending | OperationPhase::Running)
                {
                    op.phase = OperationPhase::Failed;
                    op.error = Some("sandbox hard lease expired".into());
                }
            }

            let operation_id = state.next_operation_id();
            let operation = PersistedOperation {
                id: operation_id.clone(),
                kind: OperationKind::Destroy,
                tenant: key.tenant.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                phase: OperationPhase::Succeeded,
                generation,
                fence_token,
                command: None,
                error: None,
                terminal_at_unix_ms: Some(unix_now_ms()),
                node_id: None,
            };
            let public_operation = operation.to_public()?;
            push_operation_requested_audit(state, &operation);
            state.operations.push(operation);
            state.idempotency.push(PersistedIdempotency {
                tenant: key.tenant.clone(),
                key: idempotency_key.0,
                operation_id: operation_id.clone(),
            });
            Ok(Some(OperationRef {
                operation_id,
                sandbox: public_sandbox,
                operation: public_operation,
                command: None,
                replayed: false,
            }))
        })
    }

    fn mutate<T>(
        &mut self,
        mutation: impl FnOnce(&mut ControlState) -> Result<T, ControlError>,
    ) -> Result<T, ControlError> {
        let external_sink = self.audit_sink.clone();
        if let Some(state) = self.store.state_mut() {
            if state.version == 0 {
                state.version = STATE_VERSION;
            }
            let prev_audit_len = state.audit_events.len();
            let result = mutation(state)?;
            let emitted = if external_sink.is_some() && state.audit_events.len() > prev_audit_len {
                state.audit_events.drain(prev_audit_len..).collect()
            } else {
                Vec::new()
            };
            state.version = STATE_VERSION;
            state.store_revision = state.store_revision.saturating_add(1);
            if let Some(sink) = external_sink {
                for event in emitted {
                    sink.emit_background(event);
                }
            }
            return Ok(result);
        }
        let before = self.store.load()?.normalized();
        let prev_audit_len = before.audit_events.len();
        let mut state = before.clone();
        let result = mutation(&mut state)?;
        let emitted = if external_sink.is_some() && state.audit_events.len() > prev_audit_len {
            state.audit_events.drain(prev_audit_len..).collect()
        } else {
            Vec::new()
        };
        state.version = STATE_VERSION;
        state.store_revision = state.store_revision.saturating_add(1);
        self.store.commit(&before, &state)?;
        if let Some(sink) = external_sink {
            for event in emitted {
                sink.emit_background(event);
            }
        }
        Ok(result)
    }
}

pub(crate) fn requested_audit_action(kind: OperationKind) -> String {
    format!("operation.{kind:?}.requested").to_ascii_lowercase()
}

pub(crate) fn transitioned_audit_action(kind: OperationKind) -> String {
    format!("operation.{kind:?}.transitioned").to_ascii_lowercase()
}

fn push_operation_requested_audit(state: &mut ControlState, operation: &PersistedOperation) {
    state.next_sequence = state.next_sequence.saturating_add(1);
    state.audit_events.push(AuditEvent {
        event_id: format!("audit-{}", state.next_sequence),
        at_unix_ms: unix_now_ms(),
        tenant: operation.tenant.clone(),
        sandbox: operation.sandbox.clone(),
        action: requested_audit_action(operation.kind),
        actor: "control-plane".into(),
        operation_id: Some(operation.id.clone()),
        details: json!({"phase": operation.phase}),
    });
}

pub(crate) const fn sandbox_state_wire_str(state: SandboxStateWire) -> &'static str {
    match state {
        SandboxStateWire::Creating => "Creating",
        SandboxStateWire::Dormant => "Dormant",
        SandboxStateWire::Running => "Running",
        SandboxStateWire::Paused => "Paused",
        SandboxStateWire::Stopping => "Stopping",
        SandboxStateWire::Stopped => "Stopped",
        SandboxStateWire::Failed => "Failed",
    }
}

pub(crate) fn metering_state_transition_details(
    observed: SandboxStateWire,
    vcpu_count: u8,
    memory_mib: u32,
    generation: u64,
    fence_token: u64,
) -> serde_json::Value {
    json!({
        "observed": sandbox_state_wire_str(observed),
        "vcpu_count": vcpu_count,
        "memory_mib": memory_mib,
        "generation": generation,
        "fence_token": fence_token,
    })
}

fn push_operation_transitioned_audit(state: &mut ControlState, operation: &PersistedOperation) {
    push_operation_transitioned_audit_at(state, operation, unix_now_ms());
}

fn push_operation_transitioned_audit_at(
    state: &mut ControlState,
    operation: &PersistedOperation,
    at_unix_ms: u64,
) {
    state.next_sequence = state.next_sequence.saturating_add(1);
    state.audit_events.push(AuditEvent {
        event_id: format!("audit-{}", state.next_sequence),
        at_unix_ms,
        tenant: operation.tenant.clone(),
        sandbox: operation.sandbox.clone(),
        action: transitioned_audit_action(operation.kind),
        actor: "control-plane".into(),
        operation_id: Some(operation.id.clone()),
        details: json!({"phase": operation.phase, "error": operation.error}),
    });
}

#[allow(clippy::too_many_arguments)]
fn push_metering_state_transition_audit(
    state: &mut ControlState,
    tenant: &str,
    sandbox: &str,
    operation_id: Option<String>,
    observed: SandboxStateWire,
    vcpu_count: u8,
    memory_mib: u32,
    generation: u64,
    fence_token: u64,
    at_unix_ms: u64,
) {
    state.next_sequence = state.next_sequence.saturating_add(1);
    state.audit_events.push(AuditEvent {
        event_id: format!("audit-{}", state.next_sequence),
        at_unix_ms,
        tenant: tenant.to_owned(),
        sandbox: sandbox.to_owned(),
        action: METERING_STATE_TRANSITION_ACTION.to_owned(),
        actor: "control-plane".into(),
        operation_id,
        details: metering_state_transition_details(
            observed,
            vcpu_count,
            memory_mib,
            generation,
            fence_token,
        ),
    });
}

impl ControlState {
    fn next_operation_id(&mut self) -> String {
        self.next_sequence = self.next_sequence.saturating_add(1);
        format!("op-{}", self.next_sequence)
    }
}

impl PersistedSandbox {
    fn new(key: &SandboxKey, spec: &SandboxSpec, now: u64, policy: SandboxPolicy) -> Self {
        Self {
            tenant: key.tenant.clone(),
            sandbox: key.sandbox.as_str().to_owned(),
            spec: PersistedSpec::from_spec(spec),
            desired: DesiredState::Running,
            observed: SandboxStateWire::Creating,
            runtime_generation: 1,
            fence_token: 0,
            assigned_node: None,
            checkpoint: None,
            lease: LeaseRecord::from_spec(spec, now),
            revision: 1,
            policy,
            last_activity_unix_ms: now,
            pending_assignment: false,
            restore_outcome: None,
        }
    }

    fn to_public(&self) -> Result<SandboxRecord, ControlError> {
        let sandbox = SandboxId::new(self.sandbox.clone())
            .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?;
        let assigned_node = self.assigned_node.clone().map(NodeId::new).transpose()?;
        Ok(SandboxRecord {
            key: SandboxKey::new(self.tenant.clone(), sandbox)?,
            spec: self.spec.to_spec()?,
            desired: self.desired,
            observed: self.observed.into(),
            runtime_generation: self.runtime_generation,
            fence_token: self.fence_token,
            assigned_node,
            checkpoint: self.checkpoint.clone(),
            lease: self.lease.clone(),
            revision: self.revision,
            policy: self.policy.clone(),
            last_activity_unix_ms: self.last_activity_unix_ms,
        })
    }
}

impl PersistedSpec {
    fn from_spec(spec: &SandboxSpec) -> Self {
        Self {
            image_ref: spec.image_ref.clone(),
            vcpu_count: spec.vcpu_count,
            memory_mib: spec.memory_mib,
            hard_ttl_ms: spec.hard_ttl.map(duration_ms),
            lease_ttl_ms: spec.lease_ttl.map(duration_ms),
            renewal_window_ms: duration_ms(spec.renewal_window),
        }
    }

    fn to_spec(&self) -> Result<SandboxSpec, ControlError> {
        let spec = SandboxSpec {
            image_ref: self.image_ref.clone(),
            vcpu_count: self.vcpu_count,
            memory_mib: self.memory_mib,
            hard_ttl: self.hard_ttl_ms.map(std::time::Duration::from_millis),
            lease_ttl: self.lease_ttl_ms.map(std::time::Duration::from_millis),
            renewal_window: std::time::Duration::from_millis(self.renewal_window_ms),
        };
        spec.validate()
            .map_err(|error| ControlError::InvalidSpec(error.to_string()))?;
        Ok(spec)
    }
}

fn duration_ms(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl PersistedOperation {
    fn to_public(&self) -> Result<Operation, ControlError> {
        Ok(Operation {
            id: self.id.clone(),
            kind: self.kind,
            sandbox: SandboxKey::new(
                self.tenant.clone(),
                SandboxId::new(self.sandbox.clone())
                    .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
            )?,
            phase: self.phase,
            generation: self.generation,
            fence_token: self.fence_token,
            error: self.error.clone(),
        })
    }
}

fn find_sandbox<'a>(
    state: &'a ControlState,
    key: &SandboxKey,
) -> Result<&'a PersistedSandbox, ControlError> {
    state
        .sandboxes
        .iter()
        .find(|sandbox| sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str())
        .ok_or_else(|| ControlError::NotFound(key.clone()))
}

fn find_sandbox_mut<'a>(
    state: &'a mut ControlState,
    key: &SandboxKey,
) -> Result<&'a mut PersistedSandbox, ControlError> {
    state
        .sandboxes
        .iter_mut()
        .find(|sandbox| sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str())
        .ok_or_else(|| ControlError::NotFound(key.clone()))
}

pub(crate) fn is_assignable_sandbox_state(observed: SandboxStateWire) -> bool {
    mabox_core::fsm::sandbox::is_assignable_sandbox_state(observed.into())
}

pub(crate) fn map_node_event_fsm_error(
    err: mabox_core::fsm::sandbox::SandboxFsmError,
    next: SandboxStateWire,
) -> ControlError {
    match err {
        mabox_core::fsm::sandbox::SandboxFsmError::CannotDormantWithDirtyRam => {
            ControlError::InvalidNodeState(
                "cannot transition directly from Paused to Dormant; resume or discard memory checkpoint first"
                    .into(),
            )
        }
        mabox_core::fsm::sandbox::SandboxFsmError::IllegalTransition {
            from: SandboxState::Stopped,
            ..
        } => ControlError::InvalidNodeState(format!(
            "cannot transition terminal Stopped sandbox to {next:?}"
        )),
        mabox_core::fsm::sandbox::SandboxFsmError::IllegalTransition {
            from: SandboxState::Failed,
            ..
        } => ControlError::InvalidNodeState(format!(
            "cannot transition Failed sandbox directly to {next:?}; assign/restore or destroy first"
        )),
        other => ControlError::InvalidNodeState(format!("invalid node event transition: {other:?}")),
    }
}

pub(crate) fn sandbox_blocks_node_drain(sandbox: &PersistedSandbox) -> bool {
    mabox_core::fsm::rollout::is_sandbox_blocking_node_delete(
        sandbox.observed.into(),
        sandbox.checkpoint.is_some(),
    )
}

pub(crate) fn extract_live_disk_snapshot_metadata(
    command: Option<&NodeCommandKind>,
) -> BTreeMap<String, String> {
    match command {
        Some(NodeCommandKind::LiveDiskSnapshot { metadata, .. }) => metadata.clone(),
        _ => BTreeMap::new(),
    }
}

pub(crate) const fn is_lifecycle_command_op(kind: OperationKind) -> bool {
    matches!(
        kind,
        OperationKind::Pause
            | OperationKind::Snapshot
            | OperationKind::LiveDiskSnapshot
            | OperationKind::Resume
            | OperationKind::Destroy
    )
}

fn fail_building_templates_for_node(
    templates: &mut [TemplateRecord],
    node_id: &str,
    reason: &str,
    at_unix_ms: u64,
) {
    for template in templates {
        let _ = fail_active_builds_for_node_on_record(template, node_id, reason, at_unix_ms);
    }
}

fn command_is_valid_for_state(command: &NodeCommandKind, observed: SandboxStateWire) -> bool {
    match command {
        NodeCommandKind::Pause
        | NodeCommandKind::Snapshot { .. }
        | NodeCommandKind::LiveDiskSnapshot { .. } => observed == SandboxStateWire::Running,
        NodeCommandKind::Resume => {
            matches!(
                observed,
                SandboxStateWire::Paused | SandboxStateWire::Dormant
            )
        }
        NodeCommandKind::Destroy => {
            matches!(
                observed,
                SandboxStateWire::Running
                    | SandboxStateWire::Paused
                    | SandboxStateWire::Dormant
                    | SandboxStateWire::Failed
            )
        }
        NodeCommandKind::Start | NodeCommandKind::Restore { .. } => {
            matches!(
                observed,
                SandboxStateWire::Creating | SandboxStateWire::Dormant
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn key(tenant: &str, sandbox: &str) -> SandboxKey {
        SandboxKey::new(tenant, SandboxId::new(sandbox).expect("valid id")).expect("valid key")
    }

    fn spec() -> SandboxSpec {
        SandboxSpec {
            image_ref: "oci://example/base".into(),
            vcpu_count: 2,
            memory_mib: 512,
            hard_ttl: Some(Duration::from_secs(60)),
            lease_ttl: Some(Duration::from_secs(20)),
            renewal_window: Duration::from_secs(5),
        }
    }

    fn create<S: ControlStore>(plane: &mut ControlPlane<S>) -> OperationRef {
        plane
            .create(CreateRequest {
                key: key("t1", "s1"),
                spec: spec(),
                idempotency_key: IdempotencyKey::new("create-1").expect("valid key"),
                now_unix_ms: 100,
            })
            .expect("create")
    }

    #[test]
    fn create_is_idempotent_and_persists() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let first = create(&mut plane);
        let second = plane
            .create(CreateRequest {
                key: key("t1", "s1"),
                spec: spec(),
                idempotency_key: IdempotencyKey::new("create-1").expect("valid key"),
                now_unix_ms: 200,
            })
            .expect("replay");
        assert!(!first.replayed);
        assert!(second.replayed);
        assert_eq!(first.operation_id, second.operation_id);
        assert_eq!(plane.state().expect("state").sandboxes.len(), 1);
    }

    #[test]
    fn sandbox_id_namespace_is_global_across_tenants() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        create(&mut plane);
        let error = plane
            .create(CreateRequest {
                key: key("t2", "s1"),
                spec: spec(),
                idempotency_key: IdempotencyKey::new("create-t2-s1").expect("valid key"),
                now_unix_ms: 100,
            })
            .expect_err("a node-visible sandbox id must not alias another tenant");
        assert!(matches!(error, ControlError::AlreadyExists(key) if key.tenant == "t2"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn policy_is_durable_and_autopause_is_detectable() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let policy = SandboxPolicy {
            profile: None,
            pool: DEFAULT_POOL_ID.into(),
            autopause: AutopausePolicy {
                enabled: true,
                idle_ttl_ms: 50,
                grace_period_ms: 10,
            },
            network: NetworkPolicy {
                default_ingress: NetworkAction::Deny,
                default_egress: NetworkAction::Allow,
                rules: vec![NetworkRule {
                    direction: NetworkDirection::Egress,
                    action: NetworkAction::Allow,
                    cidr: "10.0.0.0/8".into(),
                    port_start: 443,
                    port_end: 443,
                    protocol: "tcp".into(),
                }],
                ..NetworkPolicy::default()
            },
            vaults: vec![VaultRef {
                name: "runtime".into(),
                secret_ref: "secret/data/runtime".into(),
                mount_path: "/run/secrets/runtime".into(),
                read_only: true,
            }],
            mounts: vec![MountSpec {
                name: "workspace".into(),
                source: "oss://bucket/workspace".into(),
                mount_path: "/workspace".into(),
                read_only: false,
                ..MountSpec::default()
            }],
            secrets: Vec::new(),
            ..SandboxPolicy::default()
        };
        let created = plane
            .create_with_policy(
                CreateRequest {
                    key: key("t1", "s1"),
                    spec: spec(),
                    idempotency_key: IdempotencyKey::new("create-policy").expect("key"),
                    now_unix_ms: 100,
                },
                policy.clone(),
            )
            .expect("create");
        assert_eq!(created.sandbox.policy, policy);
        let node = NodeId::new("node-a").expect("node");
        plane
            .heartbeat(node.clone(), 4, 4096, 100)
            .expect("heartbeat");
        let assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-policy").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment.operation_id,
                    sandbox: "s1".into(),
                    generation: assignment.generation,
                    fence_token: assignment.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("running");
        assert_eq!(plane.autopause_due(149).expect("due").len(), 0);
        assert_eq!(plane.autopause_due(150).expect("due").len(), 1);
        assert_eq!(
            plane
                .reconcile_autopause(150)
                .expect("grace window remains open")
                .len(),
            0
        );
        let autopause = plane.reconcile_autopause(160).expect("autopause operation");
        assert_eq!(autopause.len(), 1);
        assert_eq!(autopause[0].operation.kind, OperationKind::Snapshot);
        assert!(
            plane
                .reconcile_autopause(161)
                .expect("autopause is idempotent while pending")
                .iter()
                .all(|operation| operation.replayed)
        );
        let audit = plane
            .record_audit(
                "t1",
                "s1",
                "autopause_due",
                "controller",
                150,
                None,
                serde_json::json!({"grace_period_ms": 10}),
            )
            .expect("audit");
        assert_eq!(
            plane.audit_events().expect("audit list").last(),
            Some(&audit)
        );
    }

    #[test]
    fn policy_validation_rejects_unsafe_mount_and_autopause_values() {
        let mut invalid = SandboxPolicy::default();
        invalid.autopause.enabled = true;
        assert!(invalid.validate().is_err());
        invalid.autopause.idle_ttl_ms = 1;
        invalid.mounts.push(MountSpec {
            name: "workspace".into(),
            source: "oss://bucket".into(),
            mount_path: "relative/path".into(),
            read_only: true,
            ..MountSpec::default()
        });
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn exec_is_durable_fenced_and_idempotent() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        let node = NodeId::new("node-a").expect("node");
        plane
            .heartbeat(node.clone(), 4, 4096, 100)
            .expect("heartbeat");
        let assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment.operation_id,
                    sandbox: "s1".into(),
                    generation: assignment.generation,
                    fence_token: assignment.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("running event");
        let request = ExecRequest {
            request_id: 7,
            program: "/bin/echo".into(),
            args: vec!["hello".into()],
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: None,
        };
        let operation = plane
            .exec(
                &key("t1", "s1"),
                3,
                IdempotencyKey::new("exec-1").expect("key"),
                request.clone(),
            )
            .expect("exec");
        assert!(!operation.replayed);
        assert_eq!(plane.pending_node_execs(&node).expect("pending").len(), 1);
        let replay = plane
            .exec(
                &key("t1", "s1"),
                3,
                IdempotencyKey::new("exec-1").expect("key"),
                request,
            )
            .expect("replay");
        assert!(replay.replayed);
        let result = plane
            .apply_node_exec_result(
                &key("t1", "s1"),
                NodeExecResult {
                    operation_id: operation.operation_id.clone(),
                    sandbox: "s1".into(),
                    generation: operation.request.generation,
                    fence_token: operation.request.fence_token,
                    request_id: 7,
                    stdout: b"hello\n".to_vec(),
                    stderr: Vec::new(),
                    exit_code: 0,
                    error: None,
                    attestation: None,
                },
            )
            .expect("result");
        assert_eq!(result.exit_code, Some(0));
        assert_eq!(plane.pending_node_execs(&node).expect("empty").len(), 0);
        assert_eq!(plane.state().expect("state").operations.len(), 3);
    }

    #[test]
    fn stale_node_event_is_rejected_without_mutating_state() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        plane
            .heartbeat(NodeId::new("node-a").expect("node"), 8, 16_384, 100)
            .expect("heartbeat");
        let command = plane
            .assign_node(
                &key("t1", "s1"),
                &NodeId::new("node-a").expect("node"),
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        let stale = NodeEvent {
            operation_id: command.operation_id.clone(),
            sandbox: "s1".into(),
            generation: command.generation,
            fence_token: command.fence_token.saturating_sub(1),
            observed: SandboxStateWire::Running,
            checkpoint: None,
            error: None,
            attestation: None,
        };
        assert!(matches!(
            plane.apply_node_event(&key("t1", "s1"), stale),
            Err(ControlError::StaleFence { .. })
        ));
        assert_eq!(
            plane.get(&key("t1", "s1")).expect("get").observed,
            SandboxState::Creating
        );
    }

    #[test]
    fn assignment_and_pause_requests_are_idempotent() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        plane
            .heartbeat(NodeId::new("node-a").expect("node"), 8, 16_384, 100)
            .expect("heartbeat");
        let node = NodeId::new("node-a").expect("node");
        let assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        let replayed_assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("replay assignment");
        assert_eq!(assignment, replayed_assignment);
        let pending = plane
            .pending_node_commands(&node)
            .expect("pending commands");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].tenant, "t1");
        assert_eq!(pending[0].request.command, assignment);
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment.operation_id.clone(),
                    sandbox: "s1".into(),
                    generation: assignment.generation,
                    fence_token: assignment.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("start event");
        assert_eq!(
            plane
                .pending_node_commands(&node)
                .expect("no pending commands")
                .len(),
            0
        );
        let running = plane.get(&key("t1", "s1")).expect("running");
        let paused = plane
            .pause(
                &key("t1", "s1"),
                running.revision,
                IdempotencyKey::new("pause-1").expect("key"),
                "checkpoint-1",
            )
            .expect("pause request");
        let replayed_pause = plane
            .pause(
                &key("t1", "s1"),
                1,
                IdempotencyKey::new("pause-1").expect("key"),
                "different-checkpoint",
            )
            .expect("replay pause");
        assert_eq!(paused.operation_id, replayed_pause.operation_id);
        assert_eq!(paused.command, replayed_pause.command);
        assert!(replayed_pause.replayed);
        assert_eq!(paused.sandbox.desired, DesiredState::Paused);
        assert_eq!(
            paused.command,
            Some(NodeCommand {
                operation_id: paused.operation_id.clone(),
                sandbox: "s1".into(),
                generation: 1,
                fence_token: 1,
                kind: NodeCommandKind::Snapshot {
                    checkpoint_id: "checkpoint-1".into(),
                },
            })
        );
    }

    #[test]
    fn renewal_stops_at_hard_deadline() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        let renewed = plane
            .renew_lease(&key("t1", "s1"), created.sandbox.revision, 100_000, 5_000)
            .expect("renew before hard deadline");
        assert_eq!(renewed.lease.expires_at_unix_ms, Some(60_100));
        assert!(matches!(
            plane.renew_lease(&key("t1", "s1"), renewed.revision, 1, 60_100),
            Err(ControlError::LeaseHardExpired)
        ));
    }

    #[test]
    fn fork_shares_checkpoint_reference_and_gets_new_generation() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        plane
            .heartbeat(NodeId::new("node-a").expect("node"), 8, 16_384, 100)
            .expect("heartbeat");
        let command = plane
            .assign_node(
                &key("t1", "s1"),
                &NodeId::new("node-a").expect("node"),
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: command.operation_id,
                    sandbox: "s1".into(),
                    generation: command.generation,
                    fence_token: command.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "s1".into(),
                        checkpoint_id: "cp-1".into(),
                    }),
                    error: None,
                    attestation: None,
                },
            )
            .expect("event");
        let forked = plane
            .fork(
                &key("t1", "s1"),
                key("t1", "s2"),
                IdempotencyKey::new("fork-1").expect("key"),
                200,
            )
            .expect("fork");
        assert_eq!(
            forked.sandbox.checkpoint,
            Some(CheckpointRef {
                source_sandbox: "s1".into(),
                checkpoint_id: "cp-1".into()
            })
        );
        assert_eq!(forked.sandbox.runtime_generation, 2);
        assert_eq!(forked.sandbox.fence_token, 0);
        assert_eq!(forked.operation.kind, OperationKind::Fork);
        assert_eq!(forked.operation.phase, OperationPhase::Succeeded);
        assert!(forked.command.is_none());
        let child_command = plane
            .assign_node(
                &key("t1", "s2"),
                &NodeId::new("node-a").expect("node"),
                forked.sandbox.revision,
                IdempotencyKey::new("assign-child").expect("key"),
            )
            .expect("child assignment");
        assert!(matches!(
            child_command.kind,
            NodeCommandKind::Restore {
                checkpoint: CheckpointRef {
                    source_sandbox,
                    checkpoint_id
                }
            } if source_sandbox == "s1" && checkpoint_id == "cp-1"
        ));
    }

    #[test]
    fn cross_tenant_fork_cannot_alias_an_existing_sandbox_namespace() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        let node = NodeId::new("node-a").expect("node");
        plane
            .heartbeat(node.clone(), 8, 16_384, 100)
            .expect("heartbeat");
        let command = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-source").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: command.operation_id,
                    sandbox: "s1".into(),
                    generation: command.generation,
                    fence_token: command.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "s1".into(),
                        checkpoint_id: "cp-1".into(),
                    }),
                    error: None,
                    attestation: None,
                },
            )
            .expect("checkpoint event");
        let error = plane
            .fork(
                &key("t1", "s1"),
                key("t2", "s1"),
                IdempotencyKey::new("fork-t2-s1").expect("key"),
                200,
            )
            .expect_err("a cross-tenant child must not alias the source id");
        assert!(matches!(error, ControlError::AlreadyExists(key) if key.tenant == "t2"));
    }

    #[test]
    fn failed_restore_can_retry_on_another_node_with_a_fresh_fence() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        let source_node = NodeId::new("node-a").expect("node");
        let target_node = NodeId::new("node-b").expect("node");
        plane
            .heartbeat(source_node.clone(), 8, 16_384, 100)
            .expect("heartbeat");
        plane
            .heartbeat(target_node.clone(), 8, 16_384, 100)
            .expect("heartbeat");
        let start = plane
            .assign_node(
                &key("t1", "s1"),
                &source_node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-source").expect("key"),
            )
            .expect("assign source");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: start.operation_id,
                    sandbox: "s1".into(),
                    generation: start.generation,
                    fence_token: start.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "s1".into(),
                        checkpoint_id: "cp-1".into(),
                    }),
                    error: None,
                    attestation: None,
                },
            )
            .expect("checkpoint event");
        let fork = plane
            .fork(
                &key("t1", "s1"),
                key("t1", "s2"),
                IdempotencyKey::new("fork-1").expect("key"),
                200,
            )
            .expect("fork");
        let first_restore = plane
            .assign_node(
                &key("t1", "s2"),
                &target_node,
                fork.sandbox.revision,
                IdempotencyKey::new("assign-child-1").expect("key"),
            )
            .expect("assign child");
        plane
            .apply_node_event(
                &key("t1", "s2"),
                NodeEvent {
                    operation_id: first_restore.operation_id,
                    sandbox: "s2".into(),
                    generation: first_restore.generation,
                    fence_token: first_restore.fence_token,
                    observed: SandboxStateWire::Failed,
                    checkpoint: None,
                    error: Some("target node lost the artifact".into()),
                    attestation: None,
                },
            )
            .expect("failed restore event");
        let failed = plane.get(&key("t1", "s2")).expect("failed child");
        assert_eq!(failed.observed, SandboxState::Failed);
        let retry = plane
            .assign_node(
                &key("t1", "s2"),
                &source_node,
                failed.revision,
                IdempotencyKey::new("assign-child-2").expect("key"),
            )
            .expect("retry restore");
        assert!(retry.fence_token > first_restore.fence_token);
        assert!(matches!(retry.kind, NodeCommandKind::Restore { .. }));
        assert_eq!(
            plane.get(&key("t1", "s2")).expect("retrying").observed,
            SandboxState::Creating
        );
    }

    #[test]
    fn rejects_pause_when_sandbox_is_not_running() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        plane
            .heartbeat(NodeId::new("node-a").expect("node"), 8, 16_384, 100)
            .expect("heartbeat");
        let node = NodeId::new("node-a").expect("node");
        let assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment.operation_id,
                    sandbox: "s1".into(),
                    generation: assignment.generation,
                    fence_token: assignment.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("running event");
        let record = plane.get(&key("t1", "s1")).expect("record");
        let pause = plane.pause(
            &key("t1", "s1"),
            record.revision,
            IdempotencyKey::new("pause-1").expect("key"),
            "cp-1",
        );
        assert!(pause.is_ok());
        let pause = pause.expect("pause request");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: pause.operation_id,
                    sandbox: "s1".into(),
                    generation: pause.operation.generation,
                    fence_token: pause.operation.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "s1".into(),
                        checkpoint_id: "cp-1".into(),
                    }),
                    error: None,
                    attestation: None,
                },
            )
            .expect("paused event");
        let record = plane.get(&key("t1", "s1")).expect("record");
        let duplicate = plane.pause(
            &key("t1", "s1"),
            record.revision,
            IdempotencyKey::new("pause-2").expect("key"),
            "cp-2",
        );
        assert!(duplicate.is_err());
    }

    #[test]
    fn destroy_releases_node_assignment_after_stopped_event() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        let node = NodeId::new("node-a").expect("node");
        plane
            .heartbeat(node.clone(), 8, 16_384, 100)
            .expect("heartbeat");
        let assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment.operation_id,
                    sandbox: "s1".into(),
                    generation: assignment.generation,
                    fence_token: assignment.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("running event");
        let running = plane.get(&key("t1", "s1")).expect("running");
        let destroy = plane
            .destroy(
                &key("t1", "s1"),
                running.revision,
                IdempotencyKey::new("destroy-1").expect("key"),
            )
            .expect("destroy request");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: destroy.operation_id,
                    sandbox: "s1".into(),
                    generation: destroy.operation.generation,
                    fence_token: destroy.operation.fence_token,
                    observed: SandboxStateWire::Stopped,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("stopped event");
        assert!(
            plane
                .get(&key("t1", "s1"))
                .expect("record")
                .assigned_node
                .is_none()
        );
    }

    #[test]
    fn node_restart_fails_closed_and_releases_running_sandboxes() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        let node = NodeId::new("node-a").expect("node");
        plane
            .heartbeat(node.clone(), 8, 16_384, 100)
            .expect("heartbeat");
        let assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        let assignment_operation_id = assignment.operation_id.clone();
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment.operation_id,
                    sandbox: "s1".into(),
                    generation: assignment.generation,
                    fence_token: assignment.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("running event");
        assert_eq!(plane.reconcile_node_restart(&node).expect("reconcile"), 1);
        let record = plane.get(&key("t1", "s1")).expect("record");
        assert_eq!(record.observed, SandboxState::Failed);
        assert_eq!(record.desired, DesiredState::Stopped);
        assert!(record.assigned_node.is_none());
        assert!(matches!(
            plane.apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment_operation_id,
                    sandbox: "s1".into(),
                    generation: 1,
                    fence_token: 1,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            ),
            Err(ControlError::StaleFence { .. })
        ));
    }

    #[test]
    fn file_store_recovers_state_after_reopen() {
        let path = std::env::temp_dir().join(format!("mabox-control-{}.json", std::process::id()));
        let _ = fs::remove_file(&path);
        let mut plane = ControlPlane::new(FileStore::new(&path));
        create(&mut plane);
        let reopened = ControlPlane::new(FileStore::new(&path));
        assert_eq!(
            reopened.get(&key("t1", "s1")).expect("recovered").revision,
            1
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn node_frame_round_trips_apply_request() {
        let request = NodeApplyRequest {
            command: NodeCommand {
                operation_id: "op-1".into(),
                sandbox: "sandbox-1".into(),
                generation: 2,
                fence_token: 3,
                kind: NodeCommandKind::Start,
            },
            spec: NodeSpec::from_spec(&spec()),
            peer_hints: Vec::new(),
            local_only_checkpoint: false,
            eager_peer_handoff: false,
        };
        let message = NodeWireMessage::Apply(request);
        let mut bytes = Vec::new();
        write_node_frame(&mut bytes, &message).expect("frame should encode");
        let decoded = read_node_frame(&mut bytes.as_slice())
            .expect("frame should decode")
            .expect("frame should be present");
        assert_eq!(decoded, message);
    }

    #[test]
    fn node_frame_rejects_oversized_payloads() {
        let message = NodeWireMessage::Error {
            message: "x".repeat(MAX_NODE_FRAME_BYTES),
        };
        let error = write_node_frame(&mut Vec::new(), &message).expect_err("frame is too large");
        assert!(matches!(error, NodeWireError::FrameTooLarge(_)));
    }

    #[test]
    fn postgres_tls_rewrites_verify_modes_for_driver_and_maps_policy() {
        let ca = OsStr::new("/etc/mabox/ca.crt");

        let (uri_full, verify_full) = prepare_postgres_connection(
            "postgresql://mabox:s3cret@34.120.1.2:5432/mabox?connect_timeout=5&sslmode=verify-full&application_name=mabox",
            Some(ca),
        )
        .expect("verify-full URI should succeed");
        assert_eq!(
            uri_full,
            "postgresql://mabox:s3cret@34.120.1.2:5432/mabox?connect_timeout=5&sslmode=require&application_name=mabox"
        );
        assert_eq!(verify_full, PostgresTlsVerify::VerifyFull);
        assert!(uri_full.parse::<postgres::Config>().is_ok());

        let (uri_ca, verify_ca) = prepare_postgres_connection(
            "postgres://mabox@db.example/mabox?SSLMODE=VERIFY-CA",
            Some(ca),
        )
        .expect("verify-ca URI should succeed");
        assert_eq!(uri_ca, "postgres://mabox@db.example/mabox?sslmode=require");
        assert_eq!(verify_ca, PostgresTlsVerify::VerifyCa);
        assert!(uri_ca.parse::<postgres::Config>().is_ok());

        let (kv_full, kv_verify) = prepare_postgres_connection(
            "host=34.120.1.2 user=mabox dbname=mabox sslmode='verify-full'",
            Some(ca),
        )
        .expect("verify-full key-value DSN should succeed");
        assert_eq!(
            kv_full,
            "host=34.120.1.2 user=mabox dbname=mabox sslmode='require'"
        );
        assert_eq!(kv_verify, PostgresTlsVerify::VerifyFull);
        assert!(kv_full.parse::<postgres::Config>().is_ok());

        let (_, require_no_ca) = prepare_postgres_connection(
            "postgresql://mabox@db.example/mabox?sslmode=require",
            None,
        )
        .expect("require without CA");
        assert_eq!(require_no_ca, PostgresTlsVerify::None);

        let (_, require_with_ca) = prepare_postgres_connection(
            "postgresql://mabox@db.example/mabox?sslmode=require",
            Some(ca),
        )
        .expect("require with CA");
        assert_eq!(require_with_ca, PostgresTlsVerify::VerifyCa);

        let (_, disable_mode) = prepare_postgres_connection(
            "postgresql://mabox@127.0.0.1/mabox?sslmode=disable",
            Some(ca),
        )
        .expect("disable mode");
        assert_eq!(disable_mode, PostgresTlsVerify::None);

        let err =
            prepare_postgres_connection("postgresql://mabox@db.example/mabox?sslmode=bogus", None)
                .expect_err("invalid sslmode should fail");
        assert!(err.to_string().contains("unsupported PostgreSQL sslmode"));
    }

    #[test]
    fn runtime_profile_catalog_builtins_overlay_and_validation() {
        let catalog = ProfileCatalog::builtin();
        assert_eq!(catalog.list().len(), 7);
        let rl = catalog.get("rl").expect("rl preset");
        assert!(rl.default_ephemeral);
        assert_eq!(rl.default_autopause_idle_ttl_ms, None);
        assert!(rl.track_dirty_pages);
        assert_eq!(rl.drive_io_engine, Some(ProfileDriveIoEngine::Async));
        assert_eq!(rl.rootfs_cache_type, Some(ProfileDriveCacheType::Unsafe));
        let micro = catalog.get("micro-tool").expect("micro-tool preset");
        assert!(!micro.track_dirty_pages);
        assert_eq!(micro.default_network_egress, Some(NetworkAction::Deny));
        assert_eq!(micro.max_vcpu_count, Some(2));
        assert_eq!(micro.max_memory_mib, Some(512));
        assert_eq!(micro.drive_io_engine, None);
        assert_eq!(micro.rootfs_cache_type, None);
        assert_eq!(micro.huge_pages, None);

        let coding = catalog.get("coding-agent").expect("coding-agent preset");
        assert!(coding.track_dirty_pages);
        assert!(coding.evict_on_pause);
        assert!(coding.prefer_uffd);
        assert_eq!(coding.balloon_mib, Some(512));
        assert_eq!(coding.drive_io_engine, None);
        assert_eq!(coding.rootfs_cache_type, None);
        assert_eq!(coding.huge_pages, None);

        let overlay = ProfileCatalog::from_json_overlay(
            r#"[{
                "name": "python-fast",
                "description": "Trimmed Python golden snapshot profile",
                "rootfs_ref": "/artifacts/python.ext4",
                "kernel_ref": "/artifacts/vmlinux-micro",
                "golden_snapshot": {
                    "source_sandbox": "golden-python",
                    "checkpoint_id": "v1"
                },
                "boot_args": "reboot=k panic=1 pci=off quiet init=/usr/local/bin/mabox-guest-agent",
                "default_vcpu_count": 1,
                "default_memory_mib": 256,
                "max_vcpu_count": 2,
                "max_memory_mib": 512,
                "track_dirty_pages": false,
                "evict_on_pause": true,
                "prefer_uffd": true,
                "required_capabilities": ["vsock", "urandom"]
            }]"#,
        )
        .expect("valid JSON overlay");
        let py = overlay.get("python-fast").expect("custom profile");
        assert_eq!(py.rootfs_ref.as_deref(), Some("/artifacts/python.ext4"));
        assert_eq!(
            py.golden_snapshot
                .as_ref()
                .map(|g| g.checkpoint_id.as_str()),
            Some("v1")
        );

        // Rejects path traversal, relative rootfs, and invalid profile names.
        assert!(
            ProfileCatalog::from_json_overlay(
                r#"[{"name":"../escape","default_vcpu_count":1,"default_memory_mib":256}]"#
            )
            .is_err()
        );
        assert!(
            ProfileCatalog::from_json_overlay(
                r#"[{"name":"bad-rootfs","rootfs_ref":"relative/rootfs.ext4","default_vcpu_count":1,"default_memory_mib":256}]"#
            )
            .is_err()
        );
        assert!(
            ProfileCatalog::from_json_overlay(
                r#"[{"name":"bad-kernel","kernel_ref":"/opt/../etc/passwd","default_vcpu_count":1,"default_memory_mib":256}]"#
            )
            .is_err()
        );

        let mut policy = SandboxPolicy {
            profile: Some("coding-agent".to_owned()),
            ..SandboxPolicy::default()
        };
        policy.validate().expect("valid profile name");
        let encoded = serde_json::to_string(&policy).expect("serialize");
        let decoded: SandboxPolicy = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, policy);

        policy.profile = Some("Bad Uppercase!".to_owned());
        assert!(policy.validate().is_err());
    }

    #[test]
    fn network_host_policy_validation_and_backwards_compat() {
        let mut policy = SandboxPolicy::default();
        policy.network.allowed_hosts = vec![
            "api.openai.com".to_owned(),
            "*.github.com".to_owned(),
            "localhost".to_owned(),
        ];
        policy.network.blocked_hosts = vec!["169.254.169.254".to_owned(), "*.internal".to_owned()];
        policy.network.allow_private_ips = true;
        policy.validate().expect("valid host patterns");

        let encoded = serde_json::to_string(&policy).expect("serialize");
        let decoded: SandboxPolicy = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, policy);

        // Legacy JSON without allowed_hosts/blocked_hosts/allow_private_ips decodes cleanly.
        let legacy: NetworkPolicy = serde_json::from_str(
            r#"{"default_ingress":"Deny","default_egress":"Allow","rules":[]}"#,
        )
        .expect("legacy network policy");
        assert_eq!(legacy, NetworkPolicy::default());
        let legacy_reencoded = serde_json::to_string(&legacy).expect("re-encode");
        assert!(!legacy_reencoded.contains("allowed_hosts"));
        assert!(!legacy_reencoded.contains("blocked_hosts"));
        assert!(!legacy_reencoded.contains("allow_private_ips"));
        assert!(!legacy_reencoded.contains("\"mode\""));
        assert!(!legacy.uses_tap_networking());

        // Tap mode & L3 CIDR rule validation (including injection rejection).
        let mut tap_policy = SandboxPolicy::default();
        tap_policy.network.mode = NetworkMode::Tap;
        tap_policy.network.rules = vec![
            NetworkRule {
                direction: NetworkDirection::Egress,
                action: NetworkAction::Allow,
                cidr: "140.82.112.0/20".to_owned(),
                port_start: 22,
                port_end: 22,
                protocol: "tcp".to_owned(),
            },
            NetworkRule {
                direction: NetworkDirection::Egress,
                action: NetworkAction::Allow,
                cidr: "2001:db8::/32".to_owned(),
                port_start: 0,
                port_end: 0,
                protocol: "icmpv6".to_owned(),
            },
        ];
        assert!(tap_policy.network.uses_tap_networking());
        tap_policy.validate().expect("valid tap network policy");

        for (bad_cidr, bad_proto, p_start, p_end) in [
            ("not-an-ip/24", "tcp", 443, 443),
            ("1.2.3.4/33", "tcp", 443, 443),
            ("1.2.3.4/24; drop", "tcp", 443, 443),
            ("1.2.3.4/32", "gre", 0, 0),
            ("1.2.3.4/32", "icmp", 80, 80),
            ("1.2.3.4/32", "tcp", 443, 80),
        ] {
            let mut bad_p = SandboxPolicy::default();
            bad_p.network.rules = vec![NetworkRule {
                direction: NetworkDirection::Egress,
                action: NetworkAction::Allow,
                cidr: bad_cidr.to_owned(),
                port_start: p_start,
                port_end: p_end,
                protocol: bad_proto.to_owned(),
            }];
            assert!(
                bad_p.validate().is_err(),
                "expected invalid network rule ({bad_cidr}, {bad_proto}, {p_start}..={p_end}) to fail"
            );
        }

        for bad in [
            "",
            "   ",
            "https://api.openai.com",
            "api.openai.com/v1",
            "bad host.com",
            "bad\nhost.com",
            "*",
            "*.",
            "foo.*.com",
            "*.*.com",
            ".leading.com",
            "trailing.com.",
            "-bad.com",
            "bad-.com",
        ] {
            let mut p = SandboxPolicy::default();
            p.network.allowed_hosts = vec![bad.to_owned()];
            assert!(
                p.validate().is_err(),
                "expected allowed_hosts {bad:?} to fail"
            );

            let mut p2 = SandboxPolicy::default();
            p2.network.blocked_hosts = vec![bad.to_owned()];
            assert!(
                p2.validate().is_err(),
                "expected blocked_hosts {bad:?} to fail"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn secret_binding_validation_and_deterministic_placeholder_generation() {
        let policy = SandboxPolicy {
            secrets: vec![
                SecretBinding {
                    env_name: "OPENAI_API_KEY".to_owned(),
                    placeholder: String::new(),
                    allowed_hosts: vec!["api.openai.com".to_owned(), "*.openai.com".to_owned()],
                    secret_ref: "gcp://secrets/openai".to_owned(),
                },
                SecretBinding {
                    env_name: "GITHUB_TOKEN".to_owned(),
                    placeholder: "custom_placeholder_token".to_owned(),
                    allowed_hosts: vec!["api.github.com".to_owned()],
                    secret_ref: "gcp://secrets/github".to_owned(),
                },
            ],
            ..SandboxPolicy::default()
        };
        policy.validate().expect("valid secret bindings");

        let mut plane = ControlPlane::new(MemoryStore::default());
        let req = CreateRequest {
            key: key("t-sec", "sb-sec"),
            spec: spec(),
            idempotency_key: IdempotencyKey::new("create-sec").expect("idem"),
            now_unix_ms: 1_000,
        };
        let created = plane
            .create_with_policy(req.clone(), policy.clone())
            .expect("create with secrets");
        let generated = &created.sandbox.policy.secrets[0].placeholder;
        assert!(generated.starts_with("mabox_secret_"));
        assert_eq!(generated.len(), "mabox_secret_".len() + 24);
        assert_eq!(
            created.sandbox.policy.secrets[1].placeholder,
            "custom_placeholder_token"
        );

        // Idempotent replay with original empty placeholder must compute the exact same token.
        let replayed = plane
            .create_with_policy(req, policy.clone())
            .expect("idempotent replay with empty placeholder");
        assert!(replayed.replayed);
        assert_eq!(replayed.sandbox.policy, created.sandbox.policy);

        // Calling ensure_secret_placeholders directly is deterministic and idempotent.
        let mut copy = policy.clone();
        copy.ensure_secret_placeholders();
        assert_eq!(copy.secrets[0].placeholder, *generated);
        copy.ensure_secret_placeholders();
        assert_eq!(copy.secrets[0].placeholder, *generated);

        // Rejects empty allowed_hosts.
        let mut bad = SandboxPolicy::default();
        bad.secrets.push(SecretBinding {
            env_name: "API_KEY".to_owned(),
            placeholder: String::new(),
            allowed_hosts: Vec::new(),
            secret_ref: "vault://k".to_owned(),
        });
        assert!(bad.validate().is_err());

        // Rejects invalid env_name.
        for bad_env in ["", "1ABC", "BAD-NAME", "BAD NAME", "BAD.NAME"] {
            let mut p = SandboxPolicy::default();
            p.secrets.push(SecretBinding {
                env_name: bad_env.to_owned(),
                placeholder: String::new(),
                allowed_hosts: vec!["api.example.com".to_owned()],
                secret_ref: "vault://k".to_owned(),
            });
            assert!(
                p.validate().is_err(),
                "expected env_name {bad_env:?} to fail"
            );
        }

        // Rejects duplicate env_name.
        let mut dup = SandboxPolicy::default();
        dup.secrets.push(SecretBinding {
            env_name: "DUP_KEY".to_owned(),
            placeholder: String::new(),
            allowed_hosts: vec!["api.example.com".to_owned()],
            secret_ref: "vault://k1".to_owned(),
        });
        dup.secrets.push(SecretBinding {
            env_name: "DUP_KEY".to_owned(),
            placeholder: String::new(),
            allowed_hosts: vec!["api.other.com".to_owned()],
            secret_ref: "vault://k2".to_owned(),
        });
        assert!(dup.validate().is_err());

        // Rejects empty secret_ref and whitespace/control chars in placeholder.
        let mut empty_ref = SandboxPolicy::default();
        empty_ref.secrets.push(SecretBinding {
            env_name: "VALID_KEY".to_owned(),
            placeholder: String::new(),
            allowed_hosts: vec!["api.example.com".to_owned()],
            secret_ref: "   ".to_owned(),
        });
        assert!(empty_ref.validate().is_err());

        let mut bad_placeholder = SandboxPolicy::default();
        bad_placeholder.secrets.push(SecretBinding {
            env_name: "VALID_KEY".to_owned(),
            placeholder: "has space".to_owned(),
            allowed_hosts: vec!["api.example.com".to_owned()],
            secret_ref: "vault://k".to_owned(),
        });
        assert!(bad_placeholder.validate().is_err());
    }

    #[test]
    fn mount_kinds_write_modes_hide_paths_and_exec_request_round_trip() {
        let mut policy = SandboxPolicy::default();
        policy.mounts.push(MountSpec {
            name: "scratch".into(),
            source: String::new(),
            mount_path: "/tmp/scratch".into(),
            read_only: false,
            kind: MountKind::Memory,
            write_mode: MountWriteMode::ReadWrite,
            hide_paths: Vec::new(),
            ..MountSpec::default()
        });
        policy.mounts.push(MountSpec {
            name: "repo".into(),
            source: "/srv/repo".into(),
            mount_path: "/workspace".into(),
            read_only: false,
            kind: MountKind::Shadow,
            write_mode: MountWriteMode::Ephemeral,
            hide_paths: vec![".env".into(), "secrets/prod.key".into()],
            ..MountSpec::default()
        });
        policy.validate().expect("memory and shadow mounts valid");

        let encoded = serde_json::to_string(&policy).expect("encode policy");
        let decoded: SandboxPolicy = serde_json::from_str(&encoded).expect("decode policy");
        assert_eq!(decoded, policy);

        // HostPath / Shadow still require non-empty source.
        let mut bad_shadow = SandboxPolicy::default();
        bad_shadow.mounts.push(MountSpec {
            name: "shadow-empty".into(),
            source: String::new(),
            mount_path: "/workspace".into(),
            read_only: false,
            kind: MountKind::Shadow,
            write_mode: MountWriteMode::Ephemeral,
            hide_paths: Vec::new(),
            ..MountSpec::default()
        });
        assert!(bad_shadow.validate().is_err());

        // Traversal in hide_paths is rejected.
        let mut bad_hide = SandboxPolicy::default();
        bad_hide.mounts.push(MountSpec {
            name: "repo".into(),
            source: "/srv/repo".into(),
            mount_path: "/workspace".into(),
            read_only: false,
            kind: MountKind::Shadow,
            write_mode: MountWriteMode::ReadOnly,
            hide_paths: vec!["../escape".into()],
            ..MountSpec::default()
        });
        assert!(bad_hide.validate().is_err());

        // Legacy ExecRequest JSON without env/timeout_ms decodes cleanly.
        let legacy_exec: ExecRequest = serde_json::from_str(
            r#"{"request_id":1,"program":"/bin/echo","args":["ok"],"cwd":null}"#,
        )
        .expect("legacy exec request");
        assert!(legacy_exec.env.is_empty());
        assert_eq!(legacy_exec.timeout_ms, None);

        let mut env = BTreeMap::new();
        env.insert("KEY".into(), "VAL".into());
        let rich_exec = ExecRequest {
            request_id: 2,
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "echo $KEY".into()],
            cwd: Some("/workspace".into()),
            env,
            timeout_ms: Some(10_000),
        };
        let encoded_exec = serde_json::to_string(&rich_exec).expect("encode exec");
        let decoded_exec: ExecRequest = serde_json::from_str(&encoded_exec).expect("decode exec");
        assert_eq!(decoded_exec, rich_exec);
    }

    #[test]
    fn node_capacities_and_scheduler_respect_overcommit_paused_release_and_soft_cordon() {
        let mut control = ControlPlane::new(MemoryStore::default());
        let node_a = NodeId::new("node-a").expect("valid node");
        let node_b = NodeId::new("node-b").expect("valid node");
        let node_c = NodeId::new("node-c").expect("valid node");

        // node-a: 16 overcommitted vCPUs, 8192 MiB; node-b: 8 vCPUs, 4096 MiB; node-c: soft-cordoned (0, 0).
        control
            .heartbeat(node_a.clone(), 16, 8192, 1000)
            .expect("hb a");
        control
            .heartbeat(node_b.clone(), 8, 4096, 1000)
            .expect("hb b");
        control.heartbeat(node_c.clone(), 0, 0, 1000).expect("hb c");

        // Assign two active sandboxes to node-a (2 vCPU, 2048 MiB each -> 4 vCPU, 4096 MiB allocated).
        for idx in 1..=2 {
            let key = SandboxKey::new("t", SandboxId::new(format!("sb-{idx}")).expect("id"))
                .expect("key");
            let created = control
                .create(CreateRequest {
                    key: key.clone(),
                    spec: SandboxSpec {
                        image_ref: "/rootfs.ext4".into(),
                        vcpu_count: 2,
                        memory_mib: 2048,
                        hard_ttl: None,
                        lease_ttl: None,
                        renewal_window: Duration::from_secs(30),
                    },
                    idempotency_key: IdempotencyKey::new(format!("create-{idx}")).expect("idem"),
                    now_unix_ms: 1000,
                })
                .expect("create");
            control
                .assign_node(
                    &key,
                    &node_a,
                    created.sandbox.revision,
                    IdempotencyKey::new(format!("assign-{idx}")).expect("idem"),
                )
                .expect("assign");
        }

        let state = control.state().expect("state");
        let caps = state.node_capacities();
        let cap_a = caps.iter().find(|c| c.id == "node-a").expect("node-a");
        let cap_b = caps.iter().find(|c| c.id == "node-b").expect("node-b");
        let cap_c = caps.iter().find(|c| c.id == "node-c").expect("node-c");
        assert_eq!(cap_a.allocated_cpu, 4);
        assert_eq!(cap_a.allocated_memory_mib, 4096);
        assert_eq!(cap_a.available_cpu, 12);
        assert_eq!(cap_a.available_memory_mib, 4096);
        assert!(cap_a.schedulable);
        assert_eq!(cap_b.available_memory_mib, 4096);
        assert!(!cap_c.schedulable);

        // Tie on available memory (4096 MiB) -> picks node-a due to higher available CPU (12 vs 8).
        let picked = state
            .select_node_for_spec(2, 2048, 1000, 60_000)
            .expect("should pick node");
        assert_eq!(picked.id, "node-a");

        // Request exceeding node-b's CPU (10 vCPUs) still fits node-a (12 free).
        let big = state
            .select_node_for_spec(10, 1024, 1000, 60_000)
            .expect("should pick node-a");
        assert_eq!(big.id, "node-a");

        // Soft-cordoned node-c is never picked even for tiny workloads when other nodes are full.
        assert!(state.select_node_for_spec(1, 5000, 1000, 60_000).is_none());
    }

    #[test]
    fn bin_packing_most_loaded_strategy_prefers_active_tightest_fit() {
        assert_eq!(
            SchedulerStrategy::parse(None).expect("default"),
            SchedulerStrategy::LeastLoaded
        );
        assert_eq!(
            SchedulerStrategy::parse(Some("least_loaded")).expect("least"),
            SchedulerStrategy::LeastLoaded
        );
        for alias in [
            "most_loaded",
            "bin_pack",
            "binpack",
            "BIN_PACK",
            "Most_Loaded",
        ] {
            assert_eq!(
                SchedulerStrategy::parse(Some(alias)).expect("alias"),
                SchedulerStrategy::MostLoaded
            );
        }
        assert!(SchedulerStrategy::parse(Some("random")).is_err());

        let mut control = ControlPlane::new(MemoryStore::default());
        let node_empty = NodeId::new("node-a-empty").expect("node");
        let node_light = NodeId::new("node-b-light").expect("node");
        let node_busy = NodeId::new("node-c-busy").expect("node");
        for node in [&node_empty, &node_light, &node_busy] {
            control.heartbeat(node.clone(), 8, 8192, 1_000).expect("hb");
        }

        // Put 1 small sandbox on node_light (2048 MiB used -> 6144 free),
        // and 1 larger sandbox on node_busy (6144 MiB used -> 2048 free).
        // node_empty stays empty (0 active -> 8192 free).
        for (name, node, vcpu, mem) in [
            ("sb-light", &node_light, 1_u8, 2048_u32),
            ("sb-busy", &node_busy, 4_u8, 6144_u32),
        ] {
            let k = key("t1", name);
            let created = control
                .create(CreateRequest {
                    key: k.clone(),
                    spec: SandboxSpec {
                        image_ref: "/rootfs.ext4".into(),
                        vcpu_count: vcpu,
                        memory_mib: mem,
                        hard_ttl: None,
                        lease_ttl: None,
                        renewal_window: Duration::from_secs(30),
                    },
                    idempotency_key: IdempotencyKey::new(format!("c-{name}")).expect("idem"),
                    now_unix_ms: 1_000,
                })
                .expect("create");
            control
                .assign_node(
                    &k,
                    node,
                    created.sandbox.revision,
                    IdempotencyKey::new(format!("a-{name}")).expect("idem"),
                )
                .expect("assign");
        }

        let state = control.state().expect("state");
        // LeastLoaded picks the completely empty node (max available memory = 8192).
        let least = state
            .select_node_for_spec_with_strategy(
                1,
                1024,
                1_000,
                60_000,
                SchedulerStrategy::LeastLoaded,
            )
            .expect("least");
        assert_eq!(least.id, "node-a-empty");

        // MostLoaded packs onto node_busy (active, tightest fit: 2048 free >= 1024).
        let tightest = state
            .select_node_for_spec_with_strategy(
                1,
                1024,
                1_000,
                60_000,
                SchedulerStrategy::MostLoaded,
            )
            .expect("tightest");
        assert_eq!(tightest.id, "node-c-busy");

        // Request needing 4096 MiB doesn't fit on node_busy (2048 free), so MostLoaded
        // prefers already-active node_light (6144 free) over empty node_empty (8192 free)!
        let active_over_empty = state
            .select_node_for_spec_with_strategy(
                2,
                4096,
                1_000,
                60_000,
                SchedulerStrategy::MostLoaded,
            )
            .expect("active over empty");
        assert_eq!(active_over_empty.id, "node-b-light");

        // Request needing 7000 MiB only fits on node_empty -> falls back to empty node.
        let fallback_empty = state
            .select_node_for_spec_with_strategy(
                2,
                7000,
                1_000,
                60_000,
                SchedulerStrategy::MostLoaded,
            )
            .expect("fallback empty");
        assert_eq!(fallback_empty.id, "node-a-empty");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn defrag_plans_and_executes_fenced_two_phase_hot_migration() {
        let mut control = ControlPlane::new(MemoryStore::default());
        let node_dense = NodeId::new("node-dense").expect("node");
        let node_sparse = NodeId::new("node-sparse").expect("node");
        let node_empty = NodeId::new("node-empty").expect("node");
        for node in [&node_dense, &node_sparse, &node_empty] {
            control.heartbeat(node.clone(), 8, 8192, 1_000).expect("hb");
        }

        // node-dense: 4 vCPU, 4096 MiB (50% utilized -> target).
        // node-sparse: 1 vCPU, 1024 MiB (12% utilized -> source <= 35%).
        // node-empty: 0 active (already drained -> must NOT be chosen as migration target!).
        let mut cmds = HashMap::new();
        for (name, node, vcpu, mem) in [
            ("sb-dense", &node_dense, 4_u8, 4096_u32),
            ("sb-sparse", &node_sparse, 1_u8, 1024_u32),
        ] {
            let k = key("t1", name);
            let created = control
                .create(CreateRequest {
                    key: k.clone(),
                    spec: SandboxSpec {
                        image_ref: "/rootfs.ext4".into(),
                        vcpu_count: vcpu,
                        memory_mib: mem,
                        hard_ttl: None,
                        lease_ttl: None,
                        renewal_window: Duration::from_secs(30),
                    },
                    idempotency_key: IdempotencyKey::new(format!("c-{name}")).expect("idem"),
                    now_unix_ms: 1_000,
                })
                .expect("create");
            let cmd = control
                .assign_node(
                    &k,
                    node,
                    created.sandbox.revision,
                    IdempotencyKey::new(format!("a-{name}")).expect("idem"),
                )
                .expect("assign");
            control
                .apply_node_event_at(
                    &k,
                    NodeEvent {
                        operation_id: cmd.operation_id.clone(),
                        sandbox: name.to_owned(),
                        generation: cmd.generation,
                        fence_token: cmd.fence_token,
                        observed: SandboxStateWire::Running,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                    1_500,
                )
                .expect("running");
            cmds.insert(name, cmd);
        }

        let cfg = DefragConfig {
            max_source_utilization_pct: 35,
            max_migrations: 8,
            max_heartbeat_age_ms: 60_000,
            now_unix_ms: 2_000,
            ..DefragConfig::default()
        };

        // Dry run plans the migration without mutating state.
        let dry = control
            .execute_defrag_step(&cfg, true)
            .expect("dry run defrag");
        assert_eq!(dry.planned.len(), 1);
        assert_eq!(dry.planned[0].sandbox, "sb-sparse");
        assert_eq!(dry.planned[0].source_node, "node-sparse");
        assert_eq!(dry.planned[0].target_node, "node-dense");
        assert_eq!(dry.paused_operations.len(), 0);
        assert_eq!(dry.restored_operations.len(), 0);
        assert_eq!(dry.drained_nodes, vec!["node-empty".to_owned()]);

        // Phase 1: live defrag issues fenced pause on node-sparse + audit plan.
        let phase1 = control
            .execute_defrag_step(&cfg, false)
            .expect("phase 1 defrag");
        assert_eq!(phase1.planned.len(), 1);
        assert_eq!(phase1.paused_operations.len(), 1);
        assert_eq!(phase1.restored_operations.len(), 0);

        let sb_sparse_key = key("t1", "sb-sparse");
        let pending_sparse = control
            .pending_node_commands(&node_sparse)
            .expect("pending sparse");
        assert_eq!(pending_sparse.len(), 1);
        let pause_cmd = &pending_sparse[0].request.command;
        let old_gen = pause_cmd.generation;
        let old_fence = pause_cmd.fence_token;

        // Source node finishes checkpoint & reports Paused.
        control
            .apply_node_event_at(
                &sb_sparse_key,
                NodeEvent {
                    operation_id: pause_cmd.operation_id.clone(),
                    sandbox: "sb-sparse".to_owned(),
                    generation: old_gen,
                    fence_token: old_fence,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "sb-sparse".to_owned(),
                        checkpoint_id: format!("defrag-g{old_gen}-node-dense"),
                    }),
                    error: None,
                    attestation: None,
                },
                3_000,
            )
            .expect("paused");

        // Phase 2: live defrag advances pending restore onto node-dense with bumped gen & fence!
        let phase2 = control
            .execute_defrag_step(&cfg, false)
            .expect("phase 2 defrag");
        assert_eq!(phase2.restored_operations.len(), 1);
        assert_eq!(phase2.paused_operations.len(), 0);
        assert_eq!(
            phase2.drained_nodes,
            vec!["node-empty".to_owned(), "node-sparse".to_owned()]
        );

        let pending_dense = control
            .pending_node_commands(&node_dense)
            .expect("pending dense");
        assert_eq!(pending_dense.len(), 1);
        let restore_cmd = &pending_dense[0].request.command;
        assert!(restore_cmd.generation > old_gen);
        assert!(restore_cmd.fence_token > old_fence);
        assert!(matches!(restore_cmd.kind, NodeCommandKind::Restore { .. }));

        // Late event from the old source node with stale (old_gen, old_fence) MUST be rejected!
        let stale_err = control
            .apply_node_event_at(
                &sb_sparse_key,
                NodeEvent {
                    operation_id: restore_cmd.operation_id.clone(),
                    sandbox: "sb-sparse".to_owned(),
                    generation: old_gen,
                    fence_token: old_fence,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                3_500,
            )
            .expect_err("stale source-node event must be rejected");
        assert!(matches!(stale_err, ControlError::StaleFence { .. }));

        // Target node completes restore -> Running on node-dense!
        let migrated = control
            .apply_node_event_at(
                &sb_sparse_key,
                NodeEvent {
                    operation_id: restore_cmd.operation_id.clone(),
                    sandbox: "sb-sparse".to_owned(),
                    generation: restore_cmd.generation,
                    fence_token: restore_cmd.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                4_000,
            )
            .expect("migrated running");
        assert_eq!(migrated.observed, SandboxState::Running);
        assert_eq!(migrated.desired, DesiredState::Running);
        assert_eq!(migrated.assigned_node, Some(node_dense));
        assert_eq!(
            control.state().expect("state").drained_node_ids(),
            vec!["node-empty".to_owned(), "node-sparse".to_owned()]
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn compute_metering_tracks_active_window_pause_restart_egress_storage_and_dedup() {
        let mut control = ControlPlane::new(MemoryStore::default());
        let node = NodeId::new("node-m1").expect("node");
        control
            .heartbeat(node.clone(), 16, 16_384, 1_000)
            .expect("hb");

        // Tenant alpha: 2 vCPU, 1024 MiB (1 GiB).
        // Runs [1_000, 6_000] (5s), pauses [6_000, 10_000], resumes [10_000, 15_000] (5s),
        // then node restarts at t=15_000 -> Failed (stops billing!).
        let k_alpha = key("tenant-alpha", "sb-alpha");
        let c_alpha = control
            .create(CreateRequest {
                key: k_alpha.clone(),
                spec: SandboxSpec {
                    image_ref: "/rootfs.ext4".into(),
                    vcpu_count: 2,
                    memory_mib: 1024,
                    hard_ttl: None,
                    lease_ttl: None,
                    renewal_window: Duration::from_secs(30),
                },
                idempotency_key: IdempotencyKey::new("c-alpha").expect("idem"),
                now_unix_ms: 500,
            })
            .expect("create alpha");
        let a_alpha = control
            .assign_node(
                &k_alpha,
                &node,
                c_alpha.sandbox.revision,
                IdempotencyKey::new("a-alpha").expect("idem"),
            )
            .expect("assign alpha");
        let run_ev = NodeEvent {
            operation_id: a_alpha.operation_id.clone(),
            sandbox: "sb-alpha".into(),
            generation: a_alpha.generation,
            fence_token: a_alpha.fence_token,
            observed: SandboxStateWire::Running,
            checkpoint: None,
            error: None,
            attestation: None,
        };
        let running = control
            .apply_node_event_at(&k_alpha, run_ev.clone(), 1_000)
            .expect("start alpha");
        // Idempotent replay of the same node event must not double-count.
        let _ = control
            .apply_node_event_at(&k_alpha, run_ev, 2_000)
            .expect("replay start alpha");

        // Pause at t=6_000 + telemetry (egress=1000, storage=50_000_000).
        let pause_op = control
            .pause(
                &k_alpha,
                running.revision,
                IdempotencyKey::new("p-alpha").expect("idem"),
                "cp-1",
            )
            .expect("pause");
        let paused = control
            .apply_node_event_at(
                &k_alpha,
                NodeEvent {
                    operation_id: pause_op.operation_id.clone(),
                    sandbox: "sb-alpha".into(),
                    generation: pause_op.operation.generation,
                    fence_token: pause_op.operation.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "sb-alpha".into(),
                        checkpoint_id: "cp-1".into(),
                    }),
                    error: None,
                    attestation: None,
                },
                6_000,
            )
            .expect("paused");
        // Record telemetry twice with the same operation_id/gen/fence -> deduplicated!
        for ts in [6_000_u64, 6_100] {
            control
                .record_audit(
                    "tenant-alpha",
                    "sb-alpha",
                    METERING_TELEMETRY_ACTION,
                    "node-agent",
                    ts,
                    Some(pause_op.operation_id.clone()),
                    json!({
                        "proxy_egress_bytes": 1_000,
                        "paused_storage_bytes": 50_000_000,
                        "generation": pause_op.operation.generation,
                        "fence_token": pause_op.operation.fence_token,
                    }),
                )
                .expect("telemetry");
        }
        // Additional proxy audit telemetry with no operation_id at t=11_000 -> summed.
        control
            .record_audit(
                "tenant-alpha",
                "sb-alpha",
                METERING_TELEMETRY_ACTION,
                "proxy",
                11_000,
                None,
                json!({ "proxy_egress_bytes": 2_500 }),
            )
            .expect("proxy egress");

        // Resume at t=10_000.
        let resume_op = control
            .resume(
                &k_alpha,
                paused.revision,
                IdempotencyKey::new("r-alpha").expect("idem"),
            )
            .expect("resume");
        control
            .apply_node_event_at(
                &k_alpha,
                NodeEvent {
                    operation_id: resume_op.operation_id,
                    sandbox: "sb-alpha".into(),
                    generation: resume_op.operation.generation,
                    fence_token: resume_op.operation.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                10_000,
            )
            .expect("resumed");

        // Node restart at t=15_000 transitions alpha -> Failed, halting active billing!
        assert_eq!(
            control
                .mark_node_restarted_at(&node, 15_000)
                .expect("restart"),
            1
        );

        // Tenant beta: 1 vCPU, 512 MiB (0.5 GiB), runs [2_000, 12_000] then Stopped at 12_000.
        let k_beta = key("tenant-beta", "sb-beta");
        let c_beta = control
            .create(CreateRequest {
                key: k_beta.clone(),
                spec: SandboxSpec {
                    image_ref: "/rootfs.ext4".into(),
                    vcpu_count: 1,
                    memory_mib: 512,
                    hard_ttl: None,
                    lease_ttl: None,
                    renewal_window: Duration::from_secs(30),
                },
                idempotency_key: IdempotencyKey::new("c-beta").expect("idem"),
                now_unix_ms: 1_500,
            })
            .expect("create beta");
        let a_beta = control
            .assign_node(
                &k_beta,
                &node,
                c_beta.sandbox.revision,
                IdempotencyKey::new("a-beta").expect("idem"),
            )
            .expect("assign beta");
        let beta_running = control
            .apply_node_event_at(
                &k_beta,
                NodeEvent {
                    operation_id: a_beta.operation_id,
                    sandbox: "sb-beta".into(),
                    generation: a_beta.generation,
                    fence_token: a_beta.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                2_000,
            )
            .expect("beta run");
        control
            .record_audit(
                "tenant-beta",
                "sb-beta",
                METERING_TELEMETRY_ACTION,
                "node-agent",
                8_000,
                None,
                json!({ "paused_storage_bytes": 12_345_678 }),
            )
            .expect("beta storage");
        let destroy_beta = control
            .destroy(
                &k_beta,
                beta_running.revision,
                IdempotencyKey::new("d-beta").expect("idem"),
            )
            .expect("destroy beta");
        control
            .apply_node_event_at(
                &k_beta,
                NodeEvent {
                    operation_id: destroy_beta.operation_id,
                    sandbox: "sb-beta".into(),
                    generation: destroy_beta.operation.generation,
                    fence_token: destroy_beta.operation.fence_token,
                    observed: SandboxStateWire::Stopped,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                12_000,
            )
            .expect("beta stopped");

        let state = control.state().expect("state");

        // Full window [0, 20_000]:
        // alpha: 5s + 5s = 10s * 2 vCPU = 20 vCPU-s, 10s * 1 GiB = 10 GiB-s, storage=50_000_000, egress=3_500.
        // beta: 10s * 1 vCPU = 10 vCPU-s, 10s * 0.5 GiB = 5 GiB-s, storage=0 (Stopped at 12_000!), egress=0.
        let full = state.compute_metering(None, 0, 20_000);
        assert_eq!(full.tenants.len(), 2);
        assert!((full.total_active_vcpu_seconds - 30.0).abs() < 1e-6);
        assert!((full.total_active_memory_gib_seconds - 15.0).abs() < 1e-6);
        assert_eq!(full.total_paused_storage_bytes, 50_000_000);
        assert_eq!(full.total_proxy_egress_bytes, 3_500);

        // Tenant-filtered window clipping [4_000, 12_000] for tenant-alpha:
        // [1_000, 6_000] clipped -> [4_000, 6_000] (2s)
        // [10_000, 15_000] clipped -> [10_000, 12_000] (2s)
        // Total = 4s -> 8 vCPU-s, 4 GiB-s, egress = 1_000 + 2_500 = 3_500.
        let clipped = state.compute_metering(Some("tenant-alpha"), 4_000, 12_000);
        assert_eq!(clipped.tenants.len(), 1);
        assert_eq!(clipped.tenants[0].tenant, "tenant-alpha");
        assert!((clipped.tenants[0].active_vcpu_seconds - 8.0).abs() < 1e-6);
        assert!((clipped.tenants[0].active_memory_gib_seconds - 4.0).abs() < 1e-6);
        assert_eq!(clipped.tenants[0].proxy_egress_bytes, 3_500);

        // Inverted window returns zeroed empty report.
        let empty = state.compute_metering(None, 10_000, 10_000);
        assert_eq!(empty.tenants.len(), 0);
        assert_eq!(empty.total_proxy_egress_bytes, 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dense_pack_and_high_density_rebalance_pack_past_1to1_and_respect_physical_pressure() {
        let mut control = ControlPlane::new(MemoryStore::default());
        let node_a = NodeId::new("node-a").expect("node-a");
        let node_b = NodeId::new("node-b").expect("node-b");

        // Two 8C/16G physical hosts configured for 4x CPU / 2.5x RAM (32C / 40G effective).
        for node in [&node_a, &node_b] {
            control
                .heartbeat_with_metrics(
                    node.clone(),
                    NodeHeartbeatMetrics {
                        capacity_cpu: 32,
                        capacity_memory_mib: 40_960,
                        physical_cpu: 8,
                        physical_memory_mib: 16_384,
                        host_memory_used_pct: 30,
                        preempting: false,
                        ..NodeHeartbeatMetrics::default()
                    },
                    1_000,
                )
                .expect("heartbeat");
        }

        // Put 4 x (2C, 4G) on node_a -> exactly 8C/16G (100% of 1:1 physical, 25%/40% of effective).
        for idx in 0..4_u64 {
            let sb = format!("sb-{idx}");
            let key = SandboxKey::new("t1", SandboxId::new(&sb).expect("id")).expect("key");
            let created = control
                .create(CreateRequest {
                    key: key.clone(),
                    spec: SandboxSpec {
                        image_ref: "/rootfs.ext4".to_owned(),
                        vcpu_count: 2,
                        memory_mib: 4096,
                        hard_ttl: Some(Duration::from_secs(3600)),
                        lease_ttl: Some(Duration::from_secs(600)),
                        renewal_window: Duration::from_secs(60),
                    },
                    idempotency_key: IdempotencyKey::new(format!("c-{sb}")).expect("idem"),
                    now_unix_ms: 1_000 + idx,
                })
                .expect("create");
            let cmd = control
                .assign_node(
                    &key,
                    &node_a,
                    created.sandbox.revision,
                    IdempotencyKey::new(format!("a-{sb}")).expect("idem"),
                )
                .expect("assign");
            control
                .apply_node_event_at(
                    &key,
                    NodeEvent {
                        operation_id: cmd.operation_id,
                        sandbox: sb,
                        generation: cmd.generation,
                        fence_token: cmd.fence_token,
                        observed: SandboxStateWire::Running,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                    1_500 + idx,
                )
                .expect("running");
        }

        let state = control.state().expect("state");
        // MostLoaded spills onto empty node_b because node_a would exceed 1:1 physical.
        let most_loaded_pick = state
            .select_node_for_spec_with_strategy(
                2,
                4096,
                2_000,
                60_000,
                SchedulerStrategy::MostLoaded,
            )
            .expect("most_loaded pick");
        assert_eq!(most_loaded_pick.id, "node-b");

        // DensePack keeps packing active node_a (30% host RAM) so empty node_b stays idle!
        let dense_pick = state
            .select_node_for_spec_with_strategy(
                2,
                4096,
                2_000,
                60_000,
                SchedulerStrategy::DensePack,
            )
            .expect("dense_pack pick");
        assert_eq!(dense_pick.id, "node-a");

        // Place a 5th sandbox onto node_a (now 10C/20G > 8C/16G physical, still 40% physical RAM).
        let key5 = SandboxKey::new("t1", SandboxId::new("sb-5").expect("id")).expect("key");
        let created5 = control
            .create(CreateRequest {
                key: key5.clone(),
                spec: SandboxSpec {
                    image_ref: "/rootfs.ext4".to_owned(),
                    vcpu_count: 2,
                    memory_mib: 4096,
                    hard_ttl: Some(Duration::from_secs(3600)),
                    lease_ttl: Some(Duration::from_secs(600)),
                    renewal_window: Duration::from_secs(60),
                },
                idempotency_key: IdempotencyKey::new("c-sb-5").expect("idem"),
                now_unix_ms: 2_100,
            })
            .expect("create5");
        let cmd5 = control
            .assign_node(
                &key5,
                &node_a,
                created5.sandbox.revision,
                IdempotencyKey::new("a-sb-5").expect("idem"),
            )
            .expect("assign5");
        control
            .apply_node_event_at(
                &key5,
                NodeEvent {
                    operation_id: cmd5.operation_id,
                    sandbox: "sb-5".to_owned(),
                    generation: cmd5.generation,
                    fence_token: cmd5.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                2_200,
            )
            .expect("running5");

        let state_over = control.state().expect("state_over");
        // Mild-sponge rebalance (evacuate_overcommitted=true) moves 1 sandbox off node_a.
        assert_eq!(
            state_over.plan_rebalance(&RebalanceConfig::default()).len(),
            1
        );
        // High-density rebalance (evacuate_overcommitted=false) moves ZERO sandboxes while
        // host_memory_used_pct (30%) is below max_host_memory_used_pct (80%)!
        let hd_cfg = RebalanceConfig {
            evacuate_overcommitted: false,
            max_host_memory_used_pct: 80,
            ..RebalanceConfig::default()
        };
        assert_eq!(state_over.plan_rebalance(&hd_cfg).len(), 0);

        // Once node_a hits real physical RAM pressure (84% >= 80%), high-density rebalance DOES
        // evacuate onto node_b!
        control
            .heartbeat_with_metrics(
                node_a,
                NodeHeartbeatMetrics {
                    capacity_cpu: 32,
                    capacity_memory_mib: 40_960,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: 84,
                    preempting: false,
                    ..NodeHeartbeatMetrics::default()
                },
                2_500,
            )
            .expect("pressure hb");
        let state_pressured = control.state().expect("state_pressured");
        let pressure_plans = state_pressured.plan_rebalance(&hd_cfg);
        assert_ne!(pressure_plans.len(), 0);
        assert_eq!(
            pressure_plans[0].reason,
            RebalanceReason::HostMemoryPressure
        );
        assert_eq!(pressure_plans[0].migration.target_node, "node-b");

        // Now cool RAM back down (30%) but spike physical CPU to 84% (>= 80%):
        // DensePack must steer new placements to cool node-b, and high-density rebalance must
        // shed idle sandboxes with HostCpuPressure!
        control
            .heartbeat_with_metrics(
                NodeId::new("node-a").expect("node-a"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 32,
                    capacity_memory_mib: 40_960,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: 30,
                    host_cpu_used_pct: 84,
                    preempting: false,
                    ..NodeHeartbeatMetrics::default()
                },
                2_800,
            )
            .expect("cpu pressure hb");
        let state_cpu_hot = control.state().expect("state_cpu_hot");
        let dense_avoid_hot = state_cpu_hot
            .select_node_for_spec_with_strategy(
                2,
                4096,
                2_900,
                60_000,
                SchedulerStrategy::DensePack,
            )
            .expect("dense_pack avoids hot cpu");
        assert_eq!(dense_avoid_hot.id, "node-b");

        let cpu_plans = state_cpu_hot.plan_rebalance(&hd_cfg);
        assert_ne!(cpu_plans.len(), 0);
        assert_eq!(cpu_plans[0].reason, RebalanceReason::HostCpuPressure);
        assert_eq!(cpu_plans[0].migration.target_node, "node-b");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn autopause_resets_activity_on_resume_skips_active_exec_and_refreshes_data_plane_activity() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let node = NodeId::new("node-ap").expect("node");
        plane
            .heartbeat(node.clone(), 4, 8_192, 1_000)
            .expect("heartbeat");

        let policy = SandboxPolicy {
            autopause: AutopausePolicy {
                enabled: true,
                idle_ttl_ms: 5_000,
                grace_period_ms: 1_000,
            },
            ..SandboxPolicy::default()
        };
        let sb_key = key("t-ap", "sb-ap");
        let created = plane
            .create_with_policy(
                CreateRequest {
                    key: sb_key.clone(),
                    spec: SandboxSpec {
                        hard_ttl: None,
                        lease_ttl: None,
                        ..spec()
                    },
                    idempotency_key: IdempotencyKey::new("ap-create").expect("key"),
                    now_unix_ms: 1_000,
                },
                policy,
            )
            .expect("create");
        let assigned = plane
            .assign_node(
                &sb_key,
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("ap-assign").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event_at(
                &sb_key,
                NodeEvent {
                    operation_id: assigned.operation_id,
                    sandbox: "sb-ap".into(),
                    generation: assigned.generation,
                    fence_token: assigned.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                1_100,
            )
            .expect("running");

        // Bug #2: an in-flight Exec must prevent autopause even well past idle_ttl + grace.
        let running_rev = plane
            .state()
            .expect("state")
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "sb-ap")
            .expect("sb-ap")
            .revision;
        let exec_op = plane
            .exec(
                &sb_key,
                running_rev,
                IdempotencyKey::new("ap-exec").expect("key"),
                ExecRequest {
                    request_id: 1,
                    program: "/bin/sleep".into(),
                    args: vec!["30".into()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: None,
                },
            )
            .expect("exec");
        // `exec()` records wall-clock `last_activity_unix_ms`; advance strictly past
        // `exec_activity + idle_ttl_ms + grace_period_ms` so autopause would fire if
        // active `Exec` operations were not guarded.
        let exec_activity = plane
            .state()
            .expect("state")
            .sandboxes
            .into_iter()
            .find(|s| s.sandbox == "sb-ap")
            .expect("sb-ap")
            .last_activity_unix_ms;
        let past_ttl = exec_activity.saturating_add(20_000);
        assert_eq!(
            plane
                .reconcile_autopause(past_ttl)
                .expect("skip while exec active")
                .len(),
            0,
            "in-flight Exec must exempt sandbox from autopause"
        );

        // Once the Exec finishes, autopause can proceed unless Wave 9 data-plane activity arrived.
        plane
            .apply_node_exec_result(
                &sb_key,
                NodeExecResult {
                    operation_id: exec_op.operation_id,
                    sandbox: "sb-ap".into(),
                    generation: exec_op.request.generation,
                    fence_token: exec_op.request.fence_token,
                    request_id: 1,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    exit_code: 0,
                    error: None,
                    attestation: None,
                },
            )
            .expect("exec finish");

        // Bug #3: heartbeat carrying Wave 9 `recent_activity_sandboxes` bumps
        // `last_activity_unix_ms` WITHOUT incrementing `revision`.
        let rev_before_hb = plane
            .state()
            .expect("state")
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "sb-ap")
            .expect("sb-ap")
            .revision;
        plane
            .heartbeat_with_metrics(
                node.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 8_192,
                    recent_activity_sandboxes: vec!["sb-ap".into()],
                    ..NodeHeartbeatMetrics::default()
                },
                past_ttl,
            )
            .expect("hb with recent activity");
        let after_hb = plane
            .state()
            .expect("state")
            .sandboxes
            .into_iter()
            .find(|s| s.sandbox == "sb-ap")
            .expect("sb-ap");
        assert_eq!(after_hb.last_activity_unix_ms, past_ttl);
        assert_eq!(
            after_hb.revision, rev_before_hb,
            "data-plane activity refresh must not disturb optimistic concurrency revision"
        );
        assert_eq!(
            plane
                .reconcile_autopause(past_ttl + 5_999)
                .expect("still fresh after data-plane activity")
                .len(),
            0
        );

        // After 6_000ms of silence (idle_ttl 5_000 + grace 1_000), autopause triggers.
        let pause_at = past_ttl + 6_000;
        let paused_ops = plane
            .reconcile_autopause(pause_at)
            .expect("autopause fires");
        assert_eq!(paused_ops.len(), 1);
        plane
            .apply_node_event_at(
                &sb_key,
                NodeEvent {
                    operation_id: paused_ops[0].operation_id.clone(),
                    sandbox: "sb-ap".into(),
                    generation: paused_ops[0].sandbox.runtime_generation,
                    fence_token: paused_ops[0].sandbox.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "sb-ap".into(),
                        checkpoint_id: "cp-26000".into(),
                    }),
                    error: None,
                    attestation: None,
                },
                pause_at + 200,
            )
            .expect("paused");

        // Bug #1: resuming much later MUST reset `last_activity_unix_ms` to the resume
        // completion timestamp so the sandbox is NOT re-paused immediately.
        let paused_rev = plane
            .state()
            .expect("state")
            .sandboxes
            .into_iter()
            .find(|s| s.sandbox == "sb-ap")
            .expect("sb-ap")
            .revision;
        let resume_op = plane
            .resume(
                &sb_key,
                paused_rev,
                IdempotencyKey::new("ap-resume").expect("key"),
            )
            .expect("resume");
        let resumed_at = past_ttl + 100_000;
        plane
            .apply_node_event_at(
                &sb_key,
                NodeEvent {
                    operation_id: resume_op.operation_id,
                    sandbox: "sb-ap".into(),
                    generation: resume_op.sandbox.runtime_generation,
                    fence_token: resume_op.sandbox.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                resumed_at,
            )
            .expect("resumed running");
        let resumed = plane
            .state()
            .expect("state")
            .sandboxes
            .into_iter()
            .find(|s| s.sandbox == "sb-ap")
            .expect("sb-ap");
        assert_eq!(resumed.last_activity_unix_ms, resumed_at);
        assert_eq!(
            plane
                .reconcile_autopause(resumed_at + 5_999)
                .expect("must not re-pause right after resume")
                .len(),
            0
        );
        assert_eq!(
            plane
                .reconcile_autopause(resumed_at + 6_000)
                .expect("re-pauses after full idle window post-resume")
                .len(),
            1
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn failed_pause_reverts_desired_retries_autopause_and_exec_result_refreshes_activity() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let node = NodeId::new("node-ap-fail").expect("node");
        plane
            .heartbeat(node.clone(), 4, 4096, 1_000)
            .expect("register node");
        let policy = SandboxPolicy {
            autopause: AutopausePolicy {
                enabled: true,
                idle_ttl_ms: 5_000,
                grace_period_ms: 1_000,
            },
            ..SandboxPolicy::default()
        };
        let sb_key = key("t-ap-fail", "sb-ap-fail");
        let created = plane
            .create_with_policy(
                CreateRequest {
                    key: sb_key.clone(),
                    spec: SandboxSpec {
                        hard_ttl: None,
                        lease_ttl: None,
                        ..spec()
                    },
                    idempotency_key: IdempotencyKey::new("ap-fail-c1").expect("key"),
                    now_unix_ms: 1_000,
                },
                policy,
            )
            .expect("create");
        let assigned = plane
            .assign_node(
                &sb_key,
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("ap-fail-a1").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event_at(
                &sb_key,
                NodeEvent {
                    operation_id: assigned.operation_id,
                    sandbox: "sb-ap-fail".into(),
                    generation: assigned.generation,
                    fence_token: assigned.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                2_000,
            )
            .expect("running");

        // Trigger autopause at t=8_000, then fail it on the worker while keeping VM Running.
        let pause_ops = plane.reconcile_autopause(8_000).expect("autopause");
        assert_eq!(pause_ops.len(), 1);
        plane
            .apply_node_event_at(
                &sb_key,
                NodeEvent {
                    operation_id: pause_ops[0].operation_id.clone(),
                    sandbox: "sb-ap-fail".into(),
                    generation: pause_ops[0].sandbox.runtime_generation,
                    fence_token: pause_ops[0].sandbox.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: Some("transient snapshot upload error".to_owned()),
                    attestation: None,
                },
                8_500,
            )
            .expect("apply failed pause");

        // `desired` must revert to Running so the sandbox is not wedged as desired=Paused.
        let rec = plane
            .state()
            .expect("state")
            .sandboxes
            .into_iter()
            .find(|s| s.sandbox == "sb-ap-fail")
            .expect("sb-ap-fail");
        assert_eq!(rec.desired, DesiredState::Running);
        assert_eq!(rec.observed, SandboxStateWire::Running);

        // Next autopause tick must issue a fresh pause op (not replay the failed one).
        let retry_ops = plane.reconcile_autopause(9_000).expect("retry autopause");
        assert_eq!(retry_ops.len(), 1);
        assert!(!retry_ops[0].replayed);
        assert_ne!(retry_ops[0].operation_id, pause_ops[0].operation_id);

        // Revert second pause, then verify `apply_node_exec_result` refreshes activity without
        // bumping `revision`.
        plane
            .apply_node_event_at(
                &sb_key,
                NodeEvent {
                    operation_id: retry_ops[0].operation_id.clone(),
                    sandbox: "sb-ap-fail".into(),
                    generation: retry_ops[0].sandbox.runtime_generation,
                    fence_token: retry_ops[0].sandbox.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: Some("aborted".to_owned()),
                    attestation: None,
                },
                9_100,
            )
            .expect("revert again");
        let after_revert_rev = plane
            .state()
            .expect("state")
            .sandboxes
            .into_iter()
            .find(|s| s.sandbox == "sb-ap-fail")
            .expect("rec")
            .revision;
        let exec_op = plane
            .exec(
                &sb_key,
                after_revert_rev,
                IdempotencyKey::new("ap-exec-1").expect("key"),
                ExecRequest {
                    request_id: 1,
                    program: "/bin/true".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(1_000),
                },
            )
            .expect("exec");
        let rec_before_exec_res = plane
            .state()
            .expect("state")
            .sandboxes
            .into_iter()
            .find(|s| s.sandbox == "sb-ap-fail")
            .expect("rec");
        plane
            .apply_node_exec_result(
                &sb_key,
                NodeExecResult {
                    operation_id: exec_op.operation_id,
                    sandbox: "sb-ap-fail".into(),
                    generation: exec_op.request.generation,
                    fence_token: exec_op.request.fence_token,
                    request_id: 1,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    exit_code: 0,
                    error: None,
                    attestation: None,
                },
            )
            .expect("exec finished");
        let rec_after_exec = plane
            .state()
            .expect("state")
            .sandboxes
            .into_iter()
            .find(|s| s.sandbox == "sb-ap-fail")
            .expect("rec");
        assert!(rec_after_exec.last_activity_unix_ms >= rec_before_exec_res.last_activity_unix_ms);
        assert_eq!(rec_after_exec.revision, rec_before_exec_res.revision);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn expired_lease_reconcile_is_idempotent_fences_creating_and_stale_ingress_expires() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let node = NodeId::new("node-exp-1").expect("node");
        plane
            .heartbeat(node.clone(), 4, 4096, 1_000)
            .expect("register node");
        let sb_key = key("t-exp", "sb-exp");
        let created = plane
            .create(CreateRequest {
                key: sb_key.clone(),
                spec: SandboxSpec {
                    lease_ttl: Some(Duration::from_secs(5)),
                    hard_ttl: Some(Duration::from_secs(5)),
                    ..spec()
                },
                idempotency_key: IdempotencyKey::new("exp-c1").expect("key"),
                now_unix_ms: 1_000,
            })
            .expect("create");
        let assigned = plane
            .assign_node(
                &sb_key,
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("exp-a1").expect("key"),
            )
            .expect("assign");
        let old_fence = assigned.fence_token;

        // Expire while still `Creating`: transitions to Stopped, bumps fence, fails in-flight create.
        let expired_first = plane
            .reconcile_expired_leases(10_000)
            .expect("expire first");
        assert_eq!(expired_first.len(), 1);
        assert_eq!(expired_first[0].sandbox.desired, DesiredState::Stopped);
        assert!(expired_first[0].sandbox.fence_token > old_fence);

        // Second tick must NOT re-emit another expire operation.
        let expired_second = plane
            .reconcile_expired_leases(11_000)
            .expect("expire second");
        assert_eq!(expired_second.len(), 0);

        // Late Running event with stale fence must be rejected.
        let late = plane.apply_node_event_at(
            &sb_key,
            NodeEvent {
                operation_id: assigned.operation_id,
                sandbox: "sb-exp".into(),
                generation: assigned.generation,
                fence_token: old_fence,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            11_500,
        );
        assert!(matches!(late, Err(ControlError::StaleFence { .. })));

        // Stale node ingress must not block autopause once node heartbeat ages out (>60s).
        let sb_key2 = key("t-exp", "sb-stale-ing");
        let created2 = plane
            .create_with_policy(
                CreateRequest {
                    key: sb_key2.clone(),
                    spec: SandboxSpec {
                        lease_ttl: Some(Duration::from_secs(500)),
                        hard_ttl: Some(Duration::from_secs(500)),
                        ..spec()
                    },
                    idempotency_key: IdempotencyKey::new("stale-c1").expect("key"),
                    now_unix_ms: 1_000,
                },
                SandboxPolicy {
                    autopause: AutopausePolicy {
                        enabled: true,
                        idle_ttl_ms: 5_000,
                        grace_period_ms: 0,
                    },
                    ..SandboxPolicy::default()
                },
            )
            .expect("create2");
        let assigned2 = plane
            .assign_node(
                &sb_key2,
                &node,
                created2.sandbox.revision,
                IdempotencyKey::new("stale-a1").expect("key"),
            )
            .expect("assign2");
        plane
            .apply_node_event_at(
                &sb_key2,
                NodeEvent {
                    operation_id: assigned2.operation_id,
                    sandbox: "sb-stale-ing".into(),
                    generation: assigned2.generation,
                    fence_token: assigned2.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                2_000,
            )
            .expect("running2");
        plane
            .heartbeat_with_metrics(
                node,
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 4096,
                    active_ingress_sandboxes: vec!["sb-stale-ing".to_owned()],
                    ..NodeHeartbeatMetrics::default()
                },
                3_000,
            )
            .expect("hb with ingress");
        // Fresh heartbeat (t=10_000, age=7s <= 60s): ingress blocks autopause.
        assert_eq!(plane.reconcile_autopause(10_000).expect("ap1").len(), 0);
        // Stale heartbeat (t=70_000, age=67s > 60s): dead node's ingress no longer blocks autopause.
        let ap2 = plane.reconcile_autopause(70_000).expect("ap2");
        assert_eq!(ap2.len(), 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn soft_cache_affinity_prefers_warm_nodes_within_comfort_and_spills_safely() {
        let mut control = ControlPlane::new(MemoryStore::default());
        let cp_key = format_checkpoint_affinity_key("tmpl-py-v1", "golden-v1");
        let cas_digest = "a".repeat(64);
        let cas_key = format_cas_affinity_key(&format!("cas://{cas_digest}")).expect("cas key");

        // node-cold: emptiest (8C/16G, 10% RAM), no cached template
        // node-cas: 4C/8G, 30% RAM, caches base CAS rootfs only
        // node-golden: 4C/8G (6C/12G sponge), 40% RAM, caches exact Golden Snapshot
        // node-wrong-pool: caches exact Golden Snapshot in a different pool
        control
            .heartbeat_with_metrics(
                NodeId::new("node-cold").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: 10,
                    pool: "gcp-us".to_owned(),
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb cold");
        control
            .heartbeat_with_metrics(
                NodeId::new("node-cas").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 8_192,
                    physical_cpu: 4,
                    physical_memory_mib: 8_192,
                    host_memory_used_pct: 30,
                    pool: "gcp-us".to_owned(),
                    cached_artifacts: vec![cas_key.clone()],
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb cas");
        control
            .heartbeat_with_metrics(
                NodeId::new("node-golden").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 6,
                    capacity_memory_mib: 12_288,
                    physical_cpu: 4,
                    physical_memory_mib: 8_192,
                    host_memory_used_pct: 40,
                    pool: "gcp-us".to_owned(),
                    cached_artifacts: vec![cp_key.clone(), cas_key.clone()],
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb golden");
        control
            .heartbeat_with_metrics(
                NodeId::new("node-wrong-pool").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: 5,
                    pool: "eu-west".to_owned(),
                    cached_artifacts: vec![cp_key.clone(), cas_key.clone()],
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb wrong pool");

        let state = control.state().expect("state");
        let preferred = vec![cp_key.clone(), cas_key.clone()];

        // 1) Inside 1:1 comfort zone, exact checkpoint affinity beats cas-only and cold
        //    under BOTH LeastLoaded and MostLoaded, while strictly honoring pool isolation.
        for strategy in [
            SchedulerStrategy::LeastLoaded,
            SchedulerStrategy::MostLoaded,
        ] {
            let picked = state
                .select_node_for_spec_with_affinity_in_pool(
                    2,
                    2_048,
                    1_500,
                    60_000,
                    strategy,
                    Some("gcp-us"),
                    &preferred,
                )
                .expect("picked");
            assert_eq!(picked.id, "node-golden", "strategy={strategy:?}");
        }

        // 2) Fill node-golden's 1:1 physical comfort zone (4 vCPU allocated -> 0 physical left,
        //    only 2 vCPU sponge left). Next 2-vCPU placement MUST spill to comfort-zone node-cas
        //    instead of pushing node-golden into overcommit!
        let fill_key = SandboxKey::new("t1", SandboxId::new("sb-fill").expect("id")).expect("key");
        let fill_policy = SandboxPolicy {
            pool: "gcp-us".to_owned(),
            ..SandboxPolicy::default()
        };
        let created = control
            .create_with_policy(
                CreateRequest {
                    key: fill_key.clone(),
                    spec: SandboxSpec {
                        image_ref: format!("cas://{cas_digest}"),
                        vcpu_count: 4,
                        memory_mib: 4_096,
                        hard_ttl: None,
                        lease_ttl: Some(Duration::from_secs(60)),
                        renewal_window: Duration::from_secs(10),
                    },
                    idempotency_key: IdempotencyKey::new("fill-create").expect("idem"),
                    now_unix_ms: 1_500,
                },
                fill_policy,
            )
            .expect("create fill");
        control
            .assign_node(
                &fill_key,
                &NodeId::new("node-golden").expect("node"),
                created.sandbox.revision,
                IdempotencyKey::new("fill-assign").expect("idem"),
            )
            .expect("assign fill");

        let state_after_fill = control.state().expect("state after fill");
        let spilled = state_after_fill
            .select_node_for_spec_with_affinity_in_pool(
                2,
                2_048,
                1_600,
                60_000,
                SchedulerStrategy::LeastLoaded,
                Some("gcp-us"),
                &preferred,
            )
            .expect("spilled");
        assert_eq!(
            spilled.id, "node-cas",
            "soft affinity must never push warm node into overcommit while a comfort-zone node fits"
        );

        // 3) Requesting 6 vCPU (fits only node-cold in comfort zone) cleanly picks node-cold.
        let big = state_after_fill
            .select_node_for_spec_with_affinity_in_pool(
                6,
                4_096,
                1_600,
                60_000,
                SchedulerStrategy::LeastLoaded,
                Some("gcp-us"),
                &preferred,
            )
            .expect("big");
        assert_eq!(big.id, "node-cold");
    }

    #[test]
    fn profile_catalog_find_golden_for_shape_matches_multi_shape() {
        let multi_golden = ProfileCatalog::from_json_overlay(
            r#"[
                {
                    "name": "default",
                    "description": "2C/2G golden",
                    "default_vcpu_count": 2,
                    "default_memory_mib": 2048,
                    "golden_snapshot": { "source_sandbox": "golden-default", "checkpoint_id": "v1" }
                },
                {
                    "name": "ci-runner",
                    "description": "8C/16G DAX/CI golden",
                    "default_vcpu_count": 8,
                    "default_memory_mib": 16384,
                    "rootfs_ref": "/mnt/mabox/artifacts/dev-rootfs.ext4",
                    "golden_snapshot": { "source_sandbox": "golden-ci-8c-16g", "checkpoint_id": "v1" }
                }
            ]"#,
        )
        .expect("multi-shape golden overlay");
        assert_eq!(
            multi_golden
                .find_golden_for_shape(2, 2048, Some("/mnt/mabox/artifacts/dev-rootfs.ext4"))
                .map(|p| p.name.as_str()),
            Some("default")
        );
        assert_eq!(
            multi_golden
                .find_golden_for_shape(8, 16384, Some("/mnt/mabox/artifacts/dev-rootfs.ext4"))
                .map(|p| p.name.as_str()),
            Some("ci-runner")
        );
        // Rootfs mismatch must fail closed and never match a foreign golden snapshot.
        assert!(
            multi_golden
                .find_golden_for_shape(8, 16384, Some("/other/rootfs.ext4"))
                .is_none()
        );
        // Unbaked intermediate shape returns None (cold boot).
        assert!(
            multi_golden
                .find_golden_for_shape(4, 8192, Some("/mnt/mabox/artifacts/dev-rootfs.ext4"))
                .is_none()
        );
    }

    #[test]
    fn issue_224_runtime_profile_ignores_legacy_free_page_reporting_and_omits_on_serialize() {
        let overlay = ProfileCatalog::from_json_overlay(
            r#"[{
                "name": "legacy-fpr",
                "description": "Legacy profile containing removed balloon knob",
                "default_vcpu_count": 2,
                "default_memory_mib": 1024,
                "balloon_mib": 256,
                "free_page_reporting": true
            }]"#,
        )
        .expect("legacy JSON with free_page_reporting must deserialize cleanly");
        let prof = overlay.get("legacy-fpr").expect("profile present");
        assert_eq!(prof.balloon_mib, Some(256));
        let encoded = serde_json::to_value(prof).expect("serialize profile");
        assert!(
            encoded.get("free_page_reporting").is_none(),
            "serialized RuntimeProfile must not expose free_page_reporting knob: {encoded}"
        );
    }
    #[test]
    fn ci_runner_profile_vmm_tuning_and_validation() {
        let catalog = ProfileCatalog::builtin();
        let ci = catalog.get("ci-runner").expect("ci-runner preset");
        assert_eq!(ci.default_vcpu_count, 4);
        assert_eq!(ci.default_memory_mib, 8192);
        assert_eq!(ci.max_vcpu_count, Some(32));
        assert_eq!(ci.max_memory_mib, Some(65_536));
        assert_eq!(ci.max_disk_size_mib, Some(262_144));
        assert_eq!(ci.default_hard_ttl_ms, Some(21_600_000));
        assert_eq!(ci.default_autopause_idle_ttl_ms, None);
        assert!(!ci.track_dirty_pages);
        assert_eq!(ci.balloon_mib, None);
        assert_eq!(ci.drive_io_engine, Some(ProfileDriveIoEngine::Async));
        assert_eq!(ci.rootfs_cache_type, Some(ProfileDriveCacheType::Unsafe));
        assert_eq!(ci.huge_pages, None);
        assert_eq!(ci.pin_physical_cores, None);
        ci.validate().expect("built-in ci-runner must be valid");
        let agent = catalog.get("coding-agent").expect("coding-agent preset");
        assert_eq!(agent.pin_physical_cores, None);

        let ci_overlay = ProfileCatalog::from_json_overlay(
            r#"[{
                "name": "ci-bare-metal",
                "description": "Bare-metal CI runner with 2M hugepages and NVMe caps",
                "default_vcpu_count": 8,
                "default_memory_mib": 16384,
                "track_dirty_pages": false,
                "prefer_uffd": false,
                "smt": true,
                "drive_io_engine": "async",
                "rootfs_cache_type": "unsafe",
                "huge_pages": "2m",
                "disk_bandwidth_mib_s": 1000,
                "disk_iops_limit": 50000
            },{
                "name": "ci-c4-phys",
                "description": "Physical-core pinned tpc=1 CI runner",
                "default_vcpu_count": 8,
                "default_memory_mib": 16384,
                "track_dirty_pages": false,
                "prefer_uffd": false,
                "drive_io_engine": "async",
                "rootfs_cache_type": "unsafe",
                "huge_pages": "2m",
                "pin_physical_cores": true
            }]"#,
        )
        .expect("valid bare-metal CI overlay");
        let bm = ci_overlay.get("ci-bare-metal").expect("ci-bare-metal");
        assert_eq!(bm.smt, Some(true));
        assert_eq!(bm.huge_pages, Some(ProfileHugePages::Size2M));
        assert_eq!(bm.disk_bandwidth_mib_s, Some(1000));
        assert_eq!(bm.disk_iops_limit, Some(50_000));
        let phys = ci_overlay.get("ci-c4-phys").expect("ci-c4-phys");
        assert_eq!(phys.pin_physical_cores, Some(true));

        assert!(
            ProfileCatalog::from_json_overlay(
                r#"[{"name":"bad-hp","default_vcpu_count":4,"default_memory_mib":2048,"huge_pages":"2m","balloon_mib":256}]"#
            )
            .is_err()
        );
        assert!(
            ProfileCatalog::from_json_overlay(
                r#"[{"name":"bad-smt","default_vcpu_count":3,"default_memory_mib":2048,"smt":true}]"#
            )
            .is_err()
        );
        assert!(
            ProfileCatalog::from_json_overlay(
                r#"[{"name":"bad-pin-smt","default_vcpu_count":4,"default_memory_mib":4096,"smt":true,"pin_physical_cores":true}]"#
            )
            .is_err()
        );
        assert!(
            ProfileCatalog::from_json_overlay(
                r#"[{"name":"bad-bw","default_vcpu_count":2,"default_memory_mib":1024,"disk_bandwidth_mib_s":0}]"#
            )
            .is_err()
        );
        assert!(
            ProfileCatalog::from_json_overlay(
                r#"[{"name":"bad-iops","default_vcpu_count":2,"default_memory_mib":1024,"disk_iops_limit":0}]"#
            )
            .is_err()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn preemption_active_first_migrates_busy_and_parks_idle_in_object_store() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let spot_node = NodeId::new("spot-1").expect("spot node");
        let peer_node = NodeId::new("peer-2").expect("peer node");

        // `spot-1` runs 3 sandboxes (2 vCPU / 2 GiB each); `peer-2` has headroom for ONLY 1.
        plane
            .heartbeat_with_metrics(
                spot_node.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 8_192,
                    physical_cpu: 8,
                    physical_memory_mib: 8_192,
                    host_memory_used_pct: 60,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb spot");
        plane
            .heartbeat_with_metrics(
                peer_node.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 2,
                    capacity_memory_mib: 2_048,
                    physical_cpu: 2,
                    physical_memory_mib: 2_048,
                    host_memory_used_pct: 30,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb peer");

        let make_running = |plane: &mut ControlPlane<MemoryStore>, name: &str, ts: u64| {
            let key = SandboxKey::new("t-preempt", SandboxId::new(name).unwrap()).unwrap();
            let created = plane
                .create(CreateRequest {
                    key: key.clone(),
                    spec: SandboxSpec {
                        image_ref: "/rootfs.ext4".to_owned(),
                        vcpu_count: 2,
                        memory_mib: 2_048,
                        hard_ttl: Some(Duration::from_secs(3600)),
                        lease_ttl: Some(Duration::from_secs(600)),
                        renewal_window: Duration::from_secs(60),
                    },
                    idempotency_key: IdempotencyKey::new(format!("c-{name}")).unwrap(),
                    now_unix_ms: ts,
                })
                .expect("create");
            let cmd = plane
                .assign_node(
                    &key,
                    &spot_node,
                    created.sandbox.revision,
                    IdempotencyKey::new(format!("a-{name}")).unwrap(),
                )
                .expect("assign");
            plane
                .apply_node_event_at(
                    &key,
                    NodeEvent {
                        operation_id: cmd.operation_id,
                        sandbox: name.to_owned(),
                        observed: SandboxStateWire::Running,
                        generation: cmd.generation,
                        fence_token: cmd.fence_token,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                    ts + 10,
                )
                .expect("running");
            key
        };

        let _idle1 = make_running(&mut plane, "sb-idle-1", 1_100);
        let _idle2 = make_running(&mut plane, "sb-idle-2", 1_200);
        let active_key = make_running(&mut plane, "sb-active", 1_300);

        // Give `sb-active` an in-flight Exec so the control plane marks it busy/active.
        let active_rev = plane
            .state()
            .unwrap()
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "sb-active")
            .unwrap()
            .revision;
        plane
            .exec(
                &active_key,
                active_rev,
                IdempotencyKey::new("exec-active").unwrap(),
                ExecRequest {
                    request_id: 1,
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), "sleep 30".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(30_000),
                },
            )
            .expect("queue exec");

        // Spot preemption hits `spot-1`.
        plane
            .heartbeat_with_metrics(
                spot_node.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 0,
                    capacity_memory_mib: 0,
                    physical_cpu: 8,
                    physical_memory_mib: 8_192,
                    host_memory_used_pct: 60,
                    preempting: true,
                    ..NodeHeartbeatMetrics::default()
                },
                2_000,
            )
            .expect("hb spot preempting");

        let cfg = RebalanceConfig {
            now_unix_ms: 2_100,
            park_idle_on_preempting: true,
            ..RebalanceConfig::default()
        };
        let step1 = plane
            .execute_rebalance_step(&cfg, false)
            .expect("execute active-first preemption step");
        assert_eq!(step1.planned.len(), 3);
        // Active sandbox MUST claim the sole healthy peer slot first (`Migrate`)!
        assert_eq!(step1.planned[0].migration.sandbox, "sb-active");
        assert_eq!(step1.planned[0].action, RebalanceAction::Migrate);
        assert_eq!(step1.planned[0].migration.target_node, "peer-2");
        assert_eq!(step1.paused_operations.len(), 1);
        // Both idle sandboxes MUST park in object storage (`$0` compute, no peer wasted).
        assert_eq!(step1.planned[1].action, RebalanceAction::ParkInObjectStore);
        assert_eq!(step1.planned[2].action, RebalanceAction::ParkInObjectStore);
        assert_eq!(step1.planned[1].migration.target_node, "");
        assert_eq!(step1.parked_operations.len(), 2);

        // Complete all 3 pause commands on `spot-1` (simulating parallel preemption drain).
        let dispatches = plane
            .pending_node_commands(&spot_node)
            .expect("poll spot-1");
        assert_eq!(dispatches.len(), 3);
        for d in dispatches {
            let cp = match d.request.command.kind {
                NodeCommandKind::Snapshot { checkpoint_id } => checkpoint_id,
                other => panic!("expected Snapshot pause command, got {other:?}"),
            };
            let sb_key = SandboxKey::new(
                d.tenant.clone(),
                SandboxId::new(d.request.command.sandbox.clone()).unwrap(),
            )
            .unwrap();
            plane
                .apply_node_event_at(
                    &sb_key,
                    NodeEvent {
                        operation_id: d.request.command.operation_id,
                        sandbox: d.request.command.sandbox.clone(),
                        observed: SandboxStateWire::Paused,
                        generation: d.request.command.generation,
                        fence_token: d.request.command.fence_token,
                        checkpoint: Some(CheckpointRef {
                            source_sandbox: d.request.command.sandbox,
                            checkpoint_id: cp,
                        }),
                        error: None,
                        attestation: None,
                    },
                    2_500,
                )
                .expect("paused");
        }

        // Next rebalance step MUST auto-restore ONLY `sb-active` onto `peer-2`,
        // leaving `sb-idle-1` and `sb-idle-2` parked as `Paused` in object storage!
        let step2 = plane
            .execute_rebalance_step(
                &RebalanceConfig {
                    now_unix_ms: 2_600,
                    park_idle_on_preempting: true,
                    ..RebalanceConfig::default()
                },
                false,
            )
            .expect("execute step 2");
        assert_eq!(step2.restored_operations.len(), 1);
        let peer_cmds = plane
            .pending_node_commands(&peer_node)
            .expect("poll peer-2");
        assert_eq!(peer_cmds.len(), 1);
        assert_eq!(peer_cmds[0].request.command.sandbox, "sb-active");

        let final_state = plane.state().expect("final state");
        for idle_name in ["sb-idle-1", "sb-idle-2"] {
            let sb = final_state
                .sandboxes
                .iter()
                .find(|s| s.sandbox == idle_name)
                .expect("idle sandbox");
            assert_eq!(sb.observed, SandboxStateWire::Paused);
            assert_eq!(sb.desired, DesiredState::Paused);
            assert!(
                sb.checkpoint.is_some(),
                "parked idle sandbox must retain durable object-store checkpoint"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn preemption_single_node_parks_all_sandboxes_in_object_store_when_no_peer_exists() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let sole = NodeId::new("spot-sole").expect("sole node");
        plane
            .heartbeat_with_metrics(
                sole.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 4_096,
                    physical_cpu: 4,
                    physical_memory_mib: 4_096,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb");
        let key = SandboxKey::new("t1", SandboxId::new("sb-solo").unwrap()).unwrap();
        let created = plane
            .create(CreateRequest {
                key: key.clone(),
                spec: SandboxSpec {
                    image_ref: "/rootfs.ext4".to_owned(),
                    vcpu_count: 2,
                    memory_mib: 2_048,
                    hard_ttl: Some(Duration::from_secs(3600)),
                    lease_ttl: Some(Duration::from_secs(600)),
                    renewal_window: Duration::from_secs(60),
                },
                idempotency_key: IdempotencyKey::new("c-solo").unwrap(),
                now_unix_ms: 1_100,
            })
            .expect("create");
        let cmd = plane
            .assign_node(
                &key,
                &sole,
                created.sandbox.revision,
                IdempotencyKey::new("a-solo").unwrap(),
            )
            .expect("assign");
        plane
            .apply_node_event_at(
                &key,
                NodeEvent {
                    operation_id: cmd.operation_id,
                    sandbox: "sb-solo".to_owned(),
                    observed: SandboxStateWire::Running,
                    generation: cmd.generation,
                    fence_token: cmd.fence_token,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                1_200,
            )
            .expect("running");
        let solo_rev = plane
            .state()
            .unwrap()
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "sb-solo")
            .unwrap()
            .revision;
        plane
            .exec(
                &key,
                solo_rev,
                IdempotencyKey::new("exec-solo").unwrap(),
                ExecRequest {
                    request_id: 1,
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), "echo live".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(10_000),
                },
            )
            .expect("exec");

        // Mark sole node preempting with ZERO peers in the cluster.
        plane
            .heartbeat_with_metrics(
                sole,
                NodeHeartbeatMetrics {
                    capacity_cpu: 0,
                    capacity_memory_mib: 0,
                    physical_cpu: 4,
                    physical_memory_mib: 4_096,
                    preempting: true,
                    ..NodeHeartbeatMetrics::default()
                },
                2_000,
            )
            .expect("hb preempt");

        let parked_plans = plane.state().unwrap().plan_rebalance(&RebalanceConfig {
            now_unix_ms: 2_100,
            park_idle_on_preempting: true,
            ..RebalanceConfig::default()
        });
        assert_eq!(parked_plans.len(), 1);
        assert_eq!(parked_plans[0].migration.sandbox, "sb-solo");
        assert_eq!(parked_plans[0].reason, RebalanceReason::Preempting);
        assert_eq!(parked_plans[0].action, RebalanceAction::ParkInObjectStore);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn checkpoint_uploading_hard_affinity_durability_transition_and_lost_owner_fail_closed() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let owner = NodeId::new("node-owner").expect("node");
        let peer = NodeId::new("node-peer").expect("node");
        for node in [&owner, &peer] {
            plane
                .heartbeat_with_metrics(
                    node.clone(),
                    NodeHeartbeatMetrics {
                        capacity_cpu: 4,
                        capacity_memory_mib: 4_096,
                        physical_cpu: 4,
                        physical_memory_mib: 4_096,
                        ..NodeHeartbeatMetrics::default()
                    },
                    1_000,
                )
                .expect("hb");
        }

        let key = SandboxKey::new("t1", SandboxId::new("sb-async").expect("sb")).expect("key");
        let created = plane
            .create(CreateRequest {
                key: key.clone(),
                spec: SandboxSpec {
                    image_ref: "/rootfs.ext4".to_owned(),
                    vcpu_count: 2,
                    memory_mib: 1_024,
                    hard_ttl: Some(Duration::from_secs(3600)),
                    lease_ttl: Some(Duration::from_secs(600)),
                    renewal_window: Duration::from_secs(60),
                },
                idempotency_key: IdempotencyKey::new("c1").expect("k"),
                now_unix_ms: 1_000,
            })
            .expect("create");
        let cmd = plane
            .assign_node(
                &key,
                &owner,
                created.sandbox.revision,
                IdempotencyKey::new("a1").expect("k"),
            )
            .expect("assign");
        let running = plane
            .apply_node_event_at(
                &key,
                NodeEvent {
                    operation_id: cmd.operation_id,
                    sandbox: "sb-async".to_owned(),
                    generation: cmd.generation,
                    fence_token: cmd.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                1_050,
            )
            .expect("running");
        let snap_cmd = plane
            .request_node_command(
                &key,
                running.revision,
                IdempotencyKey::new("p1").expect("k"),
                OperationKind::Snapshot,
                DesiredState::Paused,
                NodeCommandKind::Snapshot {
                    checkpoint_id: "cp-async".to_owned(),
                },
            )
            .expect("pause");
        let _paused = plane
            .apply_node_event_at(
                &key,
                NodeEvent {
                    operation_id: snap_cmd.operation.id.clone(),
                    sandbox: "sb-async".to_owned(),
                    generation: snap_cmd.operation.generation,
                    fence_token: snap_cmd.operation.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "sb-async".to_owned(),
                        checkpoint_id: "cp-async".to_owned(),
                    }),
                    error: None,
                    attestation: None,
                },
                1_080,
            )
            .expect("paused");

        // Mark checkpoint Uploading on node-owner.
        let uploading = plane
            .apply_checkpoint_durability_event(&CheckpointDurabilityEvent {
                tenant: "t1".to_owned(),
                source_sandbox: "sb-async".to_owned(),
                checkpoint_id: "cp-async".to_owned(),
                node_id: "node-owner".to_owned(),
                remote_state: CheckpointRemoteState::Uploading {
                    owner_node_id: "node-owner".to_owned(),
                },
                at_unix_ms: 1_100,
            })
            .expect("uploading")
            .expect("record");
        assert_eq!(uploading.remote_state.uploading_owner(), Some("node-owner"));

        // 1) While Uploading and node-owner has headroom, scheduler MUST select node-owner
        // even when node-peer is completely empty.
        let snapshot_state = plane.state().expect("state");
        let sb = snapshot_state
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "sb-async")
            .expect("sb");
        let picked = snapshot_state
            .select_node_for_sandbox_with_checkpoint_durability(
                sb,
                None,
                1_200,
                60_000,
                SchedulerStrategy::LeastLoaded,
                &[],
            )
            .expect("select")
            .expect("owner node");
        assert_eq!(picked.id, "node-owner");

        // 2) If node-owner is full/unavailable while still Uploading, scheduler MUST NOT
        // send a broken cross-node 404 to node-peer; it returns awaiting_checkpoint_durability.
        plane
            .heartbeat_with_metrics(
                owner,
                NodeHeartbeatMetrics {
                    capacity_cpu: 0,
                    capacity_memory_mib: 0,
                    physical_cpu: 4,
                    physical_memory_mib: 4_096,
                    preempting: true,
                    ..NodeHeartbeatMetrics::default()
                },
                1_220,
            )
            .expect("cordon owner");
        let state_cordoned = plane.state().expect("state");
        let sb_cordoned = state_cordoned
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "sb-async")
            .expect("sb");
        let err = state_cordoned
            .select_node_for_sandbox_with_checkpoint_durability(
                sb_cordoned,
                None,
                1_250,
                60_000,
                SchedulerStrategy::LeastLoaded,
                &[],
            )
            .expect_err("must block cross-node placement while uploading");
        assert!(err.contains("awaiting_checkpoint_durability"), "got: {err}");

        // 3) Once background upload confirms Durable (even via crash-recovery WAL replay
        // where tenant is empty and resolved by globally-unique sandbox+checkpoint),
        // node-peer becomes immediately selectable and a stale out-of-order Uploading
        // report CANNOT regress it back to Uploading!
        let durable = plane
            .apply_checkpoint_durability_event(&CheckpointDurabilityEvent {
                tenant: String::new(),
                source_sandbox: "sb-async".to_owned(),
                checkpoint_id: "cp-async".to_owned(),
                node_id: "node-owner".to_owned(),
                remote_state: CheckpointRemoteState::Durable,
                at_unix_ms: 1_300,
            })
            .expect("durable")
            .expect("rec");
        assert_eq!(durable.tenant, "t1");
        assert!(durable.remote_state.is_durable());
        assert_eq!(durable.durable_unix_ms, Some(1_300));

        let out_of_order = plane
            .apply_checkpoint_durability_event(&CheckpointDurabilityEvent {
                tenant: "t1".to_owned(),
                source_sandbox: "sb-async".to_owned(),
                checkpoint_id: "cp-async".to_owned(),
                node_id: "node-owner".to_owned(),
                remote_state: CheckpointRemoteState::Uploading {
                    owner_node_id: "node-owner".to_owned(),
                },
                at_unix_ms: 1_350,
            })
            .expect("out of order")
            .expect("rec");
        assert!(out_of_order.remote_state.is_durable());

        let state_durable = plane.state().expect("state");
        let sb_durable = state_durable
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "sb-async")
            .expect("sb");
        let picked_peer = state_durable
            .select_node_for_sandbox_with_checkpoint_durability(
                sb_durable,
                None,
                1_400,
                60_000,
                SchedulerStrategy::LeastLoaded,
                &[],
            )
            .expect("peer placement")
            .expect("peer");
        assert_eq!(picked_peer.id, "node-peer");

        // 4) Lost owner node fails closed orphaned Uploading checkpoints.
        let mut lost_state = state_cordoned;
        assert_eq!(
            lost_state.fail_uploading_checkpoints_for_lost_node("node-owner", "host disk lost"),
            1
        );
        let sb_lost = lost_state
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "sb-async")
            .expect("sb");
        let failed_err = lost_state
            .select_node_for_sandbox_with_checkpoint_durability(
                sb_lost,
                None,
                1_500,
                60_000,
                SchedulerStrategy::LeastLoaded,
                &[],
            )
            .expect_err("failed checkpoint must fail closed");
        assert!(failed_err.contains("host disk lost"), "got: {failed_err}");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn isolation_scheduler_fail_closed_auto_upgrade_and_pin_exact() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let cloud_all = CloudIsolationPolicy {
            allowed_classes: vec![
                IsolationClass::Container,
                IsolationClass::UserKernel,
                IsolationClass::MicroVm,
            ],
            trusted_internal_cluster: false,
        };

        plane
            .heartbeat_with_metrics(
                NodeId::new("n-container").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 4_096,
                    physical_cpu: 4,
                    physical_memory_mib: 4_096,
                    isolation_classes: vec![IsolationClass::Container],
                    capabilities: vec![
                        RuntimeCapability::InvokeHttp,
                        RuntimeCapability::PosixExec,
                        RuntimeCapability::FilesystemRpc,
                        RuntimeCapability::SubCoreCpu,
                    ],
                    capacity_cpu_millicores: 4_000,
                    trusted_tenant_scope: Some("acme".to_owned()),
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb container");
        plane
            .heartbeat_with_metrics(
                NodeId::new("n-gvisor").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 4_096,
                    physical_cpu: 4,
                    physical_memory_mib: 4_096,
                    isolation_classes: vec![IsolationClass::UserKernel],
                    capabilities: vec![
                        RuntimeCapability::InvokeHttp,
                        RuntimeCapability::PosixExec,
                        RuntimeCapability::FilesystemRpc,
                        RuntimeCapability::Pty,
                        RuntimeCapability::SubCoreCpu,
                        RuntimeCapability::TapNetworking,
                    ],
                    capacity_cpu_millicores: 4_000,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb gvisor");
        plane
            .heartbeat_with_metrics(
                NodeId::new("n-kvm").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 4_096,
                    physical_cpu: 4,
                    physical_memory_mib: 4_096,
                    isolation_classes: vec![IsolationClass::MicroVm],
                    capabilities: default_micro_vm_capabilities(),
                    capacity_cpu_millicores: 4_000,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb kvm");

        let state = plane.state().expect("state");

        // 1) Default MicroVm workload only lands on n-kvm and never downgrades.
        let micro_req = SchedulingRequirements {
            tenant: "acme",
            cpu_millicores: 1_000,
            memory_mib: 512,
            gpu_count: 0,
            gpu_vram_mib: None,
            gpu_scheduling_class: mabox_core::fsm::node::GpuSchedulingClass::Interactive,
            gpu_model: None,
            min_cuda_driver: None,
            isolation: IsolationRequirement::default(),
            required_compat_class: None,
            gpu_checkpoint_compat: None,
            cloud_policy: Some(&cloud_all),
            anti_affinity: None,
            exclude_sandbox: None,
        };
        let picked = state
            .select_node_for_requirements(
                &micro_req,
                1_100,
                60_000,
                SchedulerStrategy::LeastLoaded,
                None,
                &[],
            )
            .expect("microvm matches n-kvm");
        assert_eq!(picked.id, "n-kvm");

        // When MicroVm cannot fit (too much memory), must fail closed (None) instead of downgrading.
        let micro_too_big = SchedulingRequirements {
            memory_mib: 8_192,
            ..micro_req.clone()
        };
        assert!(
            state
                .select_node_for_requirements(
                    &micro_too_big,
                    1_100,
                    60_000,
                    SchedulerStrategy::LeastLoaded,
                    None,
                    &[],
                )
                .is_none(),
            "MicroVm workload must never downgrade to weaker tiers"
        );

        // 2) Container + AutoUpgrade picks lowest valid tier (n-container) for trusted tenant "acme".
        let container_auto = SchedulingRequirements {
            tenant: "acme",
            cpu_millicores: 500,
            memory_mib: 256,
            gpu_count: 0,
            gpu_vram_mib: None,
            gpu_scheduling_class: mabox_core::fsm::node::GpuSchedulingClass::Interactive,
            gpu_model: None,
            min_cuda_driver: None,
            isolation: IsolationRequirement {
                min_class: IsolationClass::Container,
                max_class: None,
                upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
                required_capabilities: vec![RuntimeCapability::InvokeHttp],
            },
            required_compat_class: None,
            gpu_checkpoint_compat: None,
            cloud_policy: Some(&cloud_all),
            anti_affinity: None,
            exclude_sandbox: None,
        };
        let picked_low = state
            .select_node_for_requirements(
                &container_auto,
                1_100,
                60_000,
                SchedulerStrategy::LeastLoaded,
                None,
                &[],
            )
            .expect("auto-upgrade picks lowest cost valid tier");
        assert_eq!(picked_low.id, "n-container");

        // 3) Requiring TapNetworking upgrades Container -> UserKernel (n-gvisor).
        let need_tap = SchedulingRequirements {
            isolation: IsolationRequirement {
                min_class: IsolationClass::Container,
                max_class: Some(IsolationClass::UserKernel),
                upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
                required_capabilities: vec![RuntimeCapability::TapNetworking],
            },
            ..container_auto.clone()
        };
        let picked_gvisor = state
            .select_node_for_requirements(
                &need_tap,
                1_100,
                60_000,
                SchedulerStrategy::LeastLoaded,
                None,
                &[],
            )
            .expect("upgrades to gVisor for TapNetworking");
        assert_eq!(picked_gvisor.id, "n-gvisor");

        // 4) Requiring MemoryCheckpoint with max_class=UserKernel fails closed (cannot exceed max_class).
        let capped_checkpoint = SchedulingRequirements {
            isolation: IsolationRequirement {
                min_class: IsolationClass::Container,
                max_class: Some(IsolationClass::UserKernel),
                upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
                required_capabilities: vec![RuntimeCapability::MemoryCheckpoint],
            },
            ..container_auto.clone()
        };
        assert!(
            state
                .select_node_for_requirements(
                    &capped_checkpoint,
                    1_100,
                    60_000,
                    SchedulerStrategy::LeastLoaded,
                    None,
                    &[],
                )
                .is_none(),
            "max_class ceiling must prevent upgrading to MicroVm"
        );

        // Removing max_class ceiling lets MemoryCheckpoint auto-upgrade to n-kvm.
        let uncapped_checkpoint = SchedulingRequirements {
            cpu_millicores: 1_000,
            isolation: IsolationRequirement {
                min_class: IsolationClass::Container,
                max_class: None,
                upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
                required_capabilities: vec![RuntimeCapability::MemoryCheckpoint],
            },
            ..container_auto.clone()
        };
        let picked_kvm = state
            .select_node_for_requirements(
                &uncapped_checkpoint,
                1_100,
                60_000,
                SchedulerStrategy::LeastLoaded,
                None,
                &[],
            )
            .expect("uncapped checkpoint upgrades to MicroVm");
        assert_eq!(picked_kvm.id, "n-kvm");

        // 5) PinExact(Container) refuses to upgrade even when n-container lacks TapNetworking.
        let pinned_container = SchedulingRequirements {
            isolation: IsolationRequirement {
                min_class: IsolationClass::Container,
                max_class: None,
                upgrade_policy: IsolationUpgradePolicy::PinExact,
                required_capabilities: vec![RuntimeCapability::TapNetworking],
            },
            ..container_auto
        };
        assert!(
            state
                .select_node_for_requirements(
                    &pinned_container,
                    1_100,
                    60_000,
                    SchedulerStrategy::LeastLoaded,
                    None,
                    &[],
                )
                .is_none(),
            "PinExact must never upgrade onto UserKernel or MicroVm"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn container_isolation_enforces_hard_tenant_gate() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        plane
            .heartbeat_with_metrics(
                NodeId::new("n-container-acme").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 4_096,
                    physical_cpu: 4,
                    physical_memory_mib: 4_096,
                    isolation_classes: vec![IsolationClass::Container],
                    capabilities: vec![RuntimeCapability::InvokeHttp, RuntimeCapability::PosixExec],
                    trusted_tenant_scope: Some("acme".to_owned()),
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb acme container");
        plane
            .heartbeat_with_metrics(
                NodeId::new("n-container-open").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 4_096,
                    physical_cpu: 4,
                    physical_memory_mib: 4_096,
                    isolation_classes: vec![IsolationClass::Container],
                    capabilities: vec![RuntimeCapability::InvokeHttp, RuntimeCapability::PosixExec],
                    trusted_tenant_scope: None,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb open container");
        let state = plane.state().expect("state");

        let allow_container_untrusted = CloudIsolationPolicy {
            allowed_classes: vec![IsolationClass::Container, IsolationClass::MicroVm],
            trusted_internal_cluster: false,
        };
        let allow_container_internal = CloudIsolationPolicy {
            allowed_classes: vec![IsolationClass::Container, IsolationClass::MicroVm],
            trusted_internal_cluster: true,
        };
        let default_cloud = CloudIsolationPolicy::default();

        let pin_container = IsolationRequirement {
            min_class: IsolationClass::Container,
            max_class: None,
            upgrade_policy: IsolationUpgradePolicy::PinExact,
            required_capabilities: vec![RuntimeCapability::InvokeHttp],
        };

        // Tenant "acme" matches n-container-acme under allow_container_untrusted.
        let req_acme = SchedulingRequirements {
            tenant: "acme",
            cpu_millicores: 1_000,
            memory_mib: 256,
            gpu_count: 0,
            gpu_vram_mib: None,
            gpu_scheduling_class: mabox_core::fsm::node::GpuSchedulingClass::Interactive,
            gpu_model: None,
            min_cuda_driver: None,
            isolation: pin_container,
            required_compat_class: None,
            gpu_checkpoint_compat: None,
            cloud_policy: Some(&allow_container_untrusted),
            anti_affinity: None,
            exclude_sandbox: None,
        };
        assert_eq!(
            state
                .select_node_for_requirements(
                    &req_acme,
                    1_100,
                    60_000,
                    SchedulerStrategy::LeastLoaded,
                    None,
                    &[],
                )
                .expect("acme matches its own scoped container node")
                .id,
            "n-container-acme"
        );

        // Tenant "other" is blocked from BOTH container nodes when trusted_internal_cluster=false.
        let req_other = SchedulingRequirements {
            tenant: "other",
            ..req_acme.clone()
        };
        assert!(
            state
                .select_node_for_requirements(
                    &req_other,
                    1_100,
                    60_000,
                    SchedulerStrategy::LeastLoaded,
                    None,
                    &[],
                )
                .is_none(),
            "cross-tenant container scheduling must fail closed without internal cluster gate"
        );

        // With trusted_internal_cluster=true, "other" can use n-container-open, NEVER n-container-acme.
        let req_other_internal = SchedulingRequirements {
            cloud_policy: Some(&allow_container_internal),
            ..req_other
        };
        assert_eq!(
            state
                .select_node_for_requirements(
                    &req_other_internal,
                    1_100,
                    60_000,
                    SchedulerStrategy::LeastLoaded,
                    None,
                    &[],
                )
                .expect("internal cluster allows unscoped container node")
                .id,
            "n-container-open"
        );

        // Default cloud policy ([MicroVm] only) blocks Container even for "acme".
        let req_acme_default_cloud = SchedulingRequirements {
            cloud_policy: Some(&default_cloud),
            ..req_acme
        };
        assert!(
            state
                .select_node_for_requirements(
                    &req_acme_default_cloud,
                    1_100,
                    60_000,
                    SchedulerStrategy::LeastLoaded,
                    None,
                    &[],
                )
                .is_none(),
            "default cloud policy must reject Container tier"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gpu_cuda_driver_sub_core_millicores_and_legacy_v2_compat() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let cloud_policy = CloudIsolationPolicy {
            allowed_classes: vec![IsolationClass::UserKernel, IsolationClass::MicroVm],
            trusted_internal_cluster: false,
        };

        // Legacy v2 node: empty isolation_classes & capabilities, capacity_cpu_millicores=0.
        plane
            .heartbeat_with_metrics(
                NodeId::new("n-legacy-v2").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 4_096,
                    physical_cpu: 4,
                    physical_memory_mib: 4_096,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb legacy");
        // GPU node with older CUDA driver.
        plane
            .heartbeat_with_metrics(
                NodeId::new("n-gpu-old").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 8_192,
                    physical_cpu: 4,
                    physical_memory_mib: 8_192,
                    isolation_classes: vec![IsolationClass::UserKernel],
                    capabilities: vec![
                        RuntimeCapability::InvokeHttp,
                        RuntimeCapability::PosixExec,
                        RuntimeCapability::FilesystemRpc,
                        RuntimeCapability::SubCoreCpu,
                        RuntimeCapability::GpuNvidia,
                    ],
                    capacity_cpu_millicores: 4_000,
                    capacity_gpus: 2,
                    gpu_model: Some("nvidia-l4".to_owned()),
                    gpu_vram_mib: 24_576,
                    cuda_driver_version: Some("535.104.05".to_owned()),
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb gpu old");
        // GPU node with newer CUDA driver and 1 GPU slot.
        let gpu_new_id = NodeId::new("n-gpu-new").expect("node");
        plane
            .heartbeat_with_metrics(
                gpu_new_id.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 8_192,
                    physical_cpu: 4,
                    physical_memory_mib: 8_192,
                    isolation_classes: vec![IsolationClass::UserKernel],
                    capabilities: vec![
                        RuntimeCapability::InvokeHttp,
                        RuntimeCapability::PosixExec,
                        RuntimeCapability::FilesystemRpc,
                        RuntimeCapability::SubCoreCpu,
                        RuntimeCapability::GpuNvidia,
                    ],
                    capacity_cpu_millicores: 4_000,
                    capacity_gpus: 1,
                    gpu_model: Some("nvidia-l4".to_owned()),
                    gpu_vram_mib: 24_576,
                    cuda_driver_version: Some("550.54.15".to_owned()),
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb gpu new");

        // Create a GPU sandbox requiring CUDA >= 550.54 and nvidia-l4.
        let mut gpu_policy = SandboxPolicy {
            isolation: IsolationRequirement {
                min_class: IsolationClass::UserKernel,
                max_class: None,
                upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
                required_capabilities: Vec::new(),
            },
            gpu_count: 1,
            gpu_model: Some("nvidia-l4".to_owned()),
            min_cuda_driver: Some("550.54".to_owned()),
            ..SandboxPolicy::default()
        };
        gpu_policy.validate().expect("valid gpu policy");

        let gpu_key = SandboxKey::new("t1", SandboxId::new("sb-gpu-1").expect("sb")).expect("key");
        let gpu_spec = SandboxSpec {
            image_ref: "nvcr.io/nvidia/pytorch:24.08".to_owned(),
            vcpu_count: 2,
            memory_mib: 2_048,
            hard_ttl: Some(Duration::from_secs(60)),
            lease_ttl: Some(Duration::from_secs(30)),
            renewal_window: Duration::from_secs(5),
        };
        let created = plane
            .create_with_policy(
                CreateRequest {
                    key: gpu_key.clone(),
                    spec: gpu_spec,
                    idempotency_key: IdempotencyKey::new("gpu-create-1").expect("idem"),
                    now_unix_ms: 1_100,
                },
                gpu_policy.clone(),
            )
            .expect("create gpu sandbox");

        let state = plane.state().expect("state");
        let sb_gpu = state
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "sb-gpu-1")
            .expect("sb-gpu-1");
        let picked_gpu = state
            .select_node_for_sandbox_with_policy(
                sb_gpu,
                None,
                1_100,
                60_000,
                SchedulerStrategy::LeastLoaded,
                &[],
                Some(&cloud_policy),
            )
            .expect("select ok")
            .expect("must pick n-gpu-new matching CUDA driver");
        assert_eq!(picked_gpu.id, "n-gpu-new");

        // Assign sb-gpu-1 to n-gpu-new and verify GPU capacity drops to 0.
        plane
            .assign_node(
                &gpu_key,
                &gpu_new_id,
                created.sandbox.revision,
                IdempotencyKey::new("gpu-assign-1").expect("idem"),
            )
            .expect("assign gpu");
        let state_after = plane.state().expect("state");
        let gpu_new_cap = state_after
            .node_capacities()
            .into_iter()
            .find(|n| n.id == "n-gpu-new")
            .expect("n-gpu-new cap");
        assert_eq!(gpu_new_cap.allocated_gpus, 1);
        assert_eq!(gpu_new_cap.available_gpus, 0);

        // Second identical GPU sandbox cannot fit (n-gpu-new has 0 free GPUs, n-gpu-old has driver 535).
        assert!(
            state_after
                .select_node_for_sandbox_with_policy(
                    sb_gpu,
                    None,
                    1_200,
                    60_000,
                    SchedulerStrategy::LeastLoaded,
                    &[],
                    Some(&cloud_policy),
                )
                .expect("select ok")
                .is_none(),
            "exhausted GPU slots must fail closed"
        );

        // Sub-core 250m CPU workload auto-requires SubCoreCpu -> skips legacy MicroVm node.
        let sub_core_req = SchedulingRequirements {
            tenant: "t1",
            cpu_millicores: 250,
            memory_mib: 256,
            gpu_count: 0,
            gpu_vram_mib: None,
            gpu_scheduling_class: mabox_core::fsm::node::GpuSchedulingClass::Interactive,
            gpu_model: None,
            min_cuda_driver: None,
            isolation: IsolationRequirement {
                min_class: IsolationClass::UserKernel,
                max_class: None,
                upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
                required_capabilities: vec![RuntimeCapability::SubCoreCpu],
            },
            required_compat_class: None,
            gpu_checkpoint_compat: None,
            cloud_policy: Some(&cloud_policy),
            anti_affinity: None,
            exclude_sandbox: None,
        };
        let picked_sub = state_after
            .select_node_for_requirements(
                &sub_core_req,
                1_200,
                60_000,
                SchedulerStrategy::LeastLoaded,
                None,
                &[],
            )
            .expect("sub-core picks gVisor node");
        assert_ne!(picked_sub.id, "n-legacy-v2");

        // Default MicroVm workload remains 100% backward-compatible with legacy v2 worker.
        let default_cloud = CloudIsolationPolicy::default();
        let legacy_req = SchedulingRequirements {
            tenant: "t1",
            cpu_millicores: 1_000,
            memory_mib: 256,
            gpu_count: 0,
            gpu_vram_mib: None,
            gpu_scheduling_class: mabox_core::fsm::node::GpuSchedulingClass::Interactive,
            gpu_model: None,
            min_cuda_driver: None,
            isolation: IsolationRequirement::default(),
            required_compat_class: None,
            gpu_checkpoint_compat: None,
            cloud_policy: Some(&default_cloud),
            anti_affinity: None,
            exclude_sandbox: None,
        };
        let picked_legacy = state_after
            .select_node_for_requirements(
                &legacy_req,
                1_200,
                60_000,
                SchedulerStrategy::LeastLoaded,
                None,
                &[],
            )
            .expect("legacy v2 node serves default MicroVm workloads");
        assert_eq!(picked_legacy.id, "n-legacy-v2");

        // Policy validation rejects invalid isolation/millicore/GPU settings.
        gpu_policy.cpu_millicores = Some(10);
        assert!(gpu_policy.validate().is_err());
        gpu_policy.cpu_millicores = None;
        gpu_policy.gpu_count = 0;
        assert!(gpu_policy.validate().is_err());
        gpu_policy.gpu_model = None;
        gpu_policy.min_cuda_driver = Some("not-a-version".to_owned());
        gpu_policy.gpu_count = 1;
        assert!(gpu_policy.validate().is_err());
    }

    #[test]
    fn defrag_and_rebalance_never_cross_isolation_or_gpu_boundaries() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let kvm_node = NodeId::new("n-kvm-sparse").expect("node");
        plane
            .heartbeat_with_metrics(
                kvm_node.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 8_192,
                    physical_cpu: 8,
                    physical_memory_mib: 8_192,
                    isolation_classes: vec![IsolationClass::MicroVm],
                    capabilities: default_micro_vm_capabilities(),
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb kvm");
        plane
            .heartbeat_with_metrics(
                NodeId::new("n-gvisor-roomy").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 16,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 16,
                    physical_memory_mib: 16_384,
                    isolation_classes: vec![IsolationClass::UserKernel],
                    capabilities: vec![
                        RuntimeCapability::InvokeHttp,
                        RuntimeCapability::PosixExec,
                        RuntimeCapability::FilesystemRpc,
                        RuntimeCapability::SubCoreCpu,
                    ],
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb gvisor");

        let key = SandboxKey::new("t1", SandboxId::new("sb-micro-1").expect("sb")).expect("key");
        let created = plane
            .create(CreateRequest {
                key: key.clone(),
                spec: SandboxSpec {
                    image_ref: "alpine:3.20".to_owned(),
                    vcpu_count: 1,
                    memory_mib: 512,
                    hard_ttl: Some(Duration::from_secs(60)),
                    lease_ttl: Some(Duration::from_secs(30)),
                    renewal_window: Duration::from_secs(5),
                },
                idempotency_key: IdempotencyKey::new("c-micro-1").expect("idem"),
                now_unix_ms: 1_100,
            })
            .expect("create");
        let cmd = plane
            .assign_node(
                &key,
                &kvm_node,
                created.sandbox.revision,
                IdempotencyKey::new("a-micro-1").expect("idem"),
            )
            .expect("assign");
        plane
            .apply_node_event_at(
                &key,
                NodeEvent {
                    operation_id: cmd.operation_id,
                    sandbox: "sb-micro-1".to_owned(),
                    generation: cmd.generation,
                    fence_token: cmd.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                1_150,
            )
            .expect("started");

        let state = plane.state().expect("state");
        let defrag_plan = state.plan_defrag(&DefragConfig::default());
        assert!(
            defrag_plan.is_empty(),
            "defrag must never migrate MicroVm sandbox onto UserKernel node: {defrag_plan:?}"
        );
        let rebalance_plan = state.plan_rebalance(&RebalanceConfig::default());
        assert!(
            rebalance_plan.is_empty(),
            "rebalance must never migrate MicroVm sandbox onto UserKernel node: {rebalance_plan:?}"
        );
    }

    #[test]
    fn dormant_policy_validation_and_serde_round_trip() {
        let mut policy = SandboxPolicy {
            lazy_compute: true,
            dormant_idle_ms: Some(30_000),
            ..SandboxPolicy::default()
        };
        policy.validate().expect("valid dormant policy");
        let encoded = serde_json::to_string(&policy).expect("serialize");
        let decoded: SandboxPolicy = serde_json::from_str(&encoded).expect("deserialize");
        assert!(decoded.lazy_compute);
        assert_eq!(decoded.dormant_idle_ms, Some(30_000));
        assert_eq!(
            parse_sandbox_state_wire("dormant").expect("parse dormant"),
            SandboxStateWire::Dormant
        );

        policy.dormant_idle_ms = Some(500);
        assert!(matches!(
            policy.validate(),
            Err(ControlError::InvalidSpec(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dormant_sandbox_allocates_zero_capacity_zero_billing_and_rejects_paused_to_dormant() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let node_id = NodeId::new("node-dormant-1").expect("node");
        plane
            .heartbeat_with_metrics(
                node_id.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 8192,
                    capacity_cpu_millicores: 4_000,
                    capacity_gpus: 1,
                    gpu_model: Some("nvidia-l4".to_owned()),
                    cuda_driver_version: Some("550.54".to_owned()),
                    isolation_classes: vec![IsolationClass::MicroVm],
                    capabilities: vec![
                        RuntimeCapability::InvokeHttp,
                        RuntimeCapability::PosixExec,
                        RuntimeCapability::FilesystemRpc,
                        RuntimeCapability::GpuNvidia,
                    ],
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb");

        let sb_key = key("t1", "sb-dormant-1");
        let created = plane
            .create_with_policy(
                CreateRequest {
                    key: sb_key.clone(),
                    spec: SandboxSpec {
                        image_ref: "oci://example/agent".into(),
                        vcpu_count: 2,
                        memory_mib: 1024,
                        hard_ttl: Some(Duration::from_hours(1)),
                        lease_ttl: Some(Duration::from_mins(30)),
                        renewal_window: Duration::from_secs(30),
                    },
                    idempotency_key: IdempotencyKey::new("create-dormant-1").expect("idem"),
                    now_unix_ms: 1_000,
                },
                SandboxPolicy {
                    lazy_compute: true,
                    dormant_idle_ms: Some(10_000),
                    gpu_count: 1,
                    ..SandboxPolicy::default()
                },
            )
            .expect("create");
        let start_cmd = plane
            .assign_node(
                &sb_key,
                &node_id,
                created.sandbox.revision,
                IdempotencyKey::new("assign-dormant-1").expect("idem"),
            )
            .expect("assign");

        // Transition Creating -> Dormant (zero compute allocated, zero billing).
        let dormant_rec = plane
            .apply_node_event_at(
                &sb_key,
                NodeEvent {
                    operation_id: start_cmd.operation_id,
                    sandbox: "sb-dormant-1".into(),
                    generation: start_cmd.generation,
                    fence_token: start_cmd.fence_token,
                    observed: SandboxStateWire::Dormant,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                2_000,
            )
            .expect("enter dormant");
        assert_eq!(dormant_rec.observed, SandboxState::Dormant);

        let state_dormant = plane.state().expect("state");
        let cap_dormant = &state_dormant.node_capacities()[0];
        assert_eq!(cap_dormant.allocated_cpu, 0);
        assert_eq!(cap_dormant.allocated_cpu_millicores, 0);
        assert_eq!(cap_dormant.allocated_memory_mib, 0);
        assert_eq!(cap_dormant.allocated_gpus, 0);
        assert_eq!(cap_dormant.active_sandboxes, 0);

        let billing_dormant = state_dormant.compute_metering(Some("t1"), 1_000, 12_000);
        assert!(
            billing_dormant.total_active_vcpu_seconds.abs() < f64::EPSILON,
            "dormant sandbox must incur 0 active vCPU-seconds: {billing_dormant:?}"
        );
        assert!(
            billing_dormant.total_active_memory_gib_seconds.abs() < f64::EPSILON,
            "dormant sandbox must incur 0 active GiB-seconds: {billing_dormant:?}"
        );

        // Verify Dormant O(1) fork succeeds without any VM checkpoint, preserves
        // lazy_compute, records source provenance, and prefers the source node!
        let child_key = key("t1", "sb-dormant-child");
        let fork_op = plane
            .fork(
                &sb_key,
                child_key.clone(),
                IdempotencyKey::new("fork-dormant-1").expect("idem"),
                3_000,
            )
            .expect("fork dormant sandbox without checkpoint");
        assert!(fork_op.sandbox.policy.lazy_compute);
        assert!(fork_op.sandbox.checkpoint.is_none());
        assert_eq!(
            fork_op
                .sandbox
                .policy
                .labels
                .get(DORMANT_FORK_SOURCE_LABEL)
                .map(String::as_str),
            Some("sb-dormant-1")
        );
        assert_eq!(
            fork_op
                .sandbox
                .policy
                .labels
                .get(DORMANT_FORK_SOURCE_NODE_LABEL)
                .map(String::as_str),
            Some("node-dormant-1")
        );
        let child_assign = plane
            .assign_node(
                &child_key,
                &node_id,
                fork_op.sandbox.revision,
                IdempotencyKey::new("assign-dormant-child").expect("idem"),
            )
            .expect("assign dormant child");
        assert_eq!(child_assign.kind, NodeCommandKind::Start);

        // Wake Dormant -> Running via start command, then verify dormant_candidates.
        let wake_cmd = plane
            .assign_node(
                &sb_key,
                &node_id,
                dormant_rec.revision,
                IdempotencyKey::new("wake-dormant-1").expect("idem"),
            )
            .expect("wake assign");
        let running_rec = plane
            .apply_node_event_at(
                &sb_key,
                NodeEvent {
                    operation_id: wake_cmd.operation_id,
                    sandbox: "sb-dormant-1".into(),
                    generation: wake_cmd.generation,
                    fence_token: wake_cmd.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                12_000,
            )
            .expect("wake to running");
        assert_eq!(running_rec.observed, SandboxState::Running);

        // Verify dormant_candidates respects idle window and active ingress.
        let state_running = plane.state().expect("state");
        assert_eq!(state_running.dormant_candidates(5_000).len(), 0);
        assert_eq!(state_running.dormant_candidates(25_000).len(), 1);
        plane
            .heartbeat_with_metrics(
                node_id.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 4,
                    capacity_memory_mib: 8192,
                    capacity_cpu_millicores: 4_000,
                    capacity_gpus: 1,
                    gpu_model: Some("nvidia-l4".to_owned()),
                    cuda_driver_version: Some("550.54".to_owned()),
                    isolation_classes: vec![IsolationClass::MicroVm],
                    capabilities: vec![
                        RuntimeCapability::InvokeHttp,
                        RuntimeCapability::PosixExec,
                        RuntimeCapability::FilesystemRpc,
                        RuntimeCapability::GpuNvidia,
                    ],
                    active_ingress_sandboxes: vec!["sb-dormant-1".to_owned()],
                    ..NodeHeartbeatMetrics::default()
                },
                24_000,
            )
            .expect("hb ingress");
        assert!(
            plane
                .state()
                .expect("state")
                .dormant_candidates(25_000)
                .is_empty(),
            "active ingress must suppress dormant quiesce"
        );

        // Pause sandbox, then verify direct Paused -> Dormant is strictly rejected.
        let pause_cmd = plane
            .pause(
                &sb_key,
                running_rec.revision,
                IdempotencyKey::new("pause-dormant-1").expect("idem"),
                "cp-1",
            )
            .expect("pause");
        let paused_rec = plane
            .apply_node_event_at(
                &sb_key,
                NodeEvent {
                    operation_id: pause_cmd.operation_id,
                    sandbox: "sb-dormant-1".into(),
                    generation: pause_cmd.operation.generation,
                    fence_token: pause_cmd.operation.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "sb-dormant-1".into(),
                        checkpoint_id: "cp-1".into(),
                    }),
                    error: None,
                    attestation: None,
                },
                17_000,
            )
            .expect("paused");
        assert_eq!(paused_rec.observed, SandboxState::Paused);

        // Billing window [1_000, 30_000]: Running only during [12_000, 17_000] = 5s * 2 vCPU = 10 vCPU-s.
        let billing_after =
            plane
                .state()
                .expect("state")
                .compute_metering(Some("t1"), 1_000, 30_000);
        assert!(
            (billing_after.total_active_vcpu_seconds - 10.0).abs() < 1e-6,
            "expected exactly 10.0 active vCPU-s, got {}",
            billing_after.total_active_vcpu_seconds
        );

        let resume_cmd = plane
            .resume(
                &sb_key,
                paused_rec.revision,
                IdempotencyKey::new("resume-dormant-1").expect("idem"),
            )
            .expect("resume");
        let rejected = plane.apply_node_event_at(
            &sb_key,
            NodeEvent {
                operation_id: resume_cmd.operation_id,
                sandbox: "sb-dormant-1".into(),
                generation: resume_cmd.operation.generation,
                fence_token: resume_cmd.operation.fence_token,
                observed: SandboxStateWire::Dormant,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            18_000,
        );
        assert!(
            matches!(rejected, Err(ControlError::InvalidNodeState(_))),
            "Paused -> Dormant must be rejected, got {rejected:?}"
        );
    }

    #[test]
    fn allowed_rootfs_dirs_validates_children_and_blocks_traversal_and_symlink_escapes() {
        // Parser rejects relative paths, parent traversal, root `/`, and NUL bytes.
        assert!(parse_allowed_rootfs_dirs(Some("relative/dir")).is_err());
        assert!(parse_allowed_rootfs_dirs(Some("/mnt/../etc")).is_err());
        assert!(parse_allowed_rootfs_dirs(Some("/")).is_err());
        assert!(parse_allowed_rootfs_dirs(Some("/mnt/bad\0dir")).is_err());

        let parsed = parse_allowed_rootfs_dirs(Some(
            " /mnt/shared/images/ , /artifacts , /mnt/shared/images ",
        ))
        .expect("valid allowlist");
        assert_eq!(
            parsed,
            vec![
                PathBuf::from("/mnt/shared/images"),
                PathBuf::from("/artifacts")
            ]
        );

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "mabox-allowed-rootfs-{}-{stamp}",
            std::process::id()
        ));
        let allowed_dir = root.join("images");
        let nested_dir = allowed_dir.join("swe");
        let outside_dir = root.join("outside");
        std::fs::create_dir_all(&nested_dir).expect("mkdir nested");
        std::fs::create_dir_all(&outside_dir).expect("mkdir outside");

        let real_img = nested_dir.join("task-001.ext4");
        let outside_secret = outside_dir.join("secret.ext4");
        std::fs::write(&real_img, b"ext4").expect("write real img");
        std::fs::write(&outside_secret, b"secret").expect("write outside");

        let dirs = parse_allowed_rootfs_dirs(Some(allowed_dir.to_str().expect("utf8")))
            .expect("parse real temp dir");

        // Regular child and nested child are allowed.
        assert!(is_path_in_allowed_rootfs_dirs(
            real_img.to_str().expect("utf8"),
            &dirs
        ));
        // Exact directory itself, sibling prefix, outside path, and `..` traversal are rejected.
        assert!(!is_path_in_allowed_rootfs_dirs(
            allowed_dir.to_str().expect("utf8"),
            &dirs
        ));
        assert!(!is_path_in_allowed_rootfs_dirs(
            outside_secret.to_str().expect("utf8"),
            &dirs
        ));
        assert!(!is_path_in_allowed_rootfs_dirs(
            &format!("{}/../outside/secret.ext4", allowed_dir.display()),
            &dirs
        ));
        assert!(!is_path_in_allowed_rootfs_dirs(
            &format!("{}-evil/task.ext4", allowed_dir.display()),
            &dirs
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Symlink pointing outside the allowlisted directory MUST be rejected.
            let escaping_file = allowed_dir.join("escape.ext4");
            symlink(&outside_secret, &escaping_file).expect("symlink file");
            assert!(!is_path_in_allowed_rootfs_dirs(
                escaping_file.to_str().expect("utf8"),
                &dirs
            ));

            // Directory symlink pointing outside MUST also be rejected (even for non-existent children).
            let escaping_dir = allowed_dir.join("escape-dir");
            symlink(&outside_dir, &escaping_dir).expect("symlink dir");
            assert!(!is_path_in_allowed_rootfs_dirs(
                escaping_dir.join("secret.ext4").to_str().expect("utf8"),
                &dirs
            ));
            assert!(!is_path_in_allowed_rootfs_dirs(
                escaping_dir.join("future.ext4").to_str().expect("utf8"),
                &dirs
            ));

            // Internal symlink staying within the allowlisted directory is permitted.
            let internal_link = allowed_dir.join("alias.ext4");
            symlink(&real_img, &internal_link).expect("internal symlink");
            assert!(is_path_in_allowed_rootfs_dirs(
                internal_link.to_str().expect("utf8"),
                &dirs
            ));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cloud_remote_oci_image_ref_validator_allows_public_refs_and_blocks_ssrf_and_paths() {
        // Valid public remote OCI references across Docker Hub, GHCR, NGC, GAR, digests.
        assert!(is_valid_cloud_remote_oci_image_ref("python:3.12-slim"));
        assert!(is_valid_cloud_remote_oci_image_ref("ubuntu"));
        assert!(is_valid_cloud_remote_oci_image_ref(
            "docker.io/library/alpine:3.20"
        ));
        assert!(is_valid_cloud_remote_oci_image_ref(
            "nvcr.io/nvidia/pytorch:24.08-py3"
        ));
        assert!(is_valid_cloud_remote_oci_image_ref(
            "us-central1-docker.pkg.dev/my-proj/mabox/worker@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(is_valid_cloud_remote_oci_image_ref(
            "oci://ghcr.io/org/app:v1.2.3"
        ));
        assert!(is_valid_cloud_remote_oci_image_ref(
            "https://registry.example.com:5000/team/svc:latest"
        ));
        assert_eq!(
            format_oci_image_affinity_key("python:3.12-slim").as_deref(),
            Some("oci:python:3.12-slim")
        );

        // Local filesystem paths, local OCI layouts, CAS refs, and raw disk filenames rejected.
        assert!(!is_valid_cloud_remote_oci_image_ref("/etc/passwd"));
        assert!(!is_valid_cloud_remote_oci_image_ref("./local.ext4"));
        assert!(!is_valid_cloud_remote_oci_image_ref("../escape"));
        assert!(!is_valid_cloud_remote_oci_image_ref("custom.ext4"));
        assert!(!is_valid_cloud_remote_oci_image_ref("handler.wasm"));
        assert!(!is_valid_cloud_remote_oci_image_ref(
            "oci-layout:///tmp/evil-layout"
        ));
        assert!(!is_valid_cloud_remote_oci_image_ref(
            "file:///opt/rootfs.ext4"
        ));
        assert!(!is_valid_cloud_remote_oci_image_ref(
            "cas://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));

        // Anti-SSRF: plaintext http://, loopback, cloud IMDS, private networks rejected.
        assert!(!is_valid_cloud_remote_oci_image_ref(
            "http://registry.example.com/app:1"
        ));
        assert!(!is_valid_cloud_remote_oci_image_ref("localhost:5000/app:1"));
        assert!(!is_valid_cloud_remote_oci_image_ref("127.0.0.1:5000/app:1"));
        assert!(!is_valid_cloud_remote_oci_image_ref(
            "169.254.169.254/computeMetadata/v1:latest"
        ));
        assert!(!is_valid_cloud_remote_oci_image_ref(
            "metadata.google.internal/v1/token:latest"
        ));
        assert!(!is_valid_cloud_remote_oci_image_ref(
            "10.0.0.5:5000/internal/app:1"
        ));
        assert!(!is_valid_cloud_remote_oci_image_ref("192.168.1.10/app:1"));
        assert!(!is_valid_cloud_remote_oci_image_ref("[::1]:5000/app:1"));
        assert!(!is_valid_cloud_remote_oci_image_ref("[fe80::1]/app:1"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn local_only_checkpoint_enforces_hard_node_affinity_and_lost_node_failure() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        plane
            .heartbeat(NodeId::new("node-owner").unwrap(), 4, 4096, 1_000)
            .expect("hb owner");
        plane
            .heartbeat(NodeId::new("node-cold").unwrap(), 32, 32_768, 1_000)
            .expect("hb cold");

        let policy = SandboxPolicy {
            ephemeral: true,
            checkpoint_durability: CheckpointDurability::LocalOnly,
            disruption: DisruptionPolicy::DestroyOnShutdown,
            ..SandboxPolicy::default()
        };
        let parent_key = SandboxKey::new("rl", SandboxId::new("rl-parent").unwrap()).unwrap();
        let created = plane
            .create_with_policy(
                CreateRequest {
                    key: parent_key.clone(),
                    spec: SandboxSpec {
                        image_ref: "/rootfs.ext4".to_owned(),
                        vcpu_count: 2,
                        memory_mib: 1024,
                        hard_ttl: None,
                        lease_ttl: None,
                        renewal_window: Duration::from_secs(5),
                    },
                    idempotency_key: IdempotencyKey::new("rl-c1").unwrap(),
                    now_unix_ms: 1_000,
                },
                policy,
            )
            .expect("create rl parent");
        let start = plane
            .assign_node(
                &parent_key,
                &NodeId::new("node-owner").unwrap(),
                created.sandbox.revision,
                IdempotencyKey::new("rl-a1").unwrap(),
            )
            .expect("assign");
        let running = plane
            .apply_node_event_at(
                &parent_key,
                NodeEvent {
                    operation_id: start.operation_id,
                    sandbox: "rl-parent".to_owned(),
                    generation: start.generation,
                    fence_token: start.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                1_100,
            )
            .expect("running");
        let snap = plane
            .pause(
                &parent_key,
                running.revision,
                IdempotencyKey::new("rl-s1").unwrap(),
                "cp-local-1",
            )
            .expect("snapshot");
        plane
            .apply_node_event_at(
                &parent_key,
                NodeEvent {
                    operation_id: snap.operation_id,
                    sandbox: "rl-parent".to_owned(),
                    generation: snap.operation.generation,
                    fence_token: snap.operation.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "rl-parent".to_owned(),
                        checkpoint_id: "cp-local-1".to_owned(),
                    }),
                    error: None,
                    attestation: None,
                },
                1_200,
            )
            .expect("paused");
        plane
            .apply_checkpoint_durability_event(&CheckpointDurabilityEvent {
                tenant: "rl".to_owned(),
                source_sandbox: "rl-parent".to_owned(),
                checkpoint_id: "cp-local-1".to_owned(),
                node_id: "node-owner".to_owned(),
                remote_state: CheckpointRemoteState::LocalOnly {
                    owner_node_id: "node-owner".to_owned(),
                },
                at_unix_ms: 1_205,
            })
            .expect("durability local_only");

        let child_key = SandboxKey::new("rl", SandboxId::new("rl-child").unwrap()).unwrap();
        plane
            .fork_from_checkpoint(
                &parent_key,
                child_key.clone(),
                IdempotencyKey::new("rl-f1").unwrap(),
                1_250,
                None,
                Some("cp-local-1"),
            )
            .expect("fork child");

        let state = plane.state().expect("state");
        let child = state
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "rl-child")
            .expect("child")
            .clone();
        // Even though `node-cold` has 8x more free capacity, hard affinity pins to `node-owner`.
        let selected = state
            .select_node_for_sandbox_with_checkpoint_durability(
                &child,
                None,
                1_300,
                60_000,
                SchedulerStrategy::LeastLoaded,
                &[],
            )
            .expect("owner eligible")
            .expect("owner node");
        assert_eq!(selected.id, "node-owner");

        // When `node-owner` is full/cordoned, scheduler MUST fail fast rather than spilling to `node-cold`.
        let mut full_state = state.clone();
        full_state
            .nodes
            .iter_mut()
            .find(|n| n.id == "node-owner")
            .expect("owner")
            .capacity_cpu = 0;
        let err = full_state
            .select_node_for_sandbox_with_checkpoint_durability(
                &child,
                None,
                1_300,
                60_000,
                SchedulerStrategy::LeastLoaded,
                &[],
            )
            .expect_err("must fail fast when local_only owner has no capacity");
        assert!(err.contains("local_only"), "got: {err}");

        // Losing `node-owner` transitions its LocalOnly checkpoints to Failed.
        let mut lost_state = state;
        assert_eq!(
            lost_state.fail_uploading_checkpoints_for_lost_node("node-owner", "node lost"),
            1
        );
        let failed_err = lost_state
            .select_node_for_sandbox_with_checkpoint_durability(
                &child,
                None,
                1_300,
                60_000,
                SchedulerStrategy::LeastLoaded,
                &[],
            )
            .expect_err("lost local_only checkpoint must fail closed");
        assert!(failed_err.contains("node lost"), "got: {failed_err}");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn plan_rebalance_and_plan_defrag_skip_ephemeral_sandboxes_but_migrate_durable_ones() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        // Node A: physical 4 vCPU / 4096 MiB, running 1 ephemeral + 1 durable sandbox (2 vCPU / 2048 MiB each).
        // Node B: physical 16 vCPU / 16384 MiB, running 1 durable anchor sandbox so defrag considers it a denser target.
        plane
            .heartbeat_with_metrics(
                NodeId::new("node-a").unwrap(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 8192,
                    physical_cpu: 4,
                    physical_memory_mib: 4096,
                    host_memory_used_pct: 88,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb a");
        plane
            .heartbeat_with_metrics(
                NodeId::new("node-b").unwrap(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 16,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 16,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: 20,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb b");

        let spawn_running = |plane: &mut ControlPlane<MemoryStore>,
                             sb: &str,
                             node: &str,
                             vcpu: u8,
                             mem: u32,
                             ephemeral: bool,
                             ts: u64| {
            let key = SandboxKey::new("t1", SandboxId::new(sb).unwrap()).unwrap();
            let policy = SandboxPolicy {
                ephemeral,
                checkpoint_durability: if ephemeral {
                    CheckpointDurability::LocalOnly
                } else {
                    CheckpointDurability::Remote
                },
                disruption: if ephemeral {
                    DisruptionPolicy::DestroyOnShutdown
                } else {
                    DisruptionPolicy::MigrateWhenIdle
                },
                ..SandboxPolicy::default()
            };
            let created = plane
                .create_with_policy(
                    CreateRequest {
                        key: key.clone(),
                        spec: SandboxSpec {
                            image_ref: "/rootfs.ext4".to_owned(),
                            vcpu_count: vcpu,
                            memory_mib: mem,
                            hard_ttl: None,
                            lease_ttl: None,
                            renewal_window: Duration::from_secs(5),
                        },
                        idempotency_key: IdempotencyKey::new(format!("c-{sb}")).unwrap(),
                        now_unix_ms: ts,
                    },
                    policy,
                )
                .expect("create");
            let cmd = plane
                .assign_node(
                    &key,
                    &NodeId::new(node).unwrap(),
                    created.sandbox.revision,
                    IdempotencyKey::new(format!("a-{sb}")).unwrap(),
                )
                .expect("assign");
            plane
                .apply_node_event_at(
                    &key,
                    NodeEvent {
                        operation_id: cmd.operation_id,
                        sandbox: sb.to_owned(),
                        generation: cmd.generation,
                        fence_token: cmd.fence_token,
                        observed: SandboxStateWire::Running,
                        checkpoint: None,
                        error: None,
                        attestation: None,
                    },
                    ts + 10,
                )
                .expect("running");
        };

        // Give ephemeral sandbox the OLDEST activity timestamp so if it weren't filtered, it would be picked first!
        spawn_running(&mut plane, "sb-ephemeral", "node-a", 1, 1024, true, 1_000);
        spawn_running(&mut plane, "sb-durable", "node-a", 1, 1024, false, 1_100);
        spawn_running(&mut plane, "sb-anchor", "node-b", 4, 4096, false, 1_200);

        let state = plane.state().expect("state");

        // 1. Rebalance (host memory pressure on node-a) must migrate ONLY `sb-durable`.
        let rebalance_plans = state.plan_rebalance(&RebalanceConfig {
            max_host_memory_used_pct: 80,
            max_heartbeat_age_ms: 0,
            now_unix_ms: 2_000,
            ..RebalanceConfig::default()
        });
        assert_eq!(rebalance_plans.len(), 1);
        assert_eq!(rebalance_plans[0].migration.sandbox, "sb-durable");

        // 2. Defrag (node-a at 25% of 8 vCPU capacity <= 35%) must migrate ONLY `sb-durable`.
        let defrag_plans = state.plan_defrag(&DefragConfig {
            max_source_utilization_pct: 50,
            max_heartbeat_age_ms: 0,
            now_unix_ms: 2_000,
            ..DefragConfig::default()
        });
        assert_eq!(defrag_plans.len(), 1);
        assert_eq!(defrag_plans[0].sandbox, "sb-durable");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lifecycle_fencing_rejects_terminal_assign_renew_stale_exec_and_conflicting_commands() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let node_a = NodeId::new("node-a").expect("node-a");
        let node_b = NodeId::new("node-b").expect("node-b");
        plane
            .heartbeat(node_a.clone(), 8, 16_384, 1_000)
            .expect("hb a");
        plane
            .heartbeat(node_b.clone(), 8, 16_384, 1_000)
            .expect("hb b");
        plane
            .set_node_lifecycle_state(
                &node_b,
                NodeLifecycleState::Draining,
                Some("maintenance".into()),
                None,
                1_050,
            )
            .expect("drain empty node-b -> drained");

        let sb_key = key("t1", "sb-fence-1");
        let created = plane
            .create(CreateRequest {
                key: sb_key.clone(),
                spec: spec(),
                idempotency_key: IdempotencyKey::new("c-fence-1").expect("k"),
                now_unix_ms: 1_100,
            })
            .expect("create");

        // Drained node must reject sandbox assignment.
        assert!(matches!(
            plane.assign_node(
                &sb_key,
                &node_b,
                created.sandbox.revision,
                IdempotencyKey::new("a-drained").expect("k"),
            ),
            Err(ControlError::InvalidNodeState(_))
        ));

        let assign = plane
            .assign_node(
                &sb_key,
                &node_a,
                created.sandbox.revision,
                IdempotencyKey::new("a-ok").expect("k"),
            )
            .expect("assign a");
        let running = plane
            .apply_node_event_at(
                &sb_key,
                NodeEvent {
                    operation_id: assign.operation_id,
                    sandbox: "sb-fence-1".into(),
                    generation: assign.generation,
                    fence_token: assign.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                1_200,
            )
            .expect("running");

        // Assigning an already-Running sandbox must fail closed.
        assert!(matches!(
            plane.assign_node(
                &sb_key,
                &node_a,
                running.revision,
                IdempotencyKey::new("a-split").expect("k"),
            ),
            Err(ControlError::InvalidNodeState(_))
        ));

        // Heartbeat recent_activity from non-owner node-b must NOT bump last_activity.
        plane
            .heartbeat_with_metrics(
                node_b.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    recent_activity_sandboxes: vec!["sb-fence-1".to_owned()],
                    ..NodeHeartbeatMetrics::default()
                },
                5_000,
            )
            .expect("hb non-owner");
        assert_eq!(plane.get(&sb_key).expect("sb").last_activity_unix_ms, 1_100);

        // Concurrent non-destroy conflicting lifecycle command while Pause is Running must fail.
        let pause_op = plane
            .pause(
                &sb_key,
                running.revision,
                IdempotencyKey::new("p-1").expect("k"),
                "cp-1",
            )
            .expect("pause");
        assert!(matches!(
            plane.pause(
                &sb_key,
                pause_op.sandbox.revision,
                IdempotencyKey::new("p-conflict").expect("k"),
                "cp-conflict",
            ),
            Err(ControlError::InvalidNodeState(_))
        ));
        let paused = plane
            .apply_node_event_at(
                &sb_key,
                NodeEvent {
                    operation_id: pause_op.operation_id,
                    sandbox: "sb-fence-1".into(),
                    generation: pause_op.operation.generation,
                    fence_token: pause_op.operation.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "sb-fence-1".into(),
                        checkpoint_id: "cp-1".into(),
                    }),
                    error: None,
                    attestation: None,
                },
                1_300,
            )
            .expect("paused");
        let resume_op = plane
            .resume(
                &sb_key,
                paused.revision,
                IdempotencyKey::new("r-1").expect("k"),
            )
            .expect("resume");
        let resumed = plane
            .apply_node_event_at(
                &sb_key,
                NodeEvent {
                    operation_id: resume_op.operation_id,
                    sandbox: "sb-fence-1".into(),
                    generation: resume_op.operation.generation,
                    fence_token: resume_op.operation.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                1_400,
            )
            .expect("resumed");

        // Start an Exec, crash node-a, verify delayed exec result CANNOT resurrect Failed op.
        let exec_op = plane
            .exec(
                &sb_key,
                resumed.revision,
                IdempotencyKey::new("exec-1").expect("k"),
                ExecRequest {
                    request_id: 1,
                    program: "echo".into(),
                    args: vec!["hi".into()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(5_000),
                },
            )
            .expect("exec");
        plane
            .reconcile_node_restart_at(&node_a, 1_500)
            .expect("restart");
        assert!(matches!(
            plane.apply_node_exec_result(
                &sb_key,
                NodeExecResult {
                    operation_id: exec_op.operation_id,
                    sandbox: "sb-fence-1".into(),
                    generation: exec_op.operation.generation,
                    fence_token: exec_op.operation.fence_token,
                    request_id: 1,
                    stdout: b"hi".to_vec(),
                    stderr: Vec::new(),
                    exit_code: 0,
                    error: None,
                    attestation: None,
                },
            ),
            Err(ControlError::InvalidNodeState(_))
        ));

        // Terminal Failed sandbox must reject lease renewal.
        let failed_sb = plane.get(&sb_key).expect("failed sb");
        assert_eq!(failed_sb.observed, SandboxState::Failed);
        assert!(matches!(
            plane.renew_lease(&sb_key, failed_sb.revision, 10_000, 1_600),
            Err(ControlError::InvalidNodeState(_))
        ));
    }

    #[test]
    fn fork_rejects_cross_tenant_and_succeeds_within_same_tenant() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let node = NodeId::new("node-fork").expect("node");
        plane.heartbeat(node.clone(), 8, 16_384, 1_000).expect("hb");
        let parent_key = key("t1", "sb-parent-fork");
        let created = plane
            .create_with_policy(
                CreateRequest {
                    key: parent_key.clone(),
                    spec: spec(),
                    idempotency_key: IdempotencyKey::new("c-parent").expect("k"),
                    now_unix_ms: 1_000,
                },
                SandboxPolicy::default(),
            )
            .expect("create");
        let assign = plane
            .assign_node(
                &parent_key,
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("a-parent").expect("k"),
            )
            .expect("assign");
        let paused = plane
            .apply_node_event_at(
                &parent_key,
                NodeEvent {
                    operation_id: assign.operation_id,
                    sandbox: "sb-parent-fork".into(),
                    generation: assign.generation,
                    fence_token: assign.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "sb-parent-fork".into(),
                        checkpoint_id: "cp-v1".into(),
                    }),
                    error: None,
                    attestation: None,
                },
                1_100,
            )
            .expect("paused");
        assert_eq!(paused.observed, SandboxState::Paused);

        // Cross-tenant fork into an unused sandbox name must fail closed.
        let cross_err = plane.fork(
            &parent_key,
            key("t2", "sb-child-other-tenant"),
            IdempotencyKey::new("f-cross").expect("k"),
            1_200,
        );
        assert!(matches!(cross_err, Err(ControlError::InvalidNodeState(_))));

        // Same-tenant fork succeeds cleanly.
        let forked = plane
            .fork(
                &parent_key,
                key("t1", "sb-child-same-tenant"),
                IdempotencyKey::new("f-same").expect("k"),
                1_250,
            )
            .expect("same-tenant fork");
        assert_eq!(forked.sandbox.key.sandbox.as_str(), "sb-child-same-tenant");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn checkpoint_volume_emergency_autoscaler_and_rollout_guards_hold() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let node_a = NodeId::new("node-a").expect("node-a");
        let node_b = NodeId::new("node-b").expect("node-b");
        plane
            .heartbeat(node_a.clone(), 8, 16_384, 1_000)
            .expect("hb a");
        plane
            .heartbeat(node_b.clone(), 8, 16_384, 1_000)
            .expect("hb b");

        // 1. Autoscaler lease release clears holder and rejects stale-holder ABA commits.
        assert!(
            plane
                .try_acquire_autoscaler_lease("holder-1", 1_000, 30_000)
                .expect("acquire")
                .is_some()
        );
        let mut idle_a = BTreeMap::new();
        idle_a.insert("node-a".to_owned(), 1_000);
        plane
            .commit_autoscaler_state("holder-1", &idle_a, true)
            .expect("release");
        let state_after_release = plane.state().expect("state");
        assert_eq!(state_after_release.autoscaler.lease_holder, "");
        assert_eq!(state_after_release.autoscaler.lease_expires_at_unix_ms, 0);
        let mut stale_idle = BTreeMap::new();
        stale_idle.insert("node-stale".to_owned(), 9_999);
        plane
            .commit_autoscaler_state("holder-1", &stale_idle, false)
            .expect("stale commit ignored");
        assert_eq!(
            plane.state().expect("state").autoscaler.idle_since_ms,
            idle_a
        );

        // 2. Rollout terminal status immutability.
        let manifest = ReleaseManifest {
            release_id: "v2".to_owned(),
            created_unix_ms: 1_000,
            git_sha: "abc".to_owned(),
            schema_version: CURRENT_SCHEMA_VERSION,
            min_protocol_version: 1,
            max_protocol_version: 2,
            artifacts: ReleaseArtifacts::default(),
            images: ReleaseImages::default(),
            runtime_compat: ReleaseCompatSpec::default(),
            notes: None,
        };
        plane.register_release(&manifest).expect("register release");
        let mut rollout = RolloutRecord {
            rollout_id: "ro-1".to_owned(),
            pool: "default".to_owned(),
            from_release_id: "v1".to_owned(),
            target_release_id: "v2".to_owned(),
            requested_strategy: RolloutStrategy::SurgeAndDrain,
            effective_strategy: RolloutStrategy::SurgeAndDrain,
            phase: RolloutPhase::WorkerWaves,
            status: RolloutStatus::Running,
            waves: RolloutRecord::default_waves(0),
            current_wave_index: 0,
            slo_guardrails: SloGuardrails::default(),
            auto_promote: true,
            auto_rollback: true,
            max_surge: 1,
            drain_deadline_ms: 60_000,
            last_slo_report: None,
            rollback_reason: None,
            created_unix_ms: 1_000,
            updated_unix_ms: 1_000,
            completed_unix_ms: None,
        };
        plane.create_rollout(&rollout).expect("create rollout");
        rollout.status = RolloutStatus::Succeeded;
        rollout.updated_unix_ms = 2_000;
        plane.update_rollout(&rollout).expect("complete rollout");
        rollout.status = RolloutStatus::Running;
        rollout.updated_unix_ms = 3_000;
        assert!(matches!(
            plane.update_rollout(&rollout),
            Err(ControlError::InvalidSpec(_))
        ));

        // 4. Emergency checkpoint ownership + fence bump + checkpoint durability guards.
        let sb_key = key("t1", "sb-emg");
        let created = plane
            .create(CreateRequest {
                key: sb_key.clone(),
                spec: spec(),
                idempotency_key: IdempotencyKey::new("c-emg").expect("k"),
                now_unix_ms: 1_000,
            })
            .expect("create");
        let assign = plane
            .assign_node(
                &sb_key,
                &node_a,
                created.sandbox.revision,
                IdempotencyKey::new("a-emg").expect("k"),
            )
            .expect("assign");
        plane
            .apply_node_event_at(
                &sb_key,
                NodeEvent {
                    operation_id: assign.operation_id,
                    sandbox: "sb-emg".into(),
                    generation: assign.generation,
                    fence_token: assign.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                1_100,
            )
            .expect("running");
        // Non-owner node-b cannot emergency-checkpoint node-a's sandbox.
        assert!(matches!(
            plane.apply_emergency_checkpoint(&EmergencyCheckpointReport {
                tenant: "t1".into(),
                sandbox: "sb-emg".into(),
                node_id: "node-b".into(),
                generation: assign.generation,
                fence_token: assign.fence_token,
                checkpoint: CheckpointRef {
                    source_sandbox: "sb-emg".into(),
                    checkpoint_id: "cp-emg-1".into(),
                },
                compat_class_id: None,
                local_only_peer_handoff: false,
                at_unix_ms: 1_200,
            }),
            Err(ControlError::InvalidNodeState(_))
        ));
        let emg = plane
            .apply_emergency_checkpoint(&EmergencyCheckpointReport {
                tenant: "t1".into(),
                sandbox: "sb-emg".into(),
                node_id: "node-a".into(),
                generation: assign.generation,
                fence_token: assign.fence_token,
                checkpoint: CheckpointRef {
                    source_sandbox: "sb-emg".into(),
                    checkpoint_id: "cp-emg-1".into(),
                },
                compat_class_id: None,
                local_only_peer_handoff: false,
                at_unix_ms: 1_200,
            })
            .expect("emergency checkpoint");
        assert_eq!(emg.fence_token, assign.fence_token + 1);
        assert!(emg.assigned_node.is_none());

        // Confirmed Durable checkpoint cannot be regressed by Failed durability event,
        // and Active checkpoint cannot be finalized as deleted.
        let no_regress = plane
            .apply_checkpoint_durability_event(&CheckpointDurabilityEvent {
                tenant: "t1".into(),
                source_sandbox: "sb-emg".into(),
                checkpoint_id: "cp-emg-1".into(),
                node_id: "node-a".into(),
                remote_state: CheckpointRemoteState::Failed {
                    reason: "late error".into(),
                },
                at_unix_ms: 1_300,
            })
            .expect("durable stays durable")
            .expect("cp");
        assert_eq!(no_regress.remote_state, CheckpointRemoteState::Durable);
        assert!(matches!(
            plane.apply_checkpoint_delete_event(&CheckpointDeleteEvent {
                tenant: "t1".into(),
                source_sandbox: "sb-emg".into(),
                checkpoint_id: "cp-emg-1".into(),
                node_id: "node-a".into(),
                deleted: true,
                gc_deleted_blobs: Some(0),
                error: None,
                at_unix_ms: 1_400,
            }),
            Err(ControlError::InvalidNodeState(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gpu_checkpoint_scheduler_enforces_arch_driver_vram_and_capability_fail_closed() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let cloud_policy = CloudIsolationPolicy {
            allowed_classes: vec![IsolationClass::UserKernel, IsolationClass::MicroVm],
            trusted_internal_cluster: false,
        };

        let gpu_caps = vec![
            RuntimeCapability::InvokeHttp,
            RuntimeCapability::PosixExec,
            RuntimeCapability::FilesystemRpc,
            RuntimeCapability::SubCoreCpu,
            RuntimeCapability::GpuNvidia,
            RuntimeCapability::GpuMemoryCheckpoint,
        ];

        // Source node: sm_89 (L4), driver 550.54.15, 24 GiB VRAM, cuda-checkpoint available.
        let src_node = NodeId::new("n-l4-src").expect("node");
        plane
            .heartbeat_with_metrics(
                src_node.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 32_768,
                    physical_cpu: 8,
                    physical_memory_mib: 32_768,
                    isolation_classes: vec![IsolationClass::UserKernel],
                    capabilities: gpu_caps.clone(),
                    capacity_cpu_millicores: 8_000,
                    capacity_gpus: 1,
                    gpu_model: Some("nvidia-l4".to_owned()),
                    gpu_vram_mib: 24_576,
                    cuda_driver_version: Some("550.54.15".to_owned()),
                    gpu_arch: Some("sm_89".to_owned()),
                    cuda_checkpoint_available: true,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb src");

        // Incompatible node 1: sm_90 (H100) — wrong GPU arch!
        plane
            .heartbeat_with_metrics(
                NodeId::new("n-h100-sm90").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 32_768,
                    physical_cpu: 8,
                    physical_memory_mib: 32_768,
                    isolation_classes: vec![IsolationClass::UserKernel],
                    capabilities: gpu_caps.clone(),
                    capacity_cpu_millicores: 8_000,
                    capacity_gpus: 2,
                    gpu_model: Some("nvidia-h100".to_owned()),
                    gpu_vram_mib: 81_920,
                    cuda_driver_version: Some("550.90.07".to_owned()),
                    gpu_arch: Some("sm_90".to_owned()),
                    cuda_checkpoint_available: true,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb h100");

        // Incompatible node 2: sm_89, but older driver (550.40 < 550.54).
        plane
            .heartbeat_with_metrics(
                NodeId::new("n-l4-old-drv").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 32_768,
                    physical_cpu: 8,
                    physical_memory_mib: 32_768,
                    isolation_classes: vec![IsolationClass::UserKernel],
                    capabilities: gpu_caps.clone(),
                    capacity_cpu_millicores: 8_000,
                    capacity_gpus: 2,
                    gpu_model: Some("nvidia-l4".to_owned()),
                    gpu_vram_mib: 24_576,
                    cuda_driver_version: Some("550.40.01".to_owned()),
                    gpu_arch: Some("sm_89".to_owned()),
                    cuda_checkpoint_available: true,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb old drv");

        // Incompatible node 3: sm_89, driver 550.90, but insufficient VRAM (12 GiB < 24 GiB).
        plane
            .heartbeat_with_metrics(
                NodeId::new("n-sm89-low-vram").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 32_768,
                    physical_cpu: 8,
                    physical_memory_mib: 32_768,
                    isolation_classes: vec![IsolationClass::UserKernel],
                    capabilities: gpu_caps.clone(),
                    capacity_cpu_millicores: 8_000,
                    capacity_gpus: 2,
                    gpu_model: Some("nvidia-l4".to_owned()),
                    gpu_vram_mib: 12_288,
                    cuda_driver_version: Some("550.90.07".to_owned()),
                    gpu_arch: Some("sm_89".to_owned()),
                    cuda_checkpoint_available: true,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb low vram");

        // Incompatible node 4: sm_89, driver 550.90, 24 GiB VRAM, but lacks GpuMemoryCheckpoint.
        plane
            .heartbeat_with_metrics(
                NodeId::new("n-l4-no-cc").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 32_768,
                    physical_cpu: 8,
                    physical_memory_mib: 32_768,
                    isolation_classes: vec![IsolationClass::UserKernel],
                    capabilities: vec![
                        RuntimeCapability::InvokeHttp,
                        RuntimeCapability::PosixExec,
                        RuntimeCapability::GpuNvidia,
                    ],
                    capacity_cpu_millicores: 8_000,
                    capacity_gpus: 2,
                    gpu_model: Some("nvidia-l4".to_owned()),
                    gpu_vram_mib: 24_576,
                    cuda_driver_version: Some("550.90.07".to_owned()),
                    gpu_arch: Some("sm_89".to_owned()),
                    cuda_checkpoint_available: false,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb no cc");

        // Create, run, and pause a GPU sandbox on n-l4-src -> records gpu_compat on CheckpointRecord
        // and immediately frees n-l4-src's GPU slot while Paused!
        let key = SandboxKey::new("t1", SandboxId::new("sb-gpu-cp").expect("id")).expect("key");
        let spec = SandboxSpec {
            image_ref: "nvcr.io/nvidia/pytorch:24.08".to_owned(),
            vcpu_count: 2,
            memory_mib: 4_096,
            hard_ttl: Some(Duration::from_secs(300)),
            lease_ttl: Some(Duration::from_secs(120)),
            renewal_window: Duration::from_secs(10),
        };
        let policy = SandboxPolicy {
            isolation: IsolationRequirement {
                min_class: IsolationClass::UserKernel,
                max_class: Some(IsolationClass::UserKernel),
                upgrade_policy: IsolationUpgradePolicy::PinExact,
                required_capabilities: vec![
                    RuntimeCapability::GpuNvidia,
                    RuntimeCapability::GpuMemoryCheckpoint,
                ],
            },
            gpu_count: 1,
            ..SandboxPolicy::default()
        };
        let created = plane
            .create_with_policy(
                CreateRequest {
                    key: key.clone(),
                    spec,
                    idempotency_key: IdempotencyKey::new("gpu-cp-create").expect("idem"),
                    now_unix_ms: 1_100,
                },
                policy,
            )
            .expect("create");
        let start_cmd = plane
            .assign_node(
                &key,
                &src_node,
                created.sandbox.revision,
                IdempotencyKey::new("gpu-cp-assign").expect("idem"),
            )
            .expect("assign");
        let running = plane
            .apply_node_event(
                &key,
                NodeEvent {
                    operation_id: start_cmd.operation_id,
                    sandbox: "sb-gpu-cp".to_owned(),
                    generation: start_cmd.generation,
                    fence_token: start_cmd.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("running");

        // While Running, n-l4-src has 0 available GPUs.
        let src_view_running = plane
            .state()
            .expect("state")
            .node_capacities()
            .into_iter()
            .find(|n| n.id == "n-l4-src")
            .expect("src node");
        assert_eq!(src_view_running.available_gpus, 0);

        // Pause -> CheckpointRecord captures gpu_compat (sm_89, 550.54, 24576 MiB) and releases GPU!
        let pause_op = plane
            .request_node_command(
                &key,
                running.revision,
                IdempotencyKey::new("gpu-cp-pause").expect("idem"),
                OperationKind::Snapshot,
                DesiredState::Paused,
                NodeCommandKind::Snapshot {
                    checkpoint_id: "cp-gpu-1".to_owned(),
                },
            )
            .expect("pause op");
        let _paused = plane
            .apply_node_event(
                &key,
                NodeEvent {
                    operation_id: pause_op.operation.id,
                    sandbox: "sb-gpu-cp".to_owned(),
                    generation: pause_op.operation.generation,
                    fence_token: pause_op.operation.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "sb-gpu-cp".to_owned(),
                        checkpoint_id: "cp-gpu-1".to_owned(),
                    }),
                    error: None,
                    attestation: None,
                },
            )
            .expect("paused");

        let state = plane.state().expect("state");
        let cp_rec = state
            .checkpoints
            .iter()
            .find(|c| c.checkpoint_id == "cp-gpu-1")
            .expect("checkpoint record");
        let gpu_compat = cp_rec.gpu_compat.as_ref().expect("derived gpu_compat");
        assert_eq!(gpu_compat.gpu_arch, "sm_89");
        assert_eq!(gpu_compat.driver_major, 550);
        assert_eq!(gpu_compat.driver_minor, 54);
        assert_eq!(gpu_compat.vram_mib, 24_576);
        assert_eq!(gpu_compat.gpu_count, 1);

        // Zero GPU hold while Paused: n-l4-src immediately shows 1 available GPU again!
        let src_view_paused = state
            .node_capacities()
            .into_iter()
            .find(|n| n.id == "n-l4-src")
            .expect("src node");
        assert_eq!(src_view_paused.available_gpus, 1);

        // Cordon n-l4-src -> ONLY incompatible nodes remain -> scheduler MUST fail closed (None)!
        plane
            .set_node_lifecycle_state(
                &src_node,
                NodeLifecycleState::Cordoned,
                Some("maintenance".to_owned()),
                None,
                1_200,
            )
            .expect("cordon src");
        let state_cordoned = plane.state().expect("state");
        let sb_paused = state_cordoned
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "sb-gpu-cp")
            .expect("paused sb");
        assert!(
            state_cordoned
                .select_node_for_sandbox_with_policy(
                    sb_paused,
                    None,
                    1_250,
                    60_000,
                    SchedulerStrategy::LeastLoaded,
                    &[],
                    Some(&cloud_policy),
                )
                .expect("select ok")
                .is_none(),
            "incompatible sm_90, old driver, low VRAM, and non-cuda-checkpoint nodes must all fail closed"
        );

        // Register a compatible peer node (sm_89, newer minor driver 550.90, 24 GiB VRAM, GpuMemoryCheckpoint).
        plane
            .heartbeat_with_metrics(
                NodeId::new("n-l4-peer").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 32_768,
                    physical_cpu: 8,
                    physical_memory_mib: 32_768,
                    isolation_classes: vec![IsolationClass::UserKernel],
                    capabilities: gpu_caps,
                    capacity_cpu_millicores: 8_000,
                    capacity_gpus: 1,
                    gpu_model: Some("nvidia-l4".to_owned()),
                    gpu_vram_mib: 24_576,
                    cuda_driver_version: Some("550.90.07".to_owned()),
                    gpu_arch: Some("sm_89".to_owned()),
                    cuda_checkpoint_available: true,
                    ..NodeHeartbeatMetrics::default()
                },
                1_250,
            )
            .expect("hb compatible peer");

        let state_with_peer = plane.state().expect("state");
        let sb_paused2 = state_with_peer
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "sb-gpu-cp")
            .expect("paused sb");
        let selected = state_with_peer
            .select_node_for_sandbox_with_policy(
                sb_paused2,
                None,
                1_260,
                60_000,
                SchedulerStrategy::LeastLoaded,
                &[],
                Some(&cloud_policy),
            )
            .expect("select ok")
            .expect("must select compatible sm_89 peer");
        assert_eq!(selected.id, "n-l4-peer");
    }

    #[test]
    fn node_heartbeat_persists_host_zram_telemetry_and_deserializes_legacy_payloads() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let gib = 1024_u64 * 1024 * 1024;
        let zram = mabox_protocol::HostZramStatus {
            active_devices: 1,
            comp_algorithm: Some("zstd".to_owned()),
            total_disksize_bytes: 16 * gib,
            orig_data_bytes: 4 * gib,
            compr_data_bytes: gib,
            mem_used_total_bytes: gib + 128 * 1024 * 1024,
            compression_ratio_milli: 4_000,
            headroom_bytes: 12 * gib,
            swap_faults_total: 42,
        };
        plane
            .heartbeat_with_metrics(
                NodeId::new("node-zram-1").expect("node"),
                NodeHeartbeatMetrics {
                    capacity_cpu: 16,
                    capacity_memory_mib: 32_768,
                    physical_cpu: 16,
                    physical_memory_mib: 32_768,
                    host_memory_used_pct: 45,
                    host_cpu_used_pct: 20,
                    host_zram: Some(zram.clone()),
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("heartbeat with zram");

        let views = plane.store.state.node_capacities();
        let view = views
            .iter()
            .find(|v| v.id == "node-zram-1")
            .expect("node capacity view");
        assert_eq!(view.host_zram, Some(zram.clone()));

        let persisted = plane
            .store
            .state
            .nodes
            .iter()
            .find(|n| n.id == "node-zram-1")
            .expect("persisted node")
            .clone();
        assert_eq!(persisted.host_zram, Some(zram));

        // Backward compatibility: legacy PersistedNode JSON without `host_zram` deserializes cleanly.
        let mut node_json = serde_json::to_value(&persisted).expect("serialize PersistedNode");
        node_json.as_object_mut().expect("obj").remove("host_zram");
        let legacy_node: PersistedNode =
            serde_json::from_value(node_json).expect("deserialize legacy PersistedNode");
        assert!(legacy_node.host_zram.is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn fractional_gpu_vram_colocation_and_backfill_preemption_planning() {
        use mabox_core::fsm::node::GpuSchedulingClass;

        // 1. Policy validation for gpu_vram_mib & gpu_mps.
        let mut bad_policy = SandboxPolicy {
            gpu_count: 0,
            gpu_vram_mib: Some(16_384),
            ..SandboxPolicy::default()
        };
        assert!(bad_policy.validate().is_err());
        bad_policy.gpu_count = 1;
        bad_policy.gpu_vram_mib = Some(0);
        assert!(bad_policy.validate().is_err());
        bad_policy.gpu_vram_mib = None;
        bad_policy.gpu_count = 0;
        bad_policy.gpu_mps = true;
        assert!(bad_policy.validate().is_err());

        // 2. Co-locate multiple fractional GPU sandboxes on a single 80 GiB A100 node.
        let mut plane = ControlPlane::new(MemoryStore::default());
        let cloud_policy = CloudIsolationPolicy {
            allowed_classes: vec![IsolationClass::UserKernel, IsolationClass::MicroVm],
            trusted_internal_cluster: false,
        };
        let a100_id = NodeId::new("n-a100-1").expect("node");
        plane
            .heartbeat_with_metrics(
                a100_id.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 16,
                    capacity_memory_mib: 65_536,
                    physical_cpu: 16,
                    physical_memory_mib: 65_536,
                    isolation_classes: vec![IsolationClass::UserKernel],
                    capabilities: vec![
                        RuntimeCapability::InvokeHttp,
                        RuntimeCapability::PosixExec,
                        RuntimeCapability::FilesystemRpc,
                        RuntimeCapability::GpuNvidia,
                        RuntimeCapability::GpuMemoryCheckpoint,
                    ],
                    capacity_cpu_millicores: 16_000,
                    capacity_gpus: 1,
                    gpu_model: Some("nvidia-a100".to_owned()),
                    gpu_vram_mib: 81_920,
                    cuda_driver_version: Some("580.196.07".to_owned()),
                    gpu_arch: Some("sm_80".to_owned()),
                    cuda_checkpoint_available: true,
                    ..NodeHeartbeatMetrics::default()
                },
                1_000,
            )
            .expect("hb a100");

        let mk_spec = || SandboxSpec {
            image_ref: "nvcr.io/nvidia/vllm:latest".to_owned(),
            vcpu_count: 2,
            memory_mib: 4_096,
            hard_ttl: Some(Duration::from_secs(600)),
            lease_ttl: Some(Duration::from_secs(300)),
            renewal_window: Duration::from_secs(30),
        };
        let backfill_policy = SandboxPolicy {
            isolation: IsolationRequirement {
                min_class: IsolationClass::UserKernel,
                max_class: None,
                upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
                required_capabilities: Vec::new(),
            },
            gpu_count: 1,
            gpu_vram_mib: Some(40_960),
            gpu_scheduling_class: GpuSchedulingClass::Backfill,
            gpu_mps: true,
            ..SandboxPolicy::default()
        };
        backfill_policy.validate().expect("valid backfill policy");

        let bf1_key = SandboxKey::new("t1", SandboxId::new("bf-1").expect("id")).expect("key");
        let bf1 = plane
            .create_with_policy(
                CreateRequest {
                    key: bf1_key.clone(),
                    spec: mk_spec(),
                    idempotency_key: IdempotencyKey::new("bf-1-create").expect("idem"),
                    now_unix_ms: 1_100,
                },
                backfill_policy.clone(),
            )
            .expect("create bf1");
        let assigned1 = plane
            .assign_node(
                &bf1_key,
                &a100_id,
                bf1.sandbox.revision,
                IdempotencyKey::new("bf-1-assign").expect("idem"),
            )
            .expect("assign bf1");
        plane
            .apply_node_event(
                &bf1_key,
                NodeEvent {
                    operation_id: assigned1.operation_id,
                    sandbox: "bf-1".to_owned(),
                    generation: assigned1.generation,
                    fence_token: assigned1.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("bf1 running");

        // Second 40 GiB fractional sandbox fits right beside bf-1 on the same A100!
        let bf2_key = SandboxKey::new("t1", SandboxId::new("bf-2").expect("id")).expect("key");
        let bf2 = plane
            .create_with_policy(
                CreateRequest {
                    key: bf2_key.clone(),
                    spec: mk_spec(),
                    idempotency_key: IdempotencyKey::new("bf-2-create").expect("idem"),
                    now_unix_ms: 1_200,
                },
                backfill_policy,
            )
            .expect("create bf2");
        let state_mid = plane.state().expect("state mid");
        let cap_mid = state_mid
            .node_capacities()
            .into_iter()
            .find(|n| n.id == "n-a100-1")
            .expect("cap mid");
        assert_eq!(cap_mid.capacity_gpu_vram_mib, 81_920);
        assert_eq!(cap_mid.allocated_gpu_vram_mib, 40_960);
        assert_eq!(cap_mid.available_gpu_vram_mib, 40_960);
        assert_eq!(cap_mid.allocated_gpus, 0);

        let sb_bf2 = state_mid
            .sandboxes
            .iter()
            .find(|s| s.sandbox == "bf-2")
            .expect("bf2");
        let picked_bf2 = state_mid
            .select_node_for_sandbox_with_policy(
                sb_bf2,
                None,
                1_250,
                60_000,
                SchedulerStrategy::LeastLoaded,
                &[],
                Some(&cloud_policy),
            )
            .expect("select")
            .expect("second fractional 40 GiB workload must co-locate on same A100");
        assert_eq!(picked_bf2.id, "n-a100-1");

        let assigned2 = plane
            .assign_node(
                &bf2_key,
                &a100_id,
                bf2.sandbox.revision,
                IdempotencyKey::new("bf-2-assign").expect("idem"),
            )
            .expect("assign bf2");
        plane
            .apply_node_event(
                &bf2_key,
                NodeEvent {
                    operation_id: assigned2.operation_id,
                    sandbox: "bf-2".to_owned(),
                    generation: assigned2.generation,
                    fence_token: assigned2.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("bf2 running");

        // Now all 80 GiB is occupied by two Backfill sandboxes.
        // Incoming high-priority Interactive request needing 40 GiB cannot fit directly,
        // so preemption planner picks only ONE backfill victim (minimum disruption).
        let state_full = plane.state().expect("state full");
        let caps_full = state_full.node_capacities();
        assert_eq!(caps_full[0].available_gpu_vram_mib, 0);

        let interactive_40g = SchedulingRequirements {
            tenant: "t2",
            cpu_millicores: 2_000,
            memory_mib: 4_096,
            gpu_count: 1,
            gpu_vram_mib: Some(40_960),
            gpu_scheduling_class: GpuSchedulingClass::Interactive,
            gpu_model: Some("nvidia-a100"),
            min_cuda_driver: Some("580.0"),
            isolation: IsolationRequirement {
                min_class: IsolationClass::UserKernel,
                max_class: None,
                upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
                required_capabilities: vec![RuntimeCapability::GpuNvidia],
            },
            required_compat_class: None,
            gpu_checkpoint_compat: None,
            cloud_policy: Some(&cloud_policy),
            anti_affinity: None,
            exclude_sandbox: None,
        };
        assert!(
            select_node_for_requirements_from_capacities_and_peers(
                &caps_full,
                None,
                &interactive_40g,
                1_350,
                60_000,
                SchedulerStrategy::LeastLoaded,
                None,
                &[],
            )
            .is_none()
        );
        let plan_40g = select_gpu_backfill_preemption_plan(
            &caps_full,
            &state_full.sandboxes,
            &interactive_40g,
            1_350,
            60_000,
            None,
        )
        .expect("interactive 40g must plan 1 backfill victim");
        assert_eq!(plan_40g.node_id, "n-a100-1");
        assert_eq!(plan_40g.victims.len(), 1);
        assert_eq!(plan_40g.reclaimed_vram_mib, 40_960);

        // Incoming Interactive whole-GPU (80 GiB) request preempts both backfill victims.
        let interactive_whole = SchedulingRequirements {
            gpu_vram_mib: None,
            ..interactive_40g.clone()
        };
        let plan_whole = select_gpu_backfill_preemption_plan(
            &caps_full,
            &state_full.sandboxes,
            &interactive_whole,
            1_350,
            60_000,
            None,
        )
        .expect("interactive whole-GPU must plan 2 backfill victims");
        assert_eq!(plan_whole.victims.len(), 2);
        assert_eq!(plan_whole.reclaimed_vram_mib, 81_920);

        // A Backfill request NEVER preempts another Backfill sandbox.
        let backfill_req = SchedulingRequirements {
            gpu_scheduling_class: GpuSchedulingClass::Backfill,
            ..interactive_40g.clone()
        };
        assert!(
            select_gpu_backfill_preemption_plan(
                &caps_full,
                &state_full.sandboxes,
                &backfill_req,
                1_350,
                60_000,
                None,
            )
            .is_none()
        );

        // Pool filter and heartbeat freshness / unlimited-age (`max_heartbeat_age_ms == 0`) boundaries.
        assert!(
            select_gpu_backfill_preemption_plan(
                &caps_full,
                &state_full.sandboxes,
                &interactive_40g,
                1_350,
                60_000,
                Some("default"),
            )
            .is_some()
        );
        assert!(
            select_gpu_backfill_preemption_plan(
                &caps_full,
                &state_full.sandboxes,
                &interactive_40g,
                1_350,
                60_000,
                Some("other-pool"),
            )
            .is_none()
        );
        assert!(
            select_gpu_backfill_preemption_plan(
                &caps_full,
                &state_full.sandboxes,
                &interactive_40g,
                999_999,
                100,
                None,
            )
            .is_none()
        );
        assert!(
            select_gpu_backfill_preemption_plan(
                &caps_full,
                &state_full.sandboxes,
                &interactive_40g,
                999_999,
                0,
                None,
            )
            .is_some()
        );

        // Record incremental allocation updates VRAM budget cleanly too.
        let mut cap_copy = cap_mid;
        cap_copy.record_active_sandbox_allocation(sb_bf2);
        assert_eq!(cap_copy.allocated_gpu_vram_mib, 81_920);
        assert_eq!(cap_copy.available_gpu_vram_mib, 0);

        // Candidate filter and guard boundaries for plan_gpu_backfill_preemption_for_node.
        let template_sb = state_full.sandboxes[0].clone();
        let mut sb_other_node = template_sb.clone();
        sb_other_node.sandbox = "bf-other-node".to_owned();
        sb_other_node.assigned_node = Some("n-other".to_owned());
        let mut sb_paused = template_sb.clone();
        sb_paused.sandbox = "bf-paused".to_owned();
        sb_paused.observed = SandboxStateWire::Paused;
        let mut sb_interactive = template_sb.clone();
        sb_interactive.sandbox = "sb-interactive".to_owned();
        sb_interactive.policy.gpu_scheduling_class = GpuSchedulingClass::Interactive;
        let mut sb_cpu_only = template_sb.clone();
        sb_cpu_only.sandbox = "bf-cpu-only".to_owned();
        sb_cpu_only.policy.gpu_count = 0;
        sb_cpu_only.policy.gpu_vram_mib = None;

        let non_victims = vec![sb_other_node, sb_paused, sb_interactive, sb_cpu_only];
        assert!(
            plan_gpu_backfill_preemption_for_node(&caps_full[0], &non_victims, &interactive_40g)
                .is_none()
        );
        let mut mixed = non_victims;
        mixed.push(template_sb.clone());
        let mixed_plan =
            plan_gpu_backfill_preemption_for_node(&caps_full[0], &mixed, &interactive_40g)
                .expect("only the single real GPU backfill victim is selected");
        assert_eq!(
            mixed_plan.victims,
            vec![(template_sb.tenant, template_sb.sandbox)]
        );
        let mut unsched = caps_full[0].clone();
        unsched.schedulable = false;
        assert!(
            plan_gpu_backfill_preemption_for_node(&unsched, &mixed, &interactive_40g).is_none()
        );
        let cpu_req = SchedulingRequirements {
            gpu_count: 0,
            ..interactive_40g
        };
        assert!(plan_gpu_backfill_preemption_for_node(&caps_full[0], &mixed, &cpu_req).is_none());
    }

    #[test]
    fn sandbox_policy_hpc_fields_and_l0_gpu_rdma_fail_closed_validation() {
        let default_json = serde_json::to_string(&SandboxPolicy::default()).expect("serialize");
        for field in [
            "shm_size_bytes",
            "rlimit_nofile",
            "pids_limit",
            "allow_tmp_exec",
            "omit_cfs_cpu_quota",
        ] {
            assert!(
                !default_json.contains(field),
                "default policy JSON must omit {field}"
            );
        }

        // Zero bounds fail closed.
        let bad_shm = SandboxPolicy {
            shm_size_bytes: Some(0),
            ..SandboxPolicy::default()
        };
        assert!(bad_shm.validate().is_err());

        let bad_nofile = SandboxPolicy {
            rlimit_nofile: Some(0),
            ..SandboxPolicy::default()
        };
        assert!(bad_nofile.validate().is_err());

        let bad_pids = SandboxPolicy {
            pids_limit: Some(0),
            ..SandboxPolicy::default()
        };
        assert!(bad_pids.validate().is_err());

        // L0 Isolate pinned via PinExact or max_class=Isolate rejects gpu_count > 0.
        let l0_gpu_pin = SandboxPolicy {
            gpu_count: 1,
            isolation: IsolationRequirement {
                min_class: IsolationClass::Isolate,
                max_class: None,
                upgrade_policy: IsolationUpgradePolicy::PinExact,
                required_capabilities: Vec::new(),
            },
            ..SandboxPolicy::default()
        };
        assert!(l0_gpu_pin.validate().is_err());

        let l0_gpu_max = SandboxPolicy {
            gpu_count: 1,
            isolation: IsolationRequirement {
                min_class: IsolationClass::Isolate,
                max_class: Some(IsolationClass::Isolate),
                upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
                required_capabilities: Vec::new(),
            },
            ..SandboxPolicy::default()
        };
        assert!(l0_gpu_max.validate().is_err());

        // Valid L1 crun HPC + RDMA policy passes validation & roundtrips cleanly.
        let hpc = SandboxPolicy {
            gpu_count: 8,
            shm_size_bytes: Some(64 * 1024 * 1024 * 1024),
            rlimit_nofile: Some(1_048_576),
            pids_limit: Some(65_536),
            allow_tmp_exec: true,
            omit_cfs_cpu_quota: true,
            isolation: IsolationRequirement {
                min_class: IsolationClass::Container,
                max_class: Some(IsolationClass::Container),
                upgrade_policy: IsolationUpgradePolicy::PinExact,
                required_capabilities: vec![
                    RuntimeCapability::GpuNvidia,
                    RuntimeCapability::RdmaPassthrough,
                ],
            },
            ..SandboxPolicy::default()
        };
        assert!(hpc.validate().is_ok());
        let encoded = serde_json::to_string(&hpc).expect("encode");
        let decoded: SandboxPolicy = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, hpc);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn burstable_cpu_policy_profile_validation_and_metering_window_boundaries() {
        let max_burst = mabox_core::fsm::node::MAX_BURST_VCPUS;

        // SandboxPolicy::validate boundaries for cpu_burst_vcpus.
        assert!(
            SandboxPolicy {
                cpu_burst_vcpus: Some(0),
                ..SandboxPolicy::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            SandboxPolicy {
                cpu_burst_vcpus: Some(1),
                ..SandboxPolicy::default()
            }
            .validate()
            .is_ok()
        );
        assert!(
            SandboxPolicy {
                cpu_burst_vcpus: Some(max_burst),
                ..SandboxPolicy::default()
            }
            .validate()
            .is_ok()
        );
        assert!(
            SandboxPolicy {
                cpu_burst_vcpus: Some(max_burst + 1),
                ..SandboxPolicy::default()
            }
            .validate()
            .is_err()
        );

        // RuntimeProfile::validate boundaries for default_cpu_burst_vcpus.
        let base_profile = ProfileCatalog::builtin()
            .get("default")
            .expect("default profile")
            .clone();

        let mut p = base_profile.clone();
        p.default_cpu_burst_vcpus = Some(0);
        assert!(p.validate().is_err());

        let mut p = base_profile.clone();
        p.default_cpu_burst_vcpus = Some(max_burst + 1);
        assert!(p.validate().is_err());

        let mut p = base_profile.clone();
        p.default_vcpu_count = 1;
        p.default_cpu_burst_vcpus = Some(max_burst);
        p.max_vcpu_count = None;
        assert!(p.validate().is_ok());

        let mut p = base_profile.clone();
        p.default_vcpu_count = 4;
        p.default_cpu_burst_vcpus = Some(2);
        assert!(p.validate().is_err());

        let mut p = base_profile.clone();
        p.default_vcpu_count = 4;
        p.default_cpu_burst_vcpus = Some(4);
        p.max_vcpu_count = Some(4);
        assert!(p.validate().is_ok());

        let mut p = base_profile.clone();
        p.default_vcpu_count = 2;
        p.default_cpu_burst_vcpus = Some(3);
        p.max_vcpu_count = Some(4);
        assert!(p.validate().is_ok());

        let mut p = base_profile;
        p.default_vcpu_count = 2;
        p.default_cpu_burst_vcpus = Some(5);
        p.max_vcpu_count = Some(4);
        assert!(p.validate().is_err());

        // ControlState::compute_metering exact [from_unix_ms, to_unix_ms] window boundaries.
        let mut state = ControlState::default();
        state.audit_events.push(AuditEvent {
            event_id: "ev-cpu-1".to_owned(),
            at_unix_ms: 5_000,
            tenant: "t-win".to_owned(),
            sandbox: "sb-win".to_owned(),
            action: METERING_TELEMETRY_ACTION.to_owned(),
            actor: "node-1".to_owned(),
            operation_id: Some("op-1".to_owned()),
            details: serde_json::json!({
                "generation": 1,
                "fence_token": 1,
                "consumed_cpu_usec": 1_500_001
            }),
        });
        assert_eq!(
            state
                .compute_metering(Some("t-win"), 5_000, 5_001)
                .total_consumed_cpu_ms,
            1_501
        );
        assert_eq!(
            state
                .compute_metering(Some("t-win"), 4_999, 5_000)
                .total_consumed_cpu_ms,
            1_501
        );
        assert_eq!(
            state
                .compute_metering(Some("t-win"), 5_001, 6_000)
                .total_consumed_cpu_ms,
            0
        );
        assert_eq!(
            state
                .compute_metering(Some("t-win"), 4_000, 4_999)
                .total_consumed_cpu_ms,
            0
        );

        // ProfileCatalog::find_golden_for_shape matches effective burstable guest vCPU count.
        let mut catalog = ProfileCatalog::builtin();
        let mut burst_default = catalog.get("default").expect("default").clone();
        burst_default.default_vcpu_count = 2;
        burst_default.default_cpu_burst_vcpus = Some(8);
        burst_default.default_memory_mib = 2048;
        burst_default.golden_snapshot = Some(GoldenSnapshotRef {
            source_sandbox: "golden-default-burst8".to_owned(),
            checkpoint_id: "golden-1".to_owned(),
            working_set: None,
        });
        catalog.upsert(burst_default).expect("upsert");
        assert_eq!(
            catalog
                .find_golden_for_shape(8, 2048, None)
                .map(|p| p.name.as_str()),
            Some("default")
        );
        assert!(catalog.find_golden_for_shape(2, 2048, None).is_none());
    }

    #[test]
    fn is_ephemeral_fork_local_only_covers_rl_ephemeral_and_non_fork_issue_312() {
        let default_policy = SandboxPolicy::default();
        assert!(!is_ephemeral_fork_local_only("fork-1", &default_policy));
        assert!(!is_ephemeral_fork_local_only("cp-1", &default_policy));

        let ephemeral_policy = SandboxPolicy {
            ephemeral: true,
            ..SandboxPolicy::default()
        };
        assert!(is_ephemeral_fork_local_only("fork-1", &ephemeral_policy));
        assert!(!is_ephemeral_fork_local_only("cp-1", &ephemeral_policy));

        let local_only_policy = SandboxPolicy {
            checkpoint_durability: CheckpointDurability::LocalOnly,
            ..SandboxPolicy::default()
        };
        assert!(is_ephemeral_fork_local_only("fork-1", &local_only_policy));

        for rl_profile in ["rl", "RL", "rl-ppo", "rl_grpo"] {
            let p = SandboxPolicy {
                profile: Some(rl_profile.to_owned()),
                ..SandboxPolicy::default()
            };
            assert!(is_ephemeral_fork_local_only("fork-1", &p), "{rl_profile}");
            assert!(!is_ephemeral_fork_local_only("cp-1", &p), "{rl_profile}");
        }

        let coding = SandboxPolicy {
            profile: Some("coding".to_owned()),
            ..SandboxPolicy::default()
        };
        assert!(!is_ephemeral_fork_local_only("fork-1", &coding));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn scheduler_coolness_beats_cache_affinity_and_planners_enforce_anti_affinity_ephemeral_and_hd_cap_issue_145()
     {
        // 1. RebalanceConfig ceiling math & Scheduler coolness before cache affinity.
        let cfg = RebalanceConfig::default();
        assert_eq!(cfg.target_memory_ceiling_pct(), 75);
        assert_eq!(cfg.target_cpu_ceiling_pct(), 75);
        assert!(cfg.is_node_cool(74, 74));
        assert!(!cfg.is_node_cool(75, 10));
        assert!(!cfg.is_node_cool(10, 75));

        let disabled_cfg = RebalanceConfig {
            max_host_memory_used_pct: 0,
            max_host_cpu_used_pct: 0,
            ..RebalanceConfig::default()
        };
        assert_eq!(disabled_cfg.target_memory_ceiling_pct(), 0);
        assert_eq!(disabled_cfg.target_cpu_ceiling_pct(), 0);
        assert!(disabled_cfg.is_node_cool(99, 99));

        let mut plane = ControlPlane::new(MemoryStore::default());
        let hot_cached = NodeId::new("node-hot-cached").expect("hot");
        let cool_cold = NodeId::new("node-cool-cold").expect("cool");
        plane
            .heartbeat_with_metrics(
                hot_cached.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: 82,
                    host_cpu_used_pct: 30,
                    cached_artifacts: vec!["tmpl:python-ml".to_owned()],
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb hot");
        plane
            .heartbeat_with_metrics(
                cool_cold.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: 25,
                    host_cpu_used_pct: 20,
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb cool");
        let st = plane.state().expect("st");
        let caps = st.node_capacities();
        let req = SchedulingRequirements {
            tenant: "acme",
            cpu_millicores: 2_000,
            memory_mib: 2_048,
            gpu_count: 0,
            gpu_vram_mib: None,
            gpu_scheduling_class: mabox_core::fsm::node::GpuSchedulingClass::Interactive,
            gpu_model: None,
            min_cuda_driver: None,
            isolation: IsolationRequirement::default(),
            required_compat_class: None,
            gpu_checkpoint_compat: None,
            cloud_policy: None,
            anti_affinity: None,
            exclude_sandbox: None,
        };
        let pref = vec!["tmpl:python-ml".to_owned()];
        for strategy in [
            SchedulerStrategy::LeastLoaded,
            SchedulerStrategy::MostLoaded,
        ] {
            let chosen = select_node_for_requirements_from_capacities_and_peers(
                &caps, None, &req, 10_000, 60_000, strategy, None, &pref,
            )
            .expect("chosen");
            assert_eq!(
                chosen.id, "node-cool-cold",
                "{strategy:?} must prefer cool node over warm-cached pressured node"
            );
        }

        // 2. Hard anti-affinity blocks co-location in plan_rebalance & plan_defrag;
        //    HighDensity caps per-source spike migrations; drain-back skips ephemeral.
        let mut p2 = ControlPlane::new(MemoryStore::default());
        let src = NodeId::new("n-src").expect("src");
        let dst_conflict = NodeId::new("n-dst-conflict").expect("dst1");
        let dst_warm = NodeId::new("n-dst-warm").expect("dst2");
        for (nid, az, mem_pct) in [
            (&src, "az-a", 88),
            (&dst_conflict, "az-b", 30),
            (&dst_warm, "az-c", 77), // >= 75% ceiling -> rejected by hysteresis!
        ] {
            p2.heartbeat_with_metrics(
                nid.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 16,
                    capacity_memory_mib: 32_768,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    host_memory_used_pct: mem_pct,
                    availability_zone: Some(az.to_owned()),
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb");
        }
        let aa_policy = SandboxPolicy {
            anti_affinity: Some(AntiAffinityPolicy::hard_node("db-cluster")),
            ..SandboxPolicy::default()
        };
        let mk_spec = || SandboxSpec {
            image_ref: "/rootfs.ext4".to_owned(),
            vcpu_count: 2,
            memory_mib: 2_048,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(60),
        };
        // Put peer-a on n-dst-conflict, peer-b on n-src (pressured).
        for (name, target_node, pol) in [
            ("peer-a", &dst_conflict, aa_policy.clone()),
            ("peer-b", &src, aa_policy),
        ] {
            let k = SandboxKey::new("acme", SandboxId::new(name).expect("id")).expect("k");
            let c = p2
                .create_with_policy(
                    CreateRequest {
                        key: k.clone(),
                        spec: mk_spec(),
                        idempotency_key: IdempotencyKey::new(format!("cr-{name}")).expect("idem"),
                        now_unix_ms: 10_000,
                    },
                    pol,
                )
                .expect("create");
            let a = p2
                .assign_node(
                    &k,
                    target_node,
                    c.sandbox.revision,
                    IdempotencyKey::new(format!("as-{name}")).expect("idem"),
                )
                .expect("assign");
            p2.apply_node_event(
                &k,
                NodeEvent {
                    operation_id: a.operation_id,
                    sandbox: k.sandbox.as_str().to_owned(),
                    generation: a.generation,
                    fence_token: a.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("running");
        }
        let st2 = p2.state().expect("st2");
        // peer-b cannot go to n-dst-conflict (Hard anti-affinity with peer-a) and cannot
        // go to n-dst-warm (77% >= 75% hysteresis ceiling) -> 0 rebalance plans!
        let reb_plans = st2.plan_rebalance(&RebalanceConfig {
            max_host_memory_used_pct: 80,
            target_headroom_pct: 5,
            evacuate_overcommitted: false,
            now_unix_ms: 10_000,
            ..RebalanceConfig::default()
        });
        assert!(
            reb_plans.is_empty(),
            "Hard anti-affinity and target headroom hysteresis must block unsafe rebalance"
        );
        // Same Hard anti-affinity check in plan_defrag!
        let defrag_plans = st2.plan_defrag(&DefragConfig {
            max_source_utilization_pct: 100,
            now_unix_ms: 10_000,
            ..DefragConfig::default()
        });
        assert!(
            defrag_plans
                .iter()
                .all(|p| !(p.sandbox == "peer-b" && p.target_node == "n-dst-conflict")),
            "plan_defrag must never violate Hard anti-affinity"
        );

        // HighDensity per-source spike cap: put 3 non-aa sandboxes on n-src and cool n-dst-warm to 20%.
        p2.heartbeat_with_metrics(
            dst_warm,
            NodeHeartbeatMetrics {
                capacity_cpu: 16,
                capacity_memory_mib: 32_768,
                physical_cpu: 8,
                physical_memory_mib: 16_384,
                host_memory_used_pct: 20,
                availability_zone: Some("az-c".to_owned()),
                ..NodeHeartbeatMetrics::default()
            },
            10_500,
        )
        .expect("cool dst_warm");
        for idx in 0..6 {
            let k = SandboxKey::new("acme", SandboxId::new(format!("hd-{idx}")).expect("id"))
                .expect("k");
            let c = p2
                .create(CreateRequest {
                    key: k.clone(),
                    spec: mk_spec(),
                    idempotency_key: IdempotencyKey::new(format!("cr-hd-{idx}")).expect("idem"),
                    now_unix_ms: 10_500,
                })
                .expect("create");
            let a = p2
                .assign_node(
                    &k,
                    &src,
                    c.sandbox.revision,
                    IdempotencyKey::new(format!("as-hd-{idx}")).expect("idem"),
                )
                .expect("assign");
            p2.apply_node_event(
                &k,
                NodeEvent {
                    operation_id: a.operation_id,
                    sandbox: k.sandbox.as_str().to_owned(),
                    generation: a.generation,
                    fence_token: a.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("running");
        }
        let st_hd = p2.state().expect("st_hd");
        // Verify serde defaults for target_headroom_pct (== 5) and max_high_density_migrations_per_source (== 2).
        let mut rebal_json =
            serde_json::to_value(RebalanceConfig::default()).expect("encode RebalanceConfig");
        if let Some(obj) = rebal_json.as_object_mut() {
            obj.remove("target_headroom_pct");
            obj.remove("max_high_density_migrations_per_source");
        }
        let decoded_rebal: RebalanceConfig =
            serde_json::from_value(rebal_json).expect("decode default RebalanceConfig");
        assert_eq!(decoded_rebal.target_headroom_pct, 5);
        assert_eq!(decoded_rebal.max_high_density_migrations_per_source, 2);

        let hd_plans = st_hd.plan_rebalance(&RebalanceConfig {
            max_host_memory_used_pct: 80,
            evacuate_overcommitted: false,
            max_high_density_migrations_per_source: 2,
            max_migrations: 8,
            now_unix_ms: 10_500,
            ..RebalanceConfig::default()
        });
        assert_eq!(
            hd_plans.len(),
            2,
            "HighDensity pressure spike must cap per-source migrations at 2"
        );
        // With cap=0 (disabled), all 4 sandboxes may migrate (kills > -> >= on line 9893).
        let hd_uncapped = st_hd.plan_rebalance(&RebalanceConfig {
            max_host_memory_used_pct: 80,
            evacuate_overcommitted: false,
            max_high_density_migrations_per_source: 0,
            max_migrations: 8,
            now_unix_ms: 10_500,
            ..RebalanceConfig::default()
        });
        assert!(
            hd_uncapped.len() > 2,
            "cap=0 must disable per-source HighDensity cap"
        );

        // plan_cross_pool_drain_back skips ephemeral sandboxes.
        let mut p3 = ControlPlane::new(MemoryStore::default());
        let spill = NodeId::new("spill-1").expect("spill");
        let prim = NodeId::new("prim-1").expect("prim");
        p3.heartbeat_with_metrics(
            spill.clone(),
            NodeHeartbeatMetrics {
                capacity_cpu: 8,
                capacity_memory_mib: 16_384,
                physical_cpu: 8,
                physical_memory_mib: 16_384,
                pool: "spillover".to_owned(),
                ..NodeHeartbeatMetrics::default()
            },
            10_000,
        )
        .expect("hb spill");
        p3.heartbeat_with_metrics(
            prim.clone(),
            NodeHeartbeatMetrics {
                capacity_cpu: 8,
                capacity_memory_mib: 16_384,
                physical_cpu: 8,
                physical_memory_mib: 16_384,
                pool: "primary".to_owned(),
                ..NodeHeartbeatMetrics::default()
            },
            10_000,
        )
        .expect("hb prim");
        let eph_k = SandboxKey::new("acme", SandboxId::new("eph-spill").expect("id")).expect("k");
        let c = p3
            .create_with_policy(
                CreateRequest {
                    key: eph_k.clone(),
                    spec: mk_spec(),
                    idempotency_key: IdempotencyKey::new("cr-eph-sp").expect("idem"),
                    now_unix_ms: 10_000,
                },
                SandboxPolicy {
                    pool: "primary".to_owned(),
                    fallback_pools: vec!["spillover".to_owned()],
                    ephemeral: true,
                    ..SandboxPolicy::default()
                },
            )
            .expect("create eph");
        let a = p3
            .assign_node(
                &eph_k,
                &spill,
                c.sandbox.revision,
                IdempotencyKey::new("as-eph-sp").expect("idem"),
            )
            .expect("assign eph");
        p3.apply_node_event(
            &eph_k,
            NodeEvent {
                operation_id: a.operation_id,
                sandbox: eph_k.sandbox.as_str().to_owned(),
                generation: a.generation,
                fence_token: a.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
        )
        .expect("run eph");
        let drain_plans = p3.state().expect("st3").plan_cross_pool_drain_back(
            "spillover",
            "primary",
            &RebalanceConfig {
                now_unix_ms: 10_000,
                ..RebalanceConfig::default()
            },
        );
        assert!(
            drain_plans.is_empty(),
            "plan_cross_pool_drain_back must skip ephemeral sandboxes"
        );

        // Durable sandbox on spillover: verify anti-affinity & now_unix_ms==0 vs >0 busy protection.
        let dur_k = SandboxKey::new("acme", SandboxId::new("dur-spill").expect("id")).expect("k");
        let c2 = p3
            .create_with_policy(
                CreateRequest {
                    key: dur_k.clone(),
                    spec: mk_spec(),
                    idempotency_key: IdempotencyKey::new("cr-dur-sp").expect("idem"),
                    now_unix_ms: 10_000,
                },
                SandboxPolicy {
                    pool: "primary".to_owned(),
                    fallback_pools: vec!["spillover".to_owned()],
                    anti_affinity: Some(AntiAffinityPolicy::hard_node("db-cluster")),
                    ..SandboxPolicy::default()
                },
            )
            .expect("create dur");
        let a2 = p3
            .assign_node(
                &dur_k,
                &spill,
                c2.sandbox.revision,
                IdempotencyKey::new("as-dur-sp").expect("idem"),
            )
            .expect("assign dur");
        p3.apply_node_event(
            &dur_k,
            NodeEvent {
                operation_id: a2.operation_id,
                sandbox: dur_k.sandbox.as_str().to_owned(),
                generation: a2.generation,
                fence_token: a2.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
        )
        .expect("run dur");
        // Without peer on prim-1, idle durable sandbox drains back cleanly.
        let ok_drain = p3.state().expect("st3b").plan_cross_pool_drain_back(
            "spillover",
            "primary",
            &RebalanceConfig {
                now_unix_ms: 10_000,
                max_heartbeat_age_ms: 60_000,
                ..RebalanceConfig::default()
            },
        );
        assert_eq!(ok_drain.len(), 1);
        // Report active ingress on spill-1 at t=10_000: with now_unix_ms=10_000 (fresh), busy sandbox is protected;
        // with now_unix_ms=0 (wall-clock fallback), old heartbeat 10_000 is stale so it is NOT treated as busy.
        p3.heartbeat_with_metrics(
            spill,
            NodeHeartbeatMetrics {
                capacity_cpu: 8,
                capacity_memory_mib: 16_384,
                physical_cpu: 8,
                physical_memory_mib: 16_384,
                pool: "spillover".to_owned(),
                active_ingress_sandboxes: vec!["dur-spill".to_owned()],
                ..NodeHeartbeatMetrics::default()
            },
            10_000,
        )
        .expect("hb spill active ingress");
        let busy_protected = p3.state().expect("st3-busy").plan_cross_pool_drain_back(
            "spillover",
            "primary",
            &RebalanceConfig {
                now_unix_ms: 10_000,
                max_heartbeat_age_ms: 60_000,
                protect_busy_sandboxes: true,
                ..RebalanceConfig::default()
            },
        );
        assert!(
            busy_protected.is_empty(),
            "now_unix_ms=10_000 must protect busy sandbox on fresh node"
        );
        let stale_fallback = p3.state().expect("st3c").plan_cross_pool_drain_back(
            "spillover",
            "primary",
            &RebalanceConfig {
                now_unix_ms: 0,
                max_heartbeat_age_ms: 60_000,
                protect_busy_sandboxes: true,
                ..RebalanceConfig::default()
            },
        );
        assert_eq!(
            stale_fallback.len(),
            1,
            "now_unix_ms=0 must fall back to wall-clock unix_now_ms (treating old heartbeat 10_000 as stale)"
        );
        // Place a Hard anti-affinity peer on prim-1 -> drain-back MUST be blocked even with protect_busy_sandboxes=false!
        let peer_k = SandboxKey::new("acme", SandboxId::new("peer-prim").expect("id")).expect("k");
        let cp = p3
            .create_with_policy(
                CreateRequest {
                    key: peer_k.clone(),
                    spec: mk_spec(),
                    idempotency_key: IdempotencyKey::new("cr-peer-p").expect("idem"),
                    now_unix_ms: 10_000,
                },
                SandboxPolicy {
                    pool: "primary".to_owned(),
                    anti_affinity: Some(AntiAffinityPolicy::hard_node("db-cluster")),
                    ..SandboxPolicy::default()
                },
            )
            .expect("create peer");
        let ap = p3
            .assign_node(
                &peer_k,
                &prim,
                cp.sandbox.revision,
                IdempotencyKey::new("as-peer-p").expect("idem"),
            )
            .expect("assign peer");
        p3.apply_node_event(
            &peer_k,
            NodeEvent {
                operation_id: ap.operation_id,
                sandbox: peer_k.sandbox.as_str().to_owned(),
                generation: ap.generation,
                fence_token: ap.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
        )
        .expect("run peer");
        let blocked_drain = p3.state().expect("st3d").plan_cross_pool_drain_back(
            "spillover",
            "primary",
            &RebalanceConfig {
                now_unix_ms: 10_000,
                max_heartbeat_age_ms: 60_000,
                protect_busy_sandboxes: false,
                ..RebalanceConfig::default()
            },
        );
        assert!(
            blocked_drain.is_empty(),
            "plan_cross_pool_drain_back must enforce Hard anti_affinity"
        );

        // Two sandboxes with the same Hard anti_affinity key on TWO pressured sources and ONE cool target:
        // record_simulated_anti_affinity_move MUST allow at most ONE to land on that target!
        let mut p4 = ControlPlane::new(MemoryStore::default());
        let p4_src0 = NodeId::new("p4-src-0").expect("src0");
        let p4_src1 = NodeId::new("p4-src-1").expect("src1");
        let p4_dst = NodeId::new("p4-dst").expect("dst");
        for src in [&p4_src0, &p4_src1] {
            p4.heartbeat_with_metrics(
                src.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 16,
                    capacity_memory_mib: 32_768,
                    physical_cpu: 16,
                    physical_memory_mib: 32_768,
                    host_memory_used_pct: 90,
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb p4 src");
        }
        p4.heartbeat_with_metrics(
            p4_dst,
            NodeHeartbeatMetrics {
                capacity_cpu: 16,
                capacity_memory_mib: 32_768,
                physical_cpu: 16,
                physical_memory_mib: 32_768,
                host_memory_used_pct: 15,
                ..NodeHeartbeatMetrics::default()
            },
            10_000,
        )
        .expect("hb p4 dst");
        for (idx, src) in [&p4_src0, &p4_src1].into_iter().enumerate() {
            let k = SandboxKey::new("acme", SandboxId::new(format!("aa-dup-{idx}")).expect("id"))
                .expect("k");
            let c = p4
                .create_with_policy(
                    CreateRequest {
                        key: k.clone(),
                        spec: mk_spec(),
                        idempotency_key: IdempotencyKey::new(format!("cr-aa-dup-{idx}"))
                            .expect("idem"),
                        now_unix_ms: 10_000,
                    },
                    SandboxPolicy {
                        anti_affinity: Some(AntiAffinityPolicy::hard_node("solo-ring")),
                        ..SandboxPolicy::default()
                    },
                )
                .expect("create");
            let a = p4
                .assign_node(
                    &k,
                    src,
                    c.sandbox.revision,
                    IdempotencyKey::new(format!("as-aa-dup-{idx}")).expect("idem"),
                )
                .expect("assign");
            p4.apply_node_event(
                &k,
                NodeEvent {
                    operation_id: a.operation_id,
                    sandbox: k.sandbox.as_str().to_owned(),
                    generation: a.generation,
                    fence_token: a.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
            )
            .expect("run");
        }
        let aa_batch = p4.state().expect("st4").plan_rebalance(&RebalanceConfig {
            max_host_memory_used_pct: 80,
            evacuate_overcommitted: false,
            max_high_density_migrations_per_source: 4,
            max_migrations: 4,
            now_unix_ms: 10_500,
            ..RebalanceConfig::default()
        });
        assert_eq!(
            aa_batch.len(),
            1,
            "simulated anti-affinity update must prevent co-locating two Hard peers on p4-dst"
        );

        // Directly verify MemoryStore fast-path ControlStore methods return Ok(Some(...))
        // rather than silently falling back to load/commit via Ok(None).
        let mut raw_mem = MemoryStore::default();
        assert!(
            raw_mem
                .try_heartbeat_with_metrics(
                    &NodeId::new("mem-fast-1").expect("node"),
                    NodeHeartbeatMetrics {
                        capacity_cpu: 4,
                        capacity_memory_mib: 8_192,
                        physical_cpu: 4,
                        physical_memory_mib: 8_192,
                        ..NodeHeartbeatMetrics::default()
                    },
                    10_000,
                )
                .expect("try_heartbeat_with_metrics")
                .is_some()
        );
        let fast_create = raw_mem
            .try_create_with_policy(
                &CreateRequest {
                    key: SandboxKey::new("acme", SandboxId::new("mem-fast-sb").expect("id"))
                        .expect("k"),
                    spec: mk_spec(),
                    idempotency_key: IdempotencyKey::new("mem-fast-cr").expect("idem"),
                    now_unix_ms: 10_000,
                },
                &SandboxPolicy::default(),
            )
            .expect("try_create_with_policy");
        assert!(fast_create.is_some());

        // Verify reconcile_node_restart_at and reconcile_node_reattach only stamp
        // persisted restart counters on the restarting node when >=1 sandbox failed closed.
        let mut rp = ControlPlane::new(MemoryStore::default());
        let rn1 = NodeId::new("reattach-n1").expect("rn1");
        let rn2 = NodeId::new("reattach-n2").expect("rn2");
        for nid in [&rn1, &rn2] {
            rp.heartbeat_with_metrics(
                nid.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb rn");
        }
        // Zero-sandbox restart & reattach must NOT stamp last_unexpected_restart_unix_ms.
        let _ = rp
            .reconcile_node_restart_at(&rn1, 20_000)
            .expect("zero restart");
        let _ = rp
            .reconcile_node_reattach(&rn1, &[], 21_000)
            .expect("zero reattach");
        let st_zero = rp.state().expect("st zero");
        let rn1_zero = st_zero
            .nodes
            .iter()
            .find(|n| n.id == "reattach-n1")
            .expect("n1");
        assert_eq!(rn1_zero.unexpected_restart_count, 0);
        assert_eq!(rn1_zero.last_unexpected_restart_unix_ms, None);

        // Assign 1 sandbox to rn1, then reattach with empty surviving list -> fails closed on rn1 only.
        let rsb = SandboxKey::new("acme", SandboxId::new("sb-reattach-1").expect("id")).expect("k");
        let rc = rp
            .create(CreateRequest {
                key: rsb.clone(),
                spec: mk_spec(),
                idempotency_key: IdempotencyKey::new("cr-reattach-1").expect("idem"),
                now_unix_ms: 25_000,
            })
            .expect("create");
        let ra = rp
            .assign_node(
                &rsb,
                &rn1,
                rc.sandbox.revision,
                IdempotencyKey::new("as-reattach-1").expect("idem"),
            )
            .expect("assign");
        rp.apply_node_event_at(
            &rsb,
            NodeEvent {
                operation_id: ra.operation_id,
                sandbox: rsb.sandbox.as_str().to_owned(),
                generation: ra.generation,
                fence_token: ra.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            26_000,
        )
        .expect("run");
        let report = rp
            .reconcile_node_reattach(&rn1, &[], 30_000)
            .expect("fail-closed reattach");
        assert_eq!(report.failed_closed_count, 1);
        let st_after = rp.state().expect("st after");
        let rn1_after = st_after
            .nodes
            .iter()
            .find(|n| n.id == "reattach-n1")
            .expect("n1");
        let rn2_after = st_after
            .nodes
            .iter()
            .find(|n| n.id == "reattach-n2")
            .expect("n2");
        assert_eq!(rn1_after.unexpected_restart_count, 1);
        assert_eq!(rn1_after.last_unexpected_restart_unix_ms, Some(30_000));
        assert_eq!(rn2_after.unexpected_restart_count, 0);
        assert_eq!(rn2_after.last_unexpected_restart_unix_ms, None);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gpu_host_surplus_overflow_and_preemptive_shedding_protect_primary_workloads_issue_235() {
        let mut cp = ControlPlane::new(MemoryStore::default());
        let gpu_node = NodeId::new("gpu-host-1").expect("id");
        let cpu_node = NodeId::new("cpu-pool-1").expect("id");

        let gpu_open = HostSurplusTelemetry {
            posture: HostSurplusPosture::Open,
            reserved_cpus: 24,
            surplus_cpus: 4,
            reserved_pinned_ram_mib: 65_536,
            surplus_memory_mib: 4_096,
            surplus_high_watermark_pct: 80,
        };
        cp.heartbeat_with_metrics(
            gpu_node.clone(),
            NodeHeartbeatMetrics {
                capacity_cpu: 192,
                capacity_memory_mib: 262_144,
                physical_cpu: 192,
                physical_memory_mib: 262_144,
                pool: "gpu-rollout".to_owned(),
                capacity_gpus: 8,
                gpu_vram_mib: 81_920,
                surplus_telemetry: Some(gpu_open),
                ..NodeHeartbeatMetrics::default()
            },
            1_000,
        )
        .expect("register gpu host");
        cp.heartbeat_with_metrics(
            cpu_node.clone(),
            NodeHeartbeatMetrics {
                capacity_cpu: 64,
                capacity_memory_mib: 131_072,
                physical_cpu: 64,
                physical_memory_mib: 131_072,
                pool: "cpu-only".to_owned(),
                capacity_gpus: 0,
                ..NodeHeartbeatMetrics::default()
            },
            1_000,
        )
        .expect("register cpu-only pool host");

        // Primary GPU workload (`R`) and elastic CPU sandbox (`S-1`) co-locate on GPU host.
        let mk_core_spec = |vcpu: u8, mem: u32| SandboxSpec {
            image_ref: "rootfs.ext4".to_owned(),
            vcpu_count: vcpu,
            memory_mib: mem,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let r_key = SandboxKey::new("acme", SandboxId::new("r-primary").expect("id")).expect("k");
        let r_policy = SandboxPolicy {
            pool: "gpu-rollout".to_owned(),
            gpu_count: 4,
            ..SandboxPolicy::default()
        };
        let r_created = cp
            .create_with_policy(
                CreateRequest {
                    key: r_key.clone(),
                    spec: mk_core_spec(8, 16_384),
                    idempotency_key: IdempotencyKey::new("cr-r").expect("idem"),
                    now_unix_ms: 1_010,
                },
                r_policy,
            )
            .expect("create R");
        let r_assigned = cp
            .assign_node(
                &r_key,
                &gpu_node,
                r_created.sandbox.revision,
                IdempotencyKey::new("as-r").expect("idem"),
            )
            .expect("assign R");
        cp.apply_node_event_at(
            &r_key,
            NodeEvent {
                operation_id: r_assigned.operation_id,
                sandbox: r_key.sandbox.as_str().to_owned(),
                generation: r_assigned.generation,
                fence_token: r_assigned.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            1_020,
        )
        .expect("R running");

        let mk_surplus_policy = || SandboxPolicy {
            pool: "gpu-rollout".to_owned(),
            fallback_pools: vec!["cpu-only".to_owned()],
            ..SandboxPolicy::default()
        };

        // First surplus sandbox S-1 (4 vCPU, 4096 MiB) fits strictly inside GPU host surplus.
        let s1_key = SandboxKey::new("acme", SandboxId::new("s-1").expect("id")).expect("k");
        let s1_created = cp
            .create_with_policy(
                CreateRequest {
                    key: s1_key.clone(),
                    spec: mk_core_spec(4, 4_096),
                    idempotency_key: IdempotencyKey::new("cr-s1").expect("idem"),
                    now_unix_ms: 1_030,
                },
                mk_surplus_policy(),
            )
            .expect("create s1");
        let st = cp.state().expect("state");
        let caps = st.node_capacities();
        let s1_persisted = st.sandboxes.iter().find(|s| s.sandbox == "s-1").unwrap();
        let picked_s1 = select_node_for_sandbox_from_narrow_inputs(
            &caps,
            &st.nodes,
            s1_persisted,
            None,
            None,
            None,
            None,
            1_040,
            60_000,
            SchedulerStrategy::LeastLoaded,
            &[],
            None,
        )
        .expect("select s1")
        .expect("node for s1");
        assert_eq!(
            picked_s1.id, "gpu-host-1",
            "S-1 should harvest open surplus on gpu-host-1"
        );
        let s1_assigned = cp
            .assign_node(
                &s1_key,
                &gpu_node,
                s1_created.sandbox.revision,
                IdempotencyKey::new("as-s1").expect("idem"),
            )
            .expect("assign s1");
        cp.apply_node_event_at(
            &s1_key,
            NodeEvent {
                operation_id: s1_assigned.operation_id,
                sandbox: s1_key.sandbox.as_str().to_owned(),
                generation: s1_assigned.generation,
                fence_token: s1_assigned.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            1_050,
        )
        .expect("s1 running");

        // Second surplus sandbox S-2 exceeds GPU host's surplus cap (4 vCPU / 4096 MiB already
        // consumed by S-1) and MUST automatically spill to `cpu-only` fallback pool even though
        // gpu-host-1 still has >170 physical cores reserved for R!
        let s2_key = SandboxKey::new("acme", SandboxId::new("s-2").expect("id")).expect("k");
        let _ = cp
            .create_with_policy(
                CreateRequest {
                    key: s2_key.clone(),
                    spec: mk_core_spec(2, 2_048),
                    idempotency_key: IdempotencyKey::new("cr-s2").expect("idem"),
                    now_unix_ms: 1_060,
                },
                mk_surplus_policy(),
            )
            .expect("create s2");
        let st2 = cp.state().expect("state2");
        let caps2 = st2.node_capacities();
        let s2_persisted = st2.sandboxes.iter().find(|s| s.sandbox == "s-2").unwrap();
        let picked_s2 = select_node_for_sandbox_from_narrow_inputs(
            &caps2,
            &st2.nodes,
            s2_persisted,
            None,
            None,
            None,
            None,
            1_070,
            60_000,
            SchedulerStrategy::LeastLoaded,
            &[],
            None,
        )
        .expect("select s2")
        .expect("spilled node for s2");
        assert_eq!(
            picked_s2.id, "cpu-pool-1",
            "S-2 must automatically spill to CPU-only pool once GPU host surplus is full"
        );

        // Simulate GPU host crossing watermark / entering heavy CPU-offload mode:
        // 1. New GPU request (`R2`) STILL schedules onto `gpu-host-1` (4 GPUs remain free),
        // 2. Preemptive shedding plans migration of `s-1` onto `cpu-pool-1` with
        //    `RebalanceReason::GpuHostSurplusPressure` while NEVER touching `r-primary`!
        let gpu_offload = HostSurplusTelemetry {
            posture: HostSurplusPosture::CpuOffloadBlocked,
            ..gpu_open
        };
        cp.heartbeat_with_metrics(
            gpu_node,
            NodeHeartbeatMetrics {
                capacity_cpu: 192,
                capacity_memory_mib: 262_144,
                physical_cpu: 192,
                physical_memory_mib: 262_144,
                pool: "gpu-rollout".to_owned(),
                capacity_gpus: 8,
                gpu_vram_mib: 81_920,
                surplus_telemetry: Some(gpu_offload),
                ..NodeHeartbeatMetrics::default()
            },
            1_100,
        )
        .expect("update gpu host posture to CpuOffloadBlocked");

        let st3 = cp.state().expect("state3");
        let caps3 = st3.node_capacities();
        let r2_req = SchedulingRequirements {
            tenant: "acme",
            cpu_millicores: 8_000,
            memory_mib: 16_384,
            gpu_count: 2,
            gpu_vram_mib: None,
            gpu_scheduling_class: mabox_core::fsm::node::GpuSchedulingClass::Interactive,
            gpu_model: None,
            min_cuda_driver: None,
            isolation: IsolationRequirement::default(),
            required_compat_class: None,
            gpu_checkpoint_compat: None,
            cloud_policy: None,
            anti_affinity: None,
            exclude_sandbox: None,
        };
        let chosen_gpu_node = select_node_for_requirements_from_capacities_and_peers(
            &caps3,
            None,
            &r2_req,
            1_110,
            60_000,
            SchedulerStrategy::LeastLoaded,
            Some("gpu-rollout"),
            &[],
        )
        .expect("primary GPU request still schedules on gpu-host-1");
        assert_eq!(chosen_gpu_node.id, "gpu-host-1");

        let plans = st3.plan_rebalance(&RebalanceConfig {
            now_unix_ms: 1_120,
            ..RebalanceConfig::default()
        });
        assert_eq!(plans.len(), 1, "only surplus sandbox s-1 should be shed");
        assert_eq!(plans[0].migration.sandbox, "s-1");
        assert_eq!(plans[0].migration.source_node, "gpu-host-1");
        assert_eq!(plans[0].migration.target_node, "cpu-pool-1");
        assert_eq!(plans[0].reason, RebalanceReason::GpuHostSurplusPressure);
        assert_eq!(plans[0].reason.as_str(), "gpu_host_surplus_pressure");
        assert_eq!(plans[0].action, RebalanceAction::Migrate);

        // Busy-sandbox protection matrix under Overflowing vs CpuOffloadBlocked:
        // 1. Mark s-1 busy via active_ingress_sandboxes on gpu-host-1.
        // 2. Under Overflowing + protect_busy=true -> busy s-1 is protected (0 plans).
        // 3. Under Overflowing + protect_busy=false -> busy s-1 IS shed (1 plan).
        // 4. Under CpuOffloadBlocked + protect_busy=true -> busy s-1 IS shed (offload overrides).
        let gpu_overflow = HostSurplusTelemetry {
            posture: HostSurplusPosture::Overflowing,
            ..gpu_open
        };
        cp.heartbeat_with_metrics(
            NodeId::new("gpu-host-1").expect("id"),
            NodeHeartbeatMetrics {
                capacity_cpu: 192,
                capacity_memory_mib: 262_144,
                physical_cpu: 192,
                physical_memory_mib: 262_144,
                pool: "gpu-rollout".to_owned(),
                capacity_gpus: 8,
                gpu_vram_mib: 81_920,
                active_ingress_sandboxes: vec!["s-1".to_owned()],
                surplus_telemetry: Some(gpu_overflow),
                ..NodeHeartbeatMetrics::default()
            },
            1_200,
        )
        .expect("heartbeat busy overflowing");
        let st_busy_ov = cp.state().expect("state busy ov");
        assert!(
            st_busy_ov
                .plan_rebalance(&RebalanceConfig {
                    now_unix_ms: 1_210,
                    protect_busy_sandboxes: true,
                    ..RebalanceConfig::default()
                })
                .is_empty(),
            "busy surplus sandbox must be protected under Overflowing when protect_busy_sandboxes=true"
        );
        let plans_busy_unprotected = st_busy_ov.plan_rebalance(&RebalanceConfig {
            now_unix_ms: 1_210,
            protect_busy_sandboxes: false,
            ..RebalanceConfig::default()
        });
        assert_eq!(plans_busy_unprotected.len(), 1);
        assert_eq!(plans_busy_unprotected[0].migration.sandbox, "s-1");

        cp.heartbeat_with_metrics(
            NodeId::new("gpu-host-1").expect("id"),
            NodeHeartbeatMetrics {
                capacity_cpu: 192,
                capacity_memory_mib: 262_144,
                physical_cpu: 192,
                physical_memory_mib: 262_144,
                pool: "gpu-rollout".to_owned(),
                capacity_gpus: 8,
                gpu_vram_mib: 81_920,
                active_ingress_sandboxes: vec!["s-1".to_owned()],
                surplus_telemetry: Some(gpu_offload),
                ..NodeHeartbeatMetrics::default()
            },
            1_250,
        )
        .expect("heartbeat busy offload");
        let st_busy_offload = cp.state().expect("state busy offload");
        let plans_busy_offload = st_busy_offload.plan_rebalance(&RebalanceConfig {
            now_unix_ms: 1_260,
            protect_busy_sandboxes: true,
            ..RebalanceConfig::default()
        });
        assert_eq!(
            plans_busy_offload.len(),
            1,
            "CpuOffloadBlocked must shed busy surplus sandboxes even when protect_busy_sandboxes=true"
        );

        // Fallback & pool-filtering boundaries:
        // - CPU-only node carrying malformed Overflowing telemetry must NEVER classify as GpuHostSurplusPressure.
        // - GPU host under surplus pressure with only a peer GPU node + disallowed CPU pool must NOT migrate;
        //   when Peer-only (allow_remote_park=false) it emits 0 plans, and when Auto (allow_remote_park=true)
        //   it parks in remote object storage (`ParkInObjectStore`).
        let mut cp_isolated = ControlPlane::new(MemoryStore::default());
        let gpu_src = NodeId::new("gpu-src").expect("id");
        let gpu_peer = NodeId::new("gpu-peer").expect("id");
        let cpu_forbidden = NodeId::new("cpu-forbidden").expect("id");
        cp_isolated
            .heartbeat_with_metrics(
                gpu_src.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 64,
                    capacity_memory_mib: 65_536,
                    physical_cpu: 64,
                    physical_memory_mib: 65_536,
                    pool: "gpu-rollout".to_owned(),
                    capacity_gpus: 4,
                    surplus_telemetry: Some(gpu_overflow),
                    ..NodeHeartbeatMetrics::default()
                },
                2_000,
            )
            .expect("gpu_src");
        cp_isolated
            .heartbeat_with_metrics(
                gpu_peer,
                NodeHeartbeatMetrics {
                    capacity_cpu: 64,
                    capacity_memory_mib: 65_536,
                    physical_cpu: 64,
                    physical_memory_mib: 65_536,
                    pool: "gpu-rollout".to_owned(),
                    capacity_gpus: 4,
                    surplus_telemetry: Some(gpu_open),
                    ..NodeHeartbeatMetrics::default()
                },
                2_000,
            )
            .expect("gpu_peer");
        cp_isolated
            .heartbeat_with_metrics(
                cpu_forbidden.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 64,
                    capacity_memory_mib: 65_536,
                    physical_cpu: 64,
                    physical_memory_mib: 65_536,
                    pool: "forbidden-pool".to_owned(),
                    capacity_gpus: 0,
                    // Defensive malformed telemetry on CPU-only node must never trigger GPU surplus shedding.
                    surplus_telemetry: Some(gpu_overflow),
                    ..NodeHeartbeatMetrics::default()
                },
                2_000,
            )
            .expect("cpu_forbidden");

        let iso_key = SandboxKey::new("acme", SandboxId::new("s-iso").expect("id")).expect("k");
        let iso_created = cp_isolated
            .create_with_policy(
                CreateRequest {
                    key: iso_key.clone(),
                    spec: mk_core_spec(2, 1_024),
                    idempotency_key: IdempotencyKey::new("cr-iso").expect("idem"),
                    now_unix_ms: 2_010,
                },
                mk_surplus_policy(),
            )
            .expect("create iso");
        let iso_as = cp_isolated
            .assign_node(
                &iso_key,
                &gpu_src,
                iso_created.sandbox.revision,
                IdempotencyKey::new("as-iso").expect("idem"),
            )
            .expect("assign iso");
        cp_isolated
            .apply_node_event_at(
                &iso_key,
                NodeEvent {
                    operation_id: iso_as.operation_id,
                    sandbox: iso_key.sandbox.as_str().to_owned(),
                    generation: iso_as.generation,
                    fence_token: iso_as.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                2_020,
            )
            .expect("iso running");

        let cpu_sb_key =
            SandboxKey::new("acme", SandboxId::new("cpu-only-sb").expect("id")).expect("k");
        let cpu_sb_created = cp_isolated
            .create_with_policy(
                CreateRequest {
                    key: cpu_sb_key.clone(),
                    spec: mk_core_spec(2, 1_024),
                    idempotency_key: IdempotencyKey::new("cr-cpus").expect("idem"),
                    now_unix_ms: 2_030,
                },
                SandboxPolicy {
                    pool: "forbidden-pool".to_owned(),
                    ..SandboxPolicy::default()
                },
            )
            .expect("create cpu_sb");
        let cpu_sb_as = cp_isolated
            .assign_node(
                &cpu_sb_key,
                &cpu_forbidden,
                cpu_sb_created.sandbox.revision,
                IdempotencyKey::new("as-cpus").expect("idem"),
            )
            .expect("assign cpu_sb");
        cp_isolated
            .apply_node_event_at(
                &cpu_sb_key,
                NodeEvent {
                    operation_id: cpu_sb_as.operation_id,
                    sandbox: cpu_sb_key.sandbox.as_str().to_owned(),
                    generation: cpu_sb_as.generation,
                    fence_token: cpu_sb_as.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                2_040,
            )
            .expect("cpu_sb running");

        let st_iso = cp_isolated.state().expect("st_iso");
        assert!(
            st_iso
                .plan_rebalance(&RebalanceConfig {
                    now_unix_ms: 2_050,
                    migration_transport: MigrationTransport::Peer,
                    ..RebalanceConfig::default()
                })
                .is_empty(),
            "must neither migrate onto GPU peer nor disallowed CPU pool nor park when Peer-only"
        );
        let parked = st_iso.plan_rebalance(&RebalanceConfig {
            now_unix_ms: 2_050,
            migration_transport: MigrationTransport::Auto,
            ..RebalanceConfig::default()
        });
        assert_eq!(
            parked.len(),
            1,
            "only GPU-host surplus sandbox s-iso parks; CPU-only node with malformed telemetry is untouched"
        );
        assert_eq!(parked[0].migration.sandbox, "s-iso");
        assert_eq!(parked[0].action, RebalanceAction::ParkInObjectStore);
        assert_eq!(parked[0].reason, RebalanceReason::GpuHostSurplusPressure);

        // Preempting node with `park_idle_on_preempting = false` and no migration target must NOT park
        // (kills `reason == Preempting && config.park_idle_on_preempting` -> `||` mutant).
        let mut cp_preempt_no_park = ControlPlane::new(MemoryStore::default());
        let p_node = NodeId::new("spot-no-park").expect("id");
        cp_preempt_no_park
            .heartbeat_with_metrics(
                p_node.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 8,
                    capacity_memory_mib: 16_384,
                    physical_cpu: 8,
                    physical_memory_mib: 16_384,
                    pool: "default".to_owned(),
                    preempting: true,
                    ..NodeHeartbeatMetrics::default()
                },
                3_000,
            )
            .expect("spot node");
        let p_key = SandboxKey::new("acme", SandboxId::new("s-spot").expect("id")).expect("k");
        let p_created = cp_preempt_no_park
            .create_with_policy(
                CreateRequest {
                    key: p_key.clone(),
                    spec: mk_core_spec(1, 512),
                    idempotency_key: IdempotencyKey::new("cr-spot").expect("idem"),
                    now_unix_ms: 3_010,
                },
                SandboxPolicy::default(),
            )
            .expect("create spot sb");
        let p_as = cp_preempt_no_park
            .assign_node(
                &p_key,
                &p_node,
                p_created.sandbox.revision,
                IdempotencyKey::new("as-spot").expect("idem"),
            )
            .expect("assign spot sb");
        cp_preempt_no_park
            .apply_node_event_at(
                &p_key,
                NodeEvent {
                    operation_id: p_as.operation_id,
                    sandbox: p_key.sandbox.as_str().to_owned(),
                    generation: p_as.generation,
                    fence_token: p_as.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                3_020,
            )
            .expect("spot sb running");
        assert!(
            cp_preempt_no_park
                .state()
                .expect("st")
                .plan_rebalance(&RebalanceConfig {
                    now_unix_ms: 3_030,
                    park_idle_on_preempting: false,
                    migration_transport: MigrationTransport::Auto,
                    ..RebalanceConfig::default()
                })
                .is_empty(),
            "Preempting node must not park into object store when park_idle_on_preempting=false"
        );

        // Direct accounting check for NodeResourceUsage::record_active_sandbox.
        let mut usage = NodeResourceUsage::default();
        usage.record_active_sandbox(2, 1_024, &mk_surplus_policy(), 81_920);
        assert_eq!(usage.allocated_surplus_cpu_millicores, 2_000);
        assert_eq!(usage.allocated_surplus_memory_mib, 1_024);
        assert_eq!(usage.allocated_gpus, 0);
        usage.record_active_sandbox(
            4,
            8_192,
            &SandboxPolicy {
                gpu_count: 1,
                gpu_vram_mib: Some(16_384),
                ..SandboxPolicy::default()
            },
            81_920,
        );
        assert_eq!(usage.allocated_surplus_cpu_millicores, 2_000);
        assert_eq!(usage.allocated_surplus_memory_mib, 1_024);
        assert_eq!(usage.allocated_gpus, 0);
        assert_eq!(usage.allocated_gpu_vram_mib, 16_384);
        usage.record_active_sandbox(
            4,
            8_192,
            &SandboxPolicy {
                gpu_count: 2,
                ..SandboxPolicy::default()
            },
            81_920,
        );
        assert_eq!(usage.allocated_gpus, 2);
        assert_eq!(usage.active_sandboxes, 3);
    }
}
