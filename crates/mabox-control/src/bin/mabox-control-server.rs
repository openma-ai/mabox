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

use std::env;
use std::fmt;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use mabox_control::{
    ControlError, ControlPlane, ControlStore, CreateRequest, DesiredState, ExecRequest, FileStore,
    IdempotencyKey, LsmDurability, LsmStore, NetworkPolicy, NodeCommandKind, NodeEvent,
    NodeExecResult, NodeId, NodeSpec, NormalizedPostgresStore, OperationKind, PostgresStore,
    ProfileCatalog, PruneStats, RuntimeProfile, SandboxKey, SandboxPolicy,
};
use mabox_core::{SandboxId, SandboxState};
use papaya::HashMap as LockFreeMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const LEGACY_CHANNEL_CAPACITY: usize = 1024;
const MAX_LONG_POLL_WAIT_MS: u64 = 30_000;
const DEFAULT_HEARTBEAT_WRITE_INTERVAL_MS: u64 = 15_000;
const DEFAULT_REAPER_INTERVAL_MS: u64 = 5_000;
const DEFAULT_PRUNE_BATCH_ROWS: u64 = 1_000;

const HEALTHZ_OK_JSON: &[u8] = br#"{"status":"ok"}"#;
const READYZ_OK_JSON: &[u8] = br#"{"status":"ready"}"#;
const ACCEPTED_JSON: &[u8] = br#"{"accepted":true}"#;

#[derive(Serialize)]
struct ErrorView<'a> {
    error: &'a str,
}

#[derive(Serialize)]
struct AuditEventsView<'a> {
    events: &'a [mabox_control::AuditEvent],
}

#[derive(Serialize)]
struct PollView<'a> {
    commands: &'a [mabox_control::NodeDispatch],
    execs: &'a [mabox_control::NodeExecDispatch],
}

#[derive(Serialize)]
struct ExecStatusView<'a> {
    operation_id: &'a str,
    phase: mabox_control::OperationPhase,
    error: Option<&'a str>,
    result: Option<&'a mabox_control::PersistedExecResult>,
}

#[derive(Serialize)]
struct OperationStatusView<'a> {
    operation: &'a mabox_control::PersistedOperation,
    result: Option<&'a mabox_control::PersistedExecResult>,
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
    checkpoint: Option<&'a mabox_control::CheckpointRef>,
    revision: u64,
    last_activity_unix_ms: u64,
    lease: &'a mabox_control::LeaseRecord,
    policy: &'a mabox_control::SandboxPolicy,
}

impl<'a> RecordView<'a> {
    fn from_record(record: &'a mabox_control::SandboxRecord) -> Self {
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
        }
    }
}

#[derive(Serialize)]
struct OperationView<'a> {
    operation_id: &'a str,
    replayed: bool,
    command: Option<&'a mabox_control::NodeCommand>,
    sandbox: RecordView<'a>,
}

impl<'a> OperationView<'a> {
    fn from_operation(operation: &'a mabox_control::OperationRef) -> Self {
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
    request: &'a mabox_control::NodeExecRequest,
}

impl<'a> ExecOperationView<'a> {
    fn from_operation(operation: &'a mabox_control::ExecOperationRef) -> Self {
        Self {
            operation_id: &operation.operation_id,
            replayed: operation.replayed,
            sandbox: RecordView::from_record(&operation.sandbox),
            request: &operation.request,
        }
    }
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
        tenant: String,
        sandbox: String,
        spec: Box<NodeSpec>,
        #[serde(default)]
        policy: Box<SandboxPolicy>,
        #[serde(default)]
        profile: Option<String>,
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
    Pause {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
        checkpoint_id: String,
    },
    Snapshot {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
        checkpoint_id: String,
    },
    Restore {
        tenant: String,
        sandbox: String,
        node_id: String,
        expected_revision: u64,
        idempotency_key: String,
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
    RenewLease {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    },
    Fork {
        source_tenant: String,
        source_sandbox: String,
        child_tenant: String,
        child_sandbox: String,
        idempotency_key: String,
        now_unix_ms: u64,
    },
    Get {
        tenant: String,
        sandbox: String,
    },
    Exec {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
        request_id: u64,
        program: String,
        #[serde(default)]
        args: Vec<String>,
        cwd: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
struct ExecRequestBody {
    tenant: String,
    sandbox: String,
    expected_revision: u64,
    idempotency_key: String,
    request_id: u64,
    program: String,
    #[serde(default)]
    args: Vec<String>,
    cwd: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EventRequest {
    tenant: String,
    sandbox: String,
    event: NodeEvent,
    registration_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExecEventRequest {
    tenant: String,
    sandbox: String,
    result: NodeExecResult,
    registration_token: Option<String>,
}

#[derive(Debug, Deserialize)]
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
    tenant: String,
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
        } else {
            Err(format!(
                "unsupported MABOX_DATABASE_SCHEMA={value}; use jsonb, normalized, or lsm"
            ))
        }
    }
}

#[derive(Debug)]
enum LegacyStore {
    File(FileStore),
    Postgres(PostgresStore),
}

impl ControlStore for LegacyStore {
    fn load(&self) -> Result<mabox_control::ControlState, mabox_control::StoreError> {
        match self {
            Self::File(store) => store.load(),
            Self::Postgres(store) => store.load(),
        }
    }

    fn save(
        &mut self,
        state: &mabox_control::ControlState,
    ) -> Result<(), mabox_control::StoreError> {
        match self {
            Self::File(store) => store.save(state),
            Self::Postgres(store) => store.save(state),
        }
    }

    fn check_ready(&self) -> Result<(), mabox_control::StoreError> {
        match self {
            Self::File(store) => store.check_ready(),
            Self::Postgres(store) => store.check_ready(),
        }
    }
}

struct LegacyRequest {
    method: String,
    path: String,
    body: Vec<u8>,
    reply: oneshot::Sender<HttpResponse>,
}

#[derive(Clone)]
struct LegacyActor {
    kind: &'static str,
    sender: mpsc::Sender<LegacyRequest>,
}

impl fmt::Debug for LegacyActor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LegacyActor")
            .field("store", &self.kind)
            .finish_non_exhaustive()
    }
}

impl LegacyActor {
    fn spawn(store: LegacyStore, config: ServerConfig) -> Result<Self, String> {
        let kind = match &store {
            LegacyStore::File(_) => "FileStore",
            LegacyStore::Postgres(_) => "PostgresStore",
        };
        let (sender, mut receiver) = mpsc::channel::<LegacyRequest>(LEGACY_CHANNEL_CAPACITY);
        std::thread::Builder::new()
            .name(format!("mabox-legacy-{kind}"))
            .spawn(move || {
                let mut worker = LegacyWorker {
                    plane: ControlPlane::new(store),
                    config,
                };
                while let Some(request) = receiver.blocking_recv() {
                    let response =
                        worker.dispatch_authorized(&request.method, &request.path, &request.body);
                    let _ = request.reply.send(response);
                }
            })
            .map_err(|error| format!("failed to spawn control store actor: {error}"))?;
        Ok(Self { kind, sender })
    }

    async fn dispatch_async(&self, method: &str, path: &str, body: Vec<u8>) -> HttpResponse {
        let (reply_tx, reply_rx) = oneshot::channel();
        let req = LegacyRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            body,
            reply: reply_tx,
        };
        if self.sender.send(req).await.is_err() {
            return HttpResponse::error(503, "control store worker unavailable");
        }
        reply_rx
            .await
            .unwrap_or_else(|_| HttpResponse::error(503, "control store worker terminated"))
    }

    fn dispatch_blocking(&self, method: &str, path: &str, body: Vec<u8>) -> HttpResponse {
        let (reply_tx, reply_rx) = oneshot::channel();
        let req = LegacyRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            body,
            reply: reply_tx,
        };
        if self.sender.blocking_send(req).is_err() {
            return HttpResponse::error(503, "control store worker unavailable");
        }
        reply_rx
            .blocking_recv()
            .unwrap_or_else(|_| HttpResponse::error(503, "control store worker terminated"))
    }
}

#[derive(Default)]
struct ServerRuntime {
    heartbeat_cache: LockFreeMap<String, (u64, u32, u64)>,
    node_notifiers: LockFreeMap<String, Arc<Notify>>,
}

impl ServerRuntime {
    fn should_persist_heartbeat(
        &self,
        node_id: &str,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
        restarted: bool,
        min_interval_ms: u64,
    ) -> bool {
        let guard = self.heartbeat_cache.pin();
        if !restarted
            && min_interval_ms > 0
            && let Some(&(last_ms, last_cpu, last_mem)) = guard.get(node_id)
            && last_cpu == capacity_cpu
            && last_mem == capacity_memory_mib
            && now_unix_ms.saturating_sub(last_ms) < min_interval_ms
        {
            return false;
        }
        guard.insert(
            node_id.to_owned(),
            (now_unix_ms, capacity_cpu, capacity_memory_mib),
        );
        true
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

    fn notify_node(&self, node_id: &str) {
        if let Some(notify) = self.node_notifiers.pin().get(node_id) {
            notify.notify_waiters();
        }
    }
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

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

#[derive(Clone)]
struct ServerConfig {
    api_token: Option<String>,
    require_api_token: bool,
    node_registration_token: Option<String>,
    require_node_registration_token: bool,
    cloud_only: bool,
    artifact_rootfs: PathBuf,
    max_vcpu: Option<u8>,
    max_memory_mib: Option<u32>,
    max_hard_ttl_ms: Option<u64>,
    default_hard_ttl_ms: Option<u64>,
    default_autopause_idle_ttl_ms: Option<u64>,
    max_sandboxes_per_tenant: Option<u64>,
    heartbeat_write_interval_ms: u64,
    reaper_interval_ms: u64,
    retention_audit_ms: Option<u64>,
    retention_ops_ms: Option<u64>,
    profiles: ProfileCatalog,
}

#[derive(Serialize)]
struct ProfilesView<'a> {
    profiles: Vec<&'a RuntimeProfile>,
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
            node_registration_token: env::var("MABOX_NODE_REGISTRATION_TOKEN")
                .ok()
                .filter(|value| !value.is_empty()),
            require_node_registration_token: false,
            cloud_only,
            artifact_rootfs: artifact_rootfs
                .or_else(|| env::var_os("MABOX_ARTIFACT_ROOTFS").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("/rootfs.ext4")),
            max_vcpu: None,
            max_memory_mib: None,
            max_hard_ttl_ms: None,
            default_hard_ttl_ms: None,
            default_autopause_idle_ttl_ms: None,
            max_sandboxes_per_tenant: None,
            heartbeat_write_interval_ms: 0,
            reaper_interval_ms: 0,
            retention_audit_ms: None,
            retention_ops_ms: None,
            profiles: ProfileCatalog::builtin(),
        }
    }

    fn apply_env_cost_controls(&mut self) -> Result<(), ControlError> {
        self.max_vcpu = env_u8("MABOX_MAX_VCPU").filter(|&v| v > 0);
        self.max_memory_mib = env_u32("MABOX_MAX_MEMORY_MIB").filter(|&v| v > 0);
        self.max_hard_ttl_ms = env_u64("MABOX_MAX_HARD_TTL_MS").filter(|&v| v > 0);
        self.default_hard_ttl_ms = env_u64("MABOX_DEFAULT_HARD_TTL_MS").filter(|&v| v > 0);
        self.default_autopause_idle_ttl_ms =
            env_u64("MABOX_DEFAULT_AUTOPAUSE_IDLE_TTL_MS").filter(|&v| v > 0);
        self.max_sandboxes_per_tenant =
            env_u64("MABOX_MAX_SANDBOXES_PER_TENANT").filter(|&v| v > 0);
        self.heartbeat_write_interval_ms = env_u64("MABOX_HEARTBEAT_WRITE_INTERVAL_MS")
            .unwrap_or(DEFAULT_HEARTBEAT_WRITE_INTERVAL_MS);
        self.reaper_interval_ms =
            env_u64("MABOX_REAPER_INTERVAL_MS").unwrap_or(DEFAULT_REAPER_INTERVAL_MS);
        self.retention_audit_ms = env_u64("MABOX_RETENTION_AUDIT_MS").filter(|&v| v > 0);
        self.retention_ops_ms = env_u64("MABOX_RETENTION_OPS_MS").filter(|&v| v > 0);
        self.profiles = ProfileCatalog::from_env()?;
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn apply_defaults_and_validate_create(
        &self,
        spec: &mut NodeSpec,
        policy: &mut SandboxPolicy,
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
            if !policy.autopause.enabled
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
        if self.cloud_only {
            let default_rootfs = self.artifact_rootfs.to_string_lossy();
            let profile_rootfs = active_profile.and_then(|p| p.rootfs_ref.as_deref());
            let allowed = spec.image_ref == default_rootfs
                || profile_rootfs.is_some_and(|allowed_rootfs| spec.image_ref == allowed_rootfs);
            if !allowed {
                return Err(ControlError::InvalidSpec(format!(
                    "cloud profile only accepts the controlled artifact rootfs {default_rootfs}"
                )));
            }
        }
        if spec.hard_ttl_ms.is_none()
            && let Some(default_hard_ttl_ms) = self.default_hard_ttl_ms
        {
            spec.hard_ttl_ms = Some(default_hard_ttl_ms);
        }
        if !policy.autopause.enabled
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

    fn node_token_valid(&self, token: Option<&str>) -> bool {
        if self.require_node_registration_token {
            return self
                .node_registration_token
                .as_deref()
                .is_some_and(|expected| token == Some(expected));
        }
        match self.node_registration_token.as_deref() {
            Some(expected) => token == Some(expected),
            None => true,
        }
    }

    fn api_token_valid(&self, authorization: Option<&str>) -> bool {
        let Some(expected) = self.api_token.as_deref() else {
            return false;
        };
        authorization
            .and_then(|value| value.strip_prefix("Bearer "))
            .is_some_and(|provided| provided == expected)
    }
}

#[derive(Clone, Debug)]
enum ServerBackend {
    NormalizedPostgres(NormalizedPostgresStore),
    Lsm(LsmStore),
    Legacy(LegacyActor),
}

#[derive(Clone)]
struct ControlServer {
    backend: ServerBackend,
    config: ServerConfig,
    runtime: Arc<ServerRuntime>,
}

impl fmt::Debug for ControlServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlServer")
            .field("backend", &self.backend)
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
    #[allow(dead_code)]
    fn new(state_path: impl Into<PathBuf>) -> Self {
        let config = ServerConfig::from_mode(false, None);
        let actor = LegacyActor::spawn(
            LegacyStore::File(FileStore::new(state_path)),
            config.clone(),
        )
        .expect("legacy file actor");
        Self {
            backend: ServerBackend::Legacy(actor),
            config,
            runtime: Arc::new(ServerRuntime::default()),
        }
    }

    fn from_environment(state_path: impl Into<PathBuf>) -> Result<Self, String> {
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
        if require_database && api_token.is_none() {
            return Err(
                "MABOX_CONTROL_API_TOKEN is required for the cloud control server".to_owned(),
            );
        }
        if require_database && node_registration_token.is_none() {
            return Err(
                "MABOX_NODE_REGISTRATION_TOKEN is required for the cloud control server".to_owned(),
            );
        }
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

        let lsm_dir = env::var_os("MABOX_LSM_DIR").map(PathBuf::from);
        Self::build_with_config(
            state_path,
            lsm_dir,
            database_dsn,
            database_schema,
            require_database,
            config,
        )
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
        let runtime = Arc::new(ServerRuntime::default());
        match (database_schema, database_dsn) {
            (DatabaseSchema::Lsm, Some(_)) => Err(
                "MABOX_DATABASE_SCHEMA=lsm is an embedded local database and cannot be combined with MABOX_DATABASE_DSN"
                    .to_owned(),
            ),
            (DatabaseSchema::Lsm, None) => {
                let dir = lsm_dir.unwrap_or_else(|| derive_lsm_dir(&state_path));
                fs::create_dir_all(&dir)
                    .map_err(|error| format!("failed to create LSM directory {}: {error}", dir.display()))?;
                let store = LsmStore::open(&dir)
                    .map_err(|error| format!("failed to open LSM store at {}: {error}", dir.display()))?;
                Ok(Self {
                    backend: ServerBackend::Lsm(store),
                    config,
                    runtime,
                })
            }
            (DatabaseSchema::Normalized, Some(dsn)) => {
                validate_database_dsn(&dsn, require_database)?;
                Ok(Self {
                    backend: ServerBackend::NormalizedPostgres(NormalizedPostgresStore::new(dsn)),
                    config,
                    runtime,
                })
            }
            (DatabaseSchema::Jsonb, Some(dsn)) => {
                validate_database_dsn(&dsn, require_database)?;
                let actor =
                    LegacyActor::spawn(LegacyStore::Postgres(PostgresStore::new(dsn)), config.clone())?;
                Ok(Self {
                    backend: ServerBackend::Legacy(actor),
                    config,
                    runtime,
                })
            }
            (_, None) if require_database => {
                Err("MABOX_DATABASE_DSN is required for the cloud control server".to_owned())
            }
            (DatabaseSchema::Normalized, None) => {
                Err("MABOX_DATABASE_SCHEMA=normalized requires MABOX_DATABASE_DSN".to_owned())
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
                let actor =
                    LegacyActor::spawn(LegacyStore::File(FileStore::new(state_path)), config.clone())?;
                Ok(Self {
                    backend: ServerBackend::Legacy(actor),
                    config,
                    runtime,
                })
            }
        }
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
        match &self.backend {
            ServerBackend::NormalizedPostgres(store) => {
                match store.reconcile_autopause_async(now_unix_ms).await {
                    Ok(ops) => notify_operations(&self.runtime, &ops),
                    Err(error) => {
                        eprintln!("mabox-control-server autopause reaper error: {error}");
                    }
                }
                match store.reconcile_expired_leases_async(now_unix_ms).await {
                    Ok(ops) => notify_operations(&self.runtime, &ops),
                    Err(error) => {
                        eprintln!("mabox-control-server lease reaper error: {error}");
                    }
                }
                if (audit_cutoff.is_some() || ops_cutoff.is_some())
                    && let Err(error) = store
                        .prune_history_async(audit_cutoff, ops_cutoff, DEFAULT_PRUNE_BATCH_ROWS)
                        .await
                {
                    eprintln!("mabox-control-server retention pruner error: {error}");
                }
            }
            ServerBackend::Lsm(store) => {
                match store.reconcile_autopause(now_unix_ms) {
                    Ok(ops) => notify_operations(&self.runtime, &ops),
                    Err(error) => {
                        eprintln!("mabox-control-server autopause reaper error: {error}");
                    }
                }
                match store.reconcile_expired_leases(now_unix_ms) {
                    Ok(ops) => notify_operations(&self.runtime, &ops),
                    Err(error) => {
                        eprintln!("mabox-control-server lease reaper error: {error}");
                    }
                }
                if (audit_cutoff.is_some() || ops_cutoff.is_some())
                    && let Err(error) = store.prune_history(
                        audit_cutoff,
                        ops_cutoff,
                        usize::try_from(DEFAULT_PRUNE_BATCH_ROWS).unwrap_or(1_000),
                    )
                {
                    eprintln!("mabox-control-server retention pruner error: {error}");
                }
            }
            ServerBackend::Legacy(actor) => {
                let body = format!("{{\"now_unix_ms\":{now_unix_ms}}}").into_bytes();
                let _ = actor
                    .dispatch_async("POST", "/v1/autopause/reconcile", body.clone())
                    .await;
                let _ = actor
                    .dispatch_async("POST", "/v1/leases/reconcile", body)
                    .await;
            }
        }
    }

    async fn dispatch_async(
        &self,
        method: &str,
        path: &str,
        authorization: Option<&str>,
        body: &[u8],
    ) -> HttpResponse {
        // Liveness must never wait for any durable store operation.
        if method == "GET" && path == "/healthz" {
            return HttpResponse::static_json(200, HEALTHZ_OK_JSON);
        }
        if self.config.require_api_token
            && path != "/readyz"
            && !self.config.api_token_valid(authorization)
        {
            return HttpResponse::error(401, "invalid control API token");
        }
        if method == "GET" && path == "/v1/profiles" {
            return HttpResponse::json(
                200,
                ProfilesView {
                    profiles: self.config.profiles.list(),
                },
            );
        }
        match &self.backend {
            ServerBackend::NormalizedPostgres(store) => {
                dispatch_normalized_async(store, &self.config, &self.runtime, method, path, body)
                    .await
            }
            ServerBackend::Lsm(store) => {
                dispatch_lsm_async(store, &self.config, &self.runtime, method, path, body).await
            }
            ServerBackend::Legacy(actor) => actor.dispatch_async(method, path, body.to_vec()).await,
        }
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
        if method == "GET" && path == "/healthz" {
            return HttpResponse::static_json(200, HEALTHZ_OK_JSON);
        }
        if self.config.require_api_token
            && path != "/readyz"
            && !self.config.api_token_valid(authorization)
        {
            return HttpResponse::error(401, "invalid control API token");
        }
        if method == "GET" && path == "/v1/profiles" {
            return HttpResponse::json(
                200,
                ProfilesView {
                    profiles: self.config.profiles.list(),
                },
            );
        }
        match &self.backend {
            ServerBackend::Lsm(store) => {
                dispatch_lsm_sync(store, &self.config, &self.runtime, method, path, body)
            }
            ServerBackend::Legacy(actor) => actor.dispatch_blocking(method, path, body.to_vec()),
            ServerBackend::NormalizedPostgres(store) => {
                let store = store.clone();
                let config = self.config.clone();
                let runtime = Arc::clone(&self.runtime);
                let method = method.to_owned();
                let path = path.to_owned();
                let body = body.to_vec();
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt.block_on(dispatch_normalized_async(
                        &store, &config, &runtime, &method, &path, &body,
                    )),
                    Err(error) => {
                        HttpResponse::error(500, format!("failed to build runtime: {error}"))
                    }
                }
            }
        }
    }
}

fn notify_operations(runtime: &ServerRuntime, operations: &[mabox_control::OperationRef]) {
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

#[allow(clippy::too_many_lines)]
async fn dispatch_normalized_async(
    store: &NormalizedPostgresStore,
    config: &ServerConfig,
    runtime: &ServerRuntime,
    method: &str,
    path: &str,
    body: &[u8],
) -> HttpResponse {
    match (method, path) {
        ("GET", "/readyz") => match store.check_ready_async().await {
            Ok(()) => HttpResponse::static_json(200, READYZ_OK_JSON),
            Err(error) => HttpResponse::error(503, error.to_string()),
        },
        ("GET", "/v1/state") => match store.load_async().await {
            Ok(state) => HttpResponse::json(200, &state),
            Err(error) => error_response(ControlError::Store(error)),
        },
        ("GET", "/v1/audit") => match store.audit_events_async().await {
            Ok(events) => HttpResponse::json(200, AuditEventsView { events: &events }),
            Err(error) => error_response(ControlError::Store(error)),
        },
        ("POST", "/v1/audit") => match serde_json::from_slice::<AuditEventRequest>(body) {
            Ok(req) => match store
                .record_audit_async(
                    &req.tenant,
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
            },
            Err(error) => HttpResponse::error(400, format!("invalid audit event: {error}")),
        },
        ("POST", "/v1/autopause/due") => {
            match serde_json::from_slice::<AutopauseDueRequest>(body) {
                Ok(req) => match store.autopause_due_records_async(req.now_unix_ms).await {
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
                Ok(req) => match store.reconcile_autopause_async(req.now_unix_ms).await {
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
                Ok(req) => match store.reconcile_expired_leases_async(req.now_unix_ms).await {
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
            Ok(req) => match store
                .prune_history_async(
                    req.audit_before_unix_ms,
                    req.ops_before_unix_ms,
                    req.max_rows.unwrap_or(DEFAULT_PRUNE_BATCH_ROWS),
                )
                .await
            {
                Ok(stats) => HttpResponse::json(200, stats),
                Err(error) => error_response(ControlError::Store(error)),
            },
            Err(error) => HttpResponse::error(400, format!("invalid prune request: {error}")),
        },
        ("POST", "/v1/command") => match serde_json::from_slice::<CommandRequest>(body) {
            Ok(command) => match command_normalized_async(store, config, runtime, command).await {
                Ok(response) => response,
                Err(error) => error_response(error),
            },
            Err(error) => HttpResponse::error(400, format!("invalid command: {error}")),
        },
        ("POST", "/v1/exec") => match serde_json::from_slice::<ExecRequestBody>(body) {
            Ok(req) => {
                let command = exec_body_to_command(req);
                match command_normalized_async(store, config, runtime, command).await {
                    Ok(response) => response,
                    Err(error) => error_response(error),
                }
            }
            Err(error) => HttpResponse::error(400, format!("invalid exec request: {error}")),
        },
        ("POST", "/v1/event") => match serde_json::from_slice::<EventRequest>(body) {
            Ok(req) => {
                if !config.node_token_valid(req.registration_token.as_deref()) {
                    return HttpResponse::error(401, "invalid node registration token");
                }
                match make_key(&req.tenant, &req.sandbox) {
                    Ok(key) => match store.apply_node_event_async(&key, &req.event).await {
                        Ok(record) => HttpResponse::json(200, RecordView::from_record(&record)),
                        Err(error) => error_response(error),
                    },
                    Err(error) => error_response(error),
                }
            }
            Err(error) => HttpResponse::error(400, format!("invalid event: {error}")),
        },
        ("POST", "/v1/exec/event") => match serde_json::from_slice::<ExecEventRequest>(body) {
            Ok(req) => {
                if !config.node_token_valid(req.registration_token.as_deref()) {
                    return HttpResponse::error(401, "invalid node registration token");
                }
                match make_key(&req.tenant, &req.sandbox) {
                    Ok(key) => match store.apply_node_exec_result_async(&key, &req.result).await {
                        Ok(record) => HttpResponse::json(200, &record),
                        Err(error) => error_response(error),
                    },
                    Err(error) => error_response(error),
                }
            }
            Err(error) => HttpResponse::error(400, format!("invalid exec event: {error}")),
        },
        ("POST", "/v1/node/poll") => match serde_json::from_slice::<NodePollRequest>(body) {
            Ok(req) => {
                if !config.node_token_valid(req.registration_token.as_deref()) {
                    return HttpResponse::error(401, "invalid node registration token");
                }
                match poll_normalized_async(store, config, runtime, req).await {
                    Ok((commands, execs)) => HttpResponse::json(
                        200,
                        PollView {
                            commands: &commands,
                            execs: &execs,
                        },
                    ),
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
            exec_status_response(store.get_operation_async(op_id).await)
        }
        ("GET", path) if path.strip_prefix("/v1/operation/").is_some() => {
            let op_id = path.strip_prefix("/v1/operation/").unwrap_or_default();
            if op_id.is_empty() {
                return HttpResponse::error(400, "operation id must not be empty");
            }
            operation_status_response(store.get_operation_async(op_id).await)
        }
        _ => HttpResponse::error(404, "route not found"),
    }
}

#[allow(clippy::too_many_lines)]
async fn command_normalized_async(
    store: &NormalizedPostgresStore,
    config: &ServerConfig,
    runtime: &ServerRuntime,
    command: CommandRequest,
) -> Result<HttpResponse, ControlError> {
    match command {
        CommandRequest::Create {
            tenant,
            sandbox,
            mut spec,
            policy,
            profile,
            idempotency_key,
            now_unix_ms,
        } => {
            let mut policy = if *policy == SandboxPolicy::default() {
                spec.policy.clone()
            } else {
                *policy
            };
            merge_create_profile(profile, &mut policy)?;
            config.apply_defaults_and_validate_create(&mut spec, &mut policy)?;
            if config.max_sandboxes_per_tenant.is_some() {
                let active = store.active_sandbox_count_async(&tenant).await?;
                config.check_tenant_quota(&tenant, active)?;
            }
            let request = CreateRequest {
                key: make_key(&tenant, &sandbox)?,
                spec: spec.to_spec()?,
                idempotency_key: IdempotencyKey::new(idempotency_key)?,
                now_unix_ms,
            };
            store
                .create_with_policy_async(&request, &policy)
                .await
                .map(|op| HttpResponse::json(200, OperationView::from_operation(&op)))
        }
        CommandRequest::Heartbeat {
            node_id,
            capacity_cpu,
            capacity_memory_mib,
            now_unix_ms,
        } => store
            .heartbeat_async(
                &NodeId::new(node_id)?,
                capacity_cpu,
                capacity_memory_mib,
                now_unix_ms,
            )
            .await
            .map(|()| HttpResponse::static_json(200, ACCEPTED_JSON)),
        CommandRequest::Assign {
            tenant,
            sandbox,
            node_id,
            expected_revision,
            idempotency_key,
        } => {
            let node = NodeId::new(node_id)?;
            let cmd = store
                .assign_node_async(
                    &make_key(&tenant, &sandbox)?,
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
            let op = store
                .request_node_command_async(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    &IdempotencyKey::new(idempotency_key)?,
                    OperationKind::Snapshot,
                    DesiredState::Paused,
                    &NodeCommandKind::Snapshot { checkpoint_id },
                )
                .await?;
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
        } => {
            let node = NodeId::new(node_id)?;
            let cmd = store
                .restore_async(
                    &make_key(&tenant, &sandbox)?,
                    &node,
                    expected_revision,
                    &IdempotencyKey::new(idempotency_key)?,
                )
                .await?;
            runtime.notify_node(node.as_str());
            Ok(HttpResponse::json(200, &cmd))
        }
        CommandRequest::Resume {
            tenant,
            sandbox,
            expected_revision,
            idempotency_key,
        } => {
            let op = store
                .request_node_command_async(
                    &make_key(&tenant, &sandbox)?,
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
            let op = store
                .request_node_command_async(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    &IdempotencyKey::new(idempotency_key)?,
                    OperationKind::Destroy,
                    DesiredState::Stopped,
                    &NodeCommandKind::Destroy,
                )
                .await?;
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
        } => store
            .renew_lease_async(
                &make_key(&tenant, &sandbox)?,
                expected_revision,
                extension_ms,
                now_unix_ms,
            )
            .await
            .map(|record| HttpResponse::json(200, RecordView::from_record(&record))),
        CommandRequest::Fork {
            source_tenant,
            source_sandbox,
            child_tenant,
            child_sandbox,
            idempotency_key,
            now_unix_ms,
        } => {
            if config.max_sandboxes_per_tenant.is_some() {
                let active = store.active_sandbox_count_async(&child_tenant).await?;
                config.check_tenant_quota(&child_tenant, active)?;
            }
            store
                .fork_async(
                    &make_key(&source_tenant, &source_sandbox)?,
                    &make_key(&child_tenant, &child_sandbox)?,
                    &IdempotencyKey::new(idempotency_key)?,
                    now_unix_ms,
                )
                .await
                .map(|op| HttpResponse::json(200, OperationView::from_operation(&op)))
        }
        CommandRequest::Get { tenant, sandbox } => store
            .get_public_sandbox_async(&make_key(&tenant, &sandbox)?)
            .await
            .map(|record| HttpResponse::json(200, RecordView::from_record(&record))),
        CommandRequest::Exec {
            tenant,
            sandbox,
            expected_revision,
            idempotency_key,
            request_id,
            program,
            args,
            cwd,
        } => {
            let op = store
                .exec_async(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    &IdempotencyKey::new(idempotency_key)?,
                    &ExecRequest {
                        request_id,
                        program,
                        args,
                        cwd,
                    },
                )
                .await?;
            if let Some(node) = &op.sandbox.assigned_node {
                runtime.notify_node(node.as_str());
            }
            Ok(HttpResponse::json(
                200,
                ExecOperationView::from_operation(&op),
            ))
        }
    }
}

async fn poll_normalized_async(
    store: &NormalizedPostgresStore,
    config: &ServerConfig,
    runtime: &ServerRuntime,
    req: NodePollRequest,
) -> Result<
    (
        Vec<mabox_control::NodeDispatch>,
        Vec<mabox_control::NodeExecDispatch>,
    ),
    ControlError,
> {
    let node = NodeId::new(req.node_id)?;
    if runtime.should_persist_heartbeat(
        node.as_str(),
        req.capacity_cpu,
        req.capacity_memory_mib,
        req.now_unix_ms,
        req.restarted,
        config.heartbeat_write_interval_ms,
    ) {
        store
            .heartbeat_async(
                &node,
                req.capacity_cpu,
                req.capacity_memory_mib,
                req.now_unix_ms,
            )
            .await?;
    }
    if req.restarted {
        store.reconcile_node_restart_async(&node).await?;
    }
    let wait_ms = req.wait_ms.unwrap_or(0).min(MAX_LONG_POLL_WAIT_MS);
    if wait_ms == 0 {
        return store.pending_dispatches_async(&node).await;
    }
    let notify = runtime.node_notifier(node.as_str());
    let notified = notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    let (commands, execs) = store.pending_dispatches_async(&node).await?;
    if !commands.is_empty() || !execs.is_empty() {
        return Ok((commands, execs));
    }
    tokio::select! {
        () = notified => {}
        () = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
    }
    store.pending_dispatches_async(&node).await
}

async fn dispatch_lsm_async(
    store: &LsmStore,
    config: &ServerConfig,
    runtime: &Arc<ServerRuntime>,
    method: &str,
    path: &str,
    body: &[u8],
) -> HttpResponse {
    if method == "POST" && path == "/v1/node/poll" {
        return poll_lsm_async(store, config, runtime, body).await;
    }
    // Pure in-memory wait-free papaya reads and buffered WAL writes execute
    // directly inline in microseconds; fsync-heavy durability modes offload to
    // Tokio's blocking pool so reactor worker threads stay responsive.
    if method == "GET" || store.durability() == LsmDurability::Buffered {
        return dispatch_lsm_sync(store, config, runtime, method, path, body);
    }
    let store = store.clone();
    let config = config.clone();
    let runtime = Arc::clone(runtime);
    let method = method.to_owned();
    let path = path.to_owned();
    let body = body.to_vec();
    tokio::task::spawn_blocking(move || {
        dispatch_lsm_sync(&store, &config, &runtime, &method, &path, &body)
    })
    .await
    .unwrap_or_else(|error| HttpResponse::error(500, format!("LSM task failed: {error}")))
}

async fn poll_lsm_async(
    store: &LsmStore,
    config: &ServerConfig,
    runtime: &ServerRuntime,
    body: &[u8],
) -> HttpResponse {
    let req = match serde_json::from_slice::<NodePollRequest>(body) {
        Ok(req) => req,
        Err(error) => return HttpResponse::error(400, format!("invalid node poll: {error}")),
    };
    if !config.node_token_valid(req.registration_token.as_deref()) {
        return HttpResponse::error(401, "invalid node registration token");
    }
    let node = match NodeId::new(req.node_id) {
        Ok(node) => node,
        Err(error) => return error_response(error),
    };
    if runtime.should_persist_heartbeat(
        node.as_str(),
        req.capacity_cpu,
        req.capacity_memory_mib,
        req.now_unix_ms,
        req.restarted,
        config.heartbeat_write_interval_ms,
    ) && let Err(error) = store.heartbeat(
        &node,
        req.capacity_cpu,
        req.capacity_memory_mib,
        req.now_unix_ms,
    ) {
        return error_response(error);
    }
    if req.restarted
        && let Err(error) = store.reconcile_node_restart(&node)
    {
        return error_response(error);
    }
    let wait_ms = req.wait_ms.unwrap_or(0).min(MAX_LONG_POLL_WAIT_MS);
    let result = if wait_ms == 0 {
        store.pending_dispatches(&node)
    } else {
        let notify = runtime.node_notifier(node.as_str());
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        match store.pending_dispatches(&node) {
            Ok((commands, execs)) if !commands.is_empty() || !execs.is_empty() => {
                Ok((commands, execs))
            }
            Ok(_) => {
                tokio::select! {
                    () = notified => {}
                    () = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                }
                store.pending_dispatches(&node)
            }
            Err(error) => Err(error),
        }
    };
    match result {
        Ok((commands, execs)) => HttpResponse::json(
            200,
            PollView {
                commands: &commands,
                execs: &execs,
            },
        ),
        Err(error) => error_response(error),
    }
}

#[allow(clippy::too_many_lines)]
fn dispatch_lsm_sync(
    store: &LsmStore,
    config: &ServerConfig,
    runtime: &ServerRuntime,
    method: &str,
    path: &str,
    body: &[u8],
) -> HttpResponse {
    match (method, path) {
        ("GET", "/readyz") => match store.check_ready() {
            Ok(()) => HttpResponse::static_json(200, READYZ_OK_JSON),
            Err(error) => HttpResponse::error(503, error.to_string()),
        },
        ("GET", "/v1/state") => match store.load_state() {
            Ok(state) => HttpResponse::json(200, &state),
            Err(error) => error_response(ControlError::Store(error)),
        },
        ("GET", "/v1/audit") => {
            let events = store.audit_events_list();
            HttpResponse::json(200, AuditEventsView { events: &events })
        }
        ("POST", "/v1/audit") => match serde_json::from_slice::<AuditEventRequest>(body) {
            Ok(req) => match store.record_audit(
                &req.tenant,
                &req.sandbox,
                &req.action,
                &req.actor,
                req.at_unix_ms,
                req.operation_id.as_deref(),
                &req.details,
            ) {
                Ok(event) => HttpResponse::json(200, &event),
                Err(error) => error_response(error),
            },
            Err(error) => HttpResponse::error(400, format!("invalid audit event: {error}")),
        },
        ("POST", "/v1/autopause/due") => {
            match serde_json::from_slice::<AutopauseDueRequest>(body) {
                Ok(req) => match store.autopause_due_records(req.now_unix_ms) {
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
                Ok(req) => match store.reconcile_autopause(req.now_unix_ms) {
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
                Ok(req) => match store.reconcile_expired_leases(req.now_unix_ms) {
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
            Ok(req) => match store.prune_history(
                req.audit_before_unix_ms,
                req.ops_before_unix_ms,
                usize::try_from(req.max_rows.unwrap_or(DEFAULT_PRUNE_BATCH_ROWS)).unwrap_or(1_000),
            ) {
                Ok(stats) => HttpResponse::json(200, stats),
                Err(error) => error_response(ControlError::Store(error)),
            },
            Err(error) => HttpResponse::error(400, format!("invalid prune request: {error}")),
        },
        ("POST", "/v1/command") => match serde_json::from_slice::<CommandRequest>(body) {
            Ok(command) => match command_lsm(store, config, runtime, command) {
                Ok(response) => response,
                Err(error) => error_response(error),
            },
            Err(error) => HttpResponse::error(400, format!("invalid command: {error}")),
        },
        ("POST", "/v1/exec") => match serde_json::from_slice::<ExecRequestBody>(body) {
            Ok(req) => match command_lsm(store, config, runtime, exec_body_to_command(req)) {
                Ok(response) => response,
                Err(error) => error_response(error),
            },
            Err(error) => HttpResponse::error(400, format!("invalid exec request: {error}")),
        },
        ("POST", "/v1/event") => match serde_json::from_slice::<EventRequest>(body) {
            Ok(req) => {
                if !config.node_token_valid(req.registration_token.as_deref()) {
                    return HttpResponse::error(401, "invalid node registration token");
                }
                match make_key(&req.tenant, &req.sandbox) {
                    Ok(key) => match store.apply_node_event(&key, &req.event) {
                        Ok(record) => HttpResponse::json(200, RecordView::from_record(&record)),
                        Err(error) => error_response(error),
                    },
                    Err(error) => error_response(error),
                }
            }
            Err(error) => HttpResponse::error(400, format!("invalid event: {error}")),
        },
        ("POST", "/v1/exec/event") => match serde_json::from_slice::<ExecEventRequest>(body) {
            Ok(req) => {
                if !config.node_token_valid(req.registration_token.as_deref()) {
                    return HttpResponse::error(401, "invalid node registration token");
                }
                match make_key(&req.tenant, &req.sandbox) {
                    Ok(key) => match store.apply_node_exec_result(&key, &req.result) {
                        Ok(record) => HttpResponse::json(200, &record),
                        Err(error) => error_response(error),
                    },
                    Err(error) => error_response(error),
                }
            }
            Err(error) => HttpResponse::error(400, format!("invalid exec event: {error}")),
        },
        ("POST", "/v1/node/poll") => match serde_json::from_slice::<NodePollRequest>(body) {
            Ok(req) => {
                if !config.node_token_valid(req.registration_token.as_deref()) {
                    return HttpResponse::error(401, "invalid node registration token");
                }
                let result = (|| -> Result<_, ControlError> {
                    let node = NodeId::new(req.node_id)?;
                    if runtime.should_persist_heartbeat(
                        node.as_str(),
                        req.capacity_cpu,
                        req.capacity_memory_mib,
                        req.now_unix_ms,
                        req.restarted,
                        config.heartbeat_write_interval_ms,
                    ) {
                        store.heartbeat(
                            &node,
                            req.capacity_cpu,
                            req.capacity_memory_mib,
                            req.now_unix_ms,
                        )?;
                    }
                    if req.restarted {
                        store.reconcile_node_restart(&node)?;
                    }
                    store.pending_dispatches(&node)
                })();
                match result {
                    Ok((commands, execs)) => HttpResponse::json(
                        200,
                        PollView {
                            commands: &commands,
                            execs: &execs,
                        },
                    ),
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
            exec_status_response(Ok(store.get_operation_ref(op_id)))
        }
        ("GET", path) if path.strip_prefix("/v1/operation/").is_some() => {
            let op_id = path.strip_prefix("/v1/operation/").unwrap_or_default();
            if op_id.is_empty() {
                return HttpResponse::error(400, "operation id must not be empty");
            }
            operation_status_response(Ok(store.get_operation_ref(op_id)))
        }
        _ => HttpResponse::error(404, "route not found"),
    }
}

#[allow(clippy::too_many_lines)]
fn command_lsm(
    store: &LsmStore,
    config: &ServerConfig,
    runtime: &ServerRuntime,
    command: CommandRequest,
) -> Result<HttpResponse, ControlError> {
    match command {
        CommandRequest::Create {
            tenant,
            sandbox,
            mut spec,
            policy,
            profile,
            idempotency_key,
            now_unix_ms,
        } => {
            let mut policy = if *policy == SandboxPolicy::default() {
                spec.policy.clone()
            } else {
                *policy
            };
            merge_create_profile(profile, &mut policy)?;
            config.apply_defaults_and_validate_create(&mut spec, &mut policy)?;
            if config.max_sandboxes_per_tenant.is_some() {
                config.check_tenant_quota(&tenant, store.active_sandbox_count(&tenant))?;
            }
            let request = CreateRequest {
                key: make_key(&tenant, &sandbox)?,
                spec: spec.to_spec()?,
                idempotency_key: IdempotencyKey::new(idempotency_key)?,
                now_unix_ms,
            };
            store
                .create_with_policy(&request, &policy)
                .map(|op| HttpResponse::json(200, OperationView::from_operation(&op)))
        }
        CommandRequest::Heartbeat {
            node_id,
            capacity_cpu,
            capacity_memory_mib,
            now_unix_ms,
        } => store
            .heartbeat(
                &NodeId::new(node_id)?,
                capacity_cpu,
                capacity_memory_mib,
                now_unix_ms,
            )
            .map(|()| HttpResponse::static_json(200, ACCEPTED_JSON)),
        CommandRequest::Assign {
            tenant,
            sandbox,
            node_id,
            expected_revision,
            idempotency_key,
        } => {
            let node = NodeId::new(node_id)?;
            let cmd = store.assign_node(
                &make_key(&tenant, &sandbox)?,
                &node,
                expected_revision,
                &IdempotencyKey::new(idempotency_key)?,
            )?;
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
            let op = store.request_node_command(
                &make_key(&tenant, &sandbox)?,
                expected_revision,
                &IdempotencyKey::new(idempotency_key)?,
                OperationKind::Snapshot,
                DesiredState::Paused,
                &NodeCommandKind::Snapshot { checkpoint_id },
            )?;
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
        } => {
            let node = NodeId::new(node_id)?;
            let cmd = store.restore(
                &make_key(&tenant, &sandbox)?,
                &node,
                expected_revision,
                &IdempotencyKey::new(idempotency_key)?,
            )?;
            runtime.notify_node(node.as_str());
            Ok(HttpResponse::json(200, &cmd))
        }
        CommandRequest::Resume {
            tenant,
            sandbox,
            expected_revision,
            idempotency_key,
        } => {
            let op = store.request_node_command(
                &make_key(&tenant, &sandbox)?,
                expected_revision,
                &IdempotencyKey::new(idempotency_key)?,
                OperationKind::Resume,
                DesiredState::Running,
                &NodeCommandKind::Resume,
            )?;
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
            let op = store.request_node_command(
                &make_key(&tenant, &sandbox)?,
                expected_revision,
                &IdempotencyKey::new(idempotency_key)?,
                OperationKind::Destroy,
                DesiredState::Stopped,
                &NodeCommandKind::Destroy,
            )?;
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
        } => store
            .renew_lease(
                &make_key(&tenant, &sandbox)?,
                expected_revision,
                extension_ms,
                now_unix_ms,
            )
            .map(|record| HttpResponse::json(200, RecordView::from_record(&record))),
        CommandRequest::Fork {
            source_tenant,
            source_sandbox,
            child_tenant,
            child_sandbox,
            idempotency_key,
            now_unix_ms,
        } => {
            if config.max_sandboxes_per_tenant.is_some() {
                config
                    .check_tenant_quota(&child_tenant, store.active_sandbox_count(&child_tenant))?;
            }
            store
                .fork(
                    &make_key(&source_tenant, &source_sandbox)?,
                    &make_key(&child_tenant, &child_sandbox)?,
                    &IdempotencyKey::new(idempotency_key)?,
                    now_unix_ms,
                )
                .map(|op| HttpResponse::json(200, OperationView::from_operation(&op)))
        }
        CommandRequest::Get { tenant, sandbox } => store
            .get_public_sandbox(&make_key(&tenant, &sandbox)?)
            .map(|record| HttpResponse::json(200, RecordView::from_record(&record))),
        CommandRequest::Exec {
            tenant,
            sandbox,
            expected_revision,
            idempotency_key,
            request_id,
            program,
            args,
            cwd,
        } => {
            let op = store.exec(
                &make_key(&tenant, &sandbox)?,
                expected_revision,
                &IdempotencyKey::new(idempotency_key)?,
                &ExecRequest {
                    request_id,
                    program,
                    args,
                    cwd,
                },
            )?;
            if let Some(node) = &op.sandbox.assigned_node {
                runtime.notify_node(node.as_str());
            }
            Ok(HttpResponse::json(
                200,
                ExecOperationView::from_operation(&op),
            ))
        }
    }
}

struct LegacyWorker {
    plane: ControlPlane<LegacyStore>,
    config: ServerConfig,
}

impl LegacyWorker {
    #[allow(clippy::too_many_lines)]
    fn dispatch_authorized(&mut self, method: &str, path: &str, body: &[u8]) -> HttpResponse {
        match (method, path) {
            ("GET", "/readyz") => match self.plane.check_ready() {
                Ok(()) => HttpResponse::static_json(200, READYZ_OK_JSON),
                Err(error) => HttpResponse::error(503, error.to_string()),
            },
            ("GET", "/v1/state") => match self.plane.state() {
                Ok(state) => HttpResponse::json(200, &state),
                Err(error) => error_response(error),
            },
            ("GET", "/v1/audit") => match self.plane.audit_events() {
                Ok(events) => HttpResponse::json(200, AuditEventsView { events: &events }),
                Err(error) => error_response(error),
            },
            ("POST", "/v1/audit") => match serde_json::from_slice::<AuditEventRequest>(body) {
                Ok(request) => match self.plane.record_audit(
                    request.tenant,
                    request.sandbox,
                    request.action,
                    request.actor,
                    request.at_unix_ms,
                    request.operation_id,
                    request.details,
                ) {
                    Ok(event) => HttpResponse::json(200, &event),
                    Err(error) => error_response(error),
                },
                Err(error) => HttpResponse::error(400, format!("invalid audit event: {error}")),
            },
            ("POST", "/v1/autopause/due") => {
                match serde_json::from_slice::<AutopauseDueRequest>(body) {
                    Ok(request) => match self.plane.autopause_due(request.now_unix_ms) {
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
                    Ok(request) => match self.plane.reconcile_autopause(request.now_unix_ms) {
                        Ok(operations) => HttpResponse::json(
                            200,
                            OperationsView {
                                operations: operations
                                    .iter()
                                    .map(OperationView::from_operation)
                                    .collect(),
                            },
                        ),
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
                    Ok(request) => match self.plane.reconcile_expired_leases(request.now_unix_ms) {
                        Ok(operations) => HttpResponse::json(
                            200,
                            OperationsView {
                                operations: operations
                                    .iter()
                                    .map(OperationView::from_operation)
                                    .collect(),
                            },
                        ),
                        Err(error) => error_response(error),
                    },
                    Err(error) => HttpResponse::error(
                        400,
                        format!("invalid lease reconcile request: {error}"),
                    ),
                }
            }
            ("POST", "/v1/maintenance/prune") => match serde_json::from_slice::<PruneRequest>(body)
            {
                Ok(_) => HttpResponse::json(200, PruneStats::default()),
                Err(error) => HttpResponse::error(400, format!("invalid prune request: {error}")),
            },
            ("POST", "/v1/command") => match serde_json::from_slice::<CommandRequest>(body) {
                Ok(command) => match self.command_result(command) {
                    Ok(response) => response,
                    Err(error) => error_response(error),
                },
                Err(error) => HttpResponse::error(400, format!("invalid command: {error}")),
            },
            ("POST", "/v1/exec") => match serde_json::from_slice::<ExecRequestBody>(body) {
                Ok(request) => match self.command_result(exec_body_to_command(request)) {
                    Ok(response) => response,
                    Err(error) => error_response(error),
                },
                Err(error) => HttpResponse::error(400, format!("invalid exec request: {error}")),
            },
            ("POST", "/v1/event") => match serde_json::from_slice::<EventRequest>(body) {
                Ok(request) => {
                    if !self
                        .config
                        .node_token_valid(request.registration_token.as_deref())
                    {
                        return HttpResponse::error(401, "invalid node registration token");
                    }
                    match make_key(&request.tenant, &request.sandbox)
                        .and_then(|key| self.plane.apply_node_event(&key, request.event))
                    {
                        Ok(record) => HttpResponse::json(200, RecordView::from_record(&record)),
                        Err(error) => error_response(error),
                    }
                }
                Err(error) => HttpResponse::error(400, format!("invalid event: {error}")),
            },
            ("POST", "/v1/exec/event") => match serde_json::from_slice::<ExecEventRequest>(body) {
                Ok(request) => {
                    if !self
                        .config
                        .node_token_valid(request.registration_token.as_deref())
                    {
                        return HttpResponse::error(401, "invalid node registration token");
                    }
                    match make_key(&request.tenant, &request.sandbox)
                        .and_then(|key| self.plane.apply_node_exec_result(&key, request.result))
                    {
                        Ok(record) => HttpResponse::json(200, &record),
                        Err(error) => error_response(error),
                    }
                }
                Err(error) => HttpResponse::error(400, format!("invalid exec event: {error}")),
            },
            ("POST", "/v1/node/poll") => match serde_json::from_slice::<NodePollRequest>(body) {
                Ok(request) => {
                    if !self
                        .config
                        .node_token_valid(request.registration_token.as_deref())
                    {
                        return HttpResponse::error(401, "invalid node registration token");
                    }
                    match self.poll_result(request) {
                        Ok((commands, execs)) => HttpResponse::json(
                            200,
                            PollView {
                                commands: &commands,
                                execs: &execs,
                            },
                        ),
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
                match self.plane.get_operation(op_id) {
                    Ok(Some((operation, result))) if operation.kind == OperationKind::Exec => {
                        HttpResponse::json(
                            200,
                            ExecStatusView {
                                operation_id: &operation.id,
                                phase: operation.phase,
                                error: operation.error.as_deref(),
                                result: result.as_ref(),
                            },
                        )
                    }
                    Ok(Some(_) | None) => HttpResponse::error(404, "exec operation not found"),
                    Err(error) => error_response(error),
                }
            }
            ("GET", path) if path.strip_prefix("/v1/operation/").is_some() => {
                let op_id = path.strip_prefix("/v1/operation/").unwrap_or_default();
                if op_id.is_empty() {
                    return HttpResponse::error(400, "operation id must not be empty");
                }
                match self.plane.get_operation(op_id) {
                    Ok(Some((operation, result))) => HttpResponse::json(
                        200,
                        OperationStatusView {
                            operation: &operation,
                            result: result.as_ref(),
                        },
                    ),
                    Ok(None) => HttpResponse::error(404, "operation not found"),
                    Err(error) => error_response(error),
                }
            }
            _ => HttpResponse::error(404, "route not found"),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn command_result(&mut self, command: CommandRequest) -> Result<HttpResponse, ControlError> {
        match command {
            CommandRequest::Create {
                tenant,
                sandbox,
                mut spec,
                policy,
                profile,
                idempotency_key,
                now_unix_ms,
            } => {
                let mut policy = if *policy == SandboxPolicy::default() {
                    spec.policy.clone()
                } else {
                    *policy
                };
                merge_create_profile(profile, &mut policy)?;
                self.config
                    .apply_defaults_and_validate_create(&mut spec, &mut policy)?;
                if self.config.max_sandboxes_per_tenant.is_some() {
                    let active = self.plane.active_sandbox_count(&tenant)?;
                    self.config.check_tenant_quota(&tenant, active)?;
                }
                self.plane
                    .create_with_policy(
                        CreateRequest {
                            key: make_key(&tenant, &sandbox)?,
                            spec: spec.to_spec()?,
                            idempotency_key: IdempotencyKey::new(idempotency_key)?,
                            now_unix_ms,
                        },
                        policy,
                    )
                    .map(|operation| {
                        HttpResponse::json(200, OperationView::from_operation(&operation))
                    })
            }
            CommandRequest::Heartbeat {
                node_id,
                capacity_cpu,
                capacity_memory_mib,
                now_unix_ms,
            } => self
                .plane
                .heartbeat(
                    NodeId::new(node_id)?,
                    capacity_cpu,
                    capacity_memory_mib,
                    now_unix_ms,
                )
                .map(|()| HttpResponse::static_json(200, ACCEPTED_JSON)),
            CommandRequest::Assign {
                tenant,
                sandbox,
                node_id,
                expected_revision,
                idempotency_key,
            } => self
                .plane
                .assign_node(
                    &make_key(&tenant, &sandbox)?,
                    &NodeId::new(node_id)?,
                    expected_revision,
                    IdempotencyKey::new(idempotency_key)?,
                )
                .map(|command| HttpResponse::json(200, &command)),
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
            } => self
                .plane
                .pause(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    IdempotencyKey::new(idempotency_key)?,
                    checkpoint_id,
                )
                .map(|operation| {
                    HttpResponse::json(200, OperationView::from_operation(&operation))
                }),
            CommandRequest::Restore {
                tenant,
                sandbox,
                node_id,
                expected_revision,
                idempotency_key,
            } => self
                .plane
                .restore(
                    &make_key(&tenant, &sandbox)?,
                    &NodeId::new(node_id)?,
                    expected_revision,
                    IdempotencyKey::new(idempotency_key)?,
                )
                .map(|command| HttpResponse::json(200, &command)),
            CommandRequest::Resume {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
            } => self
                .plane
                .resume(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    IdempotencyKey::new(idempotency_key)?,
                )
                .map(|operation| {
                    HttpResponse::json(200, OperationView::from_operation(&operation))
                }),
            CommandRequest::Destroy {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
            } => self
                .plane
                .destroy(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    IdempotencyKey::new(idempotency_key)?,
                )
                .map(|operation| {
                    HttpResponse::json(200, OperationView::from_operation(&operation))
                }),
            CommandRequest::RenewLease {
                tenant,
                sandbox,
                expected_revision,
                extension_ms,
                now_unix_ms,
            } => self
                .plane
                .renew_lease(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    extension_ms,
                    now_unix_ms,
                )
                .map(|record| HttpResponse::json(200, RecordView::from_record(&record))),
            CommandRequest::Fork {
                source_tenant,
                source_sandbox,
                child_tenant,
                child_sandbox,
                idempotency_key,
                now_unix_ms,
            } => {
                if self.config.max_sandboxes_per_tenant.is_some() {
                    let active = self.plane.active_sandbox_count(&child_tenant)?;
                    self.config.check_tenant_quota(&child_tenant, active)?;
                }
                self.plane
                    .fork(
                        &make_key(&source_tenant, &source_sandbox)?,
                        make_key(&child_tenant, &child_sandbox)?,
                        IdempotencyKey::new(idempotency_key)?,
                        now_unix_ms,
                    )
                    .map(|operation| {
                        HttpResponse::json(200, OperationView::from_operation(&operation))
                    })
            }
            CommandRequest::Get { tenant, sandbox } => self
                .plane
                .get(&make_key(&tenant, &sandbox)?)
                .map(|record| HttpResponse::json(200, RecordView::from_record(&record))),
            CommandRequest::Exec {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
                request_id,
                program,
                args,
                cwd,
            } => self
                .plane
                .exec(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    IdempotencyKey::new(idempotency_key)?,
                    ExecRequest {
                        request_id,
                        program,
                        args,
                        cwd,
                    },
                )
                .map(|operation| {
                    HttpResponse::json(200, ExecOperationView::from_operation(&operation))
                }),
        }
    }

    fn poll_result(
        &mut self,
        request: NodePollRequest,
    ) -> Result<
        (
            Vec<mabox_control::NodeDispatch>,
            Vec<mabox_control::NodeExecDispatch>,
        ),
        ControlError,
    > {
        let node = NodeId::new(request.node_id)?;
        self.plane.heartbeat(
            node.clone(),
            request.capacity_cpu,
            request.capacity_memory_mib,
            request.now_unix_ms,
        )?;
        if request.restarted {
            self.plane.reconcile_node_restart(&node)?;
        }
        Ok((
            self.plane.pending_node_commands(&node)?,
            self.plane.pending_node_execs(&node)?,
        ))
    }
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
    }
}

fn exec_status_response(
    result: Result<
        Option<(
            mabox_control::PersistedOperation,
            Option<mabox_control::PersistedExecResult>,
        )>,
        mabox_control::StoreError,
    >,
) -> HttpResponse {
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
        Err(error) => error_response(ControlError::Store(error)),
    }
}

fn operation_status_response(
    result: Result<
        Option<(
            mabox_control::PersistedOperation,
            Option<mabox_control::PersistedExecResult>,
        )>,
        mabox_control::StoreError,
    >,
) -> HttpResponse {
    match result {
        Ok(Some((operation, exec_result))) => HttpResponse::json(
            200,
            OperationStatusView {
                operation: &operation,
                result: exec_result.as_ref(),
            },
        ),
        Ok(None) => HttpResponse::error(404, "operation not found"),
        Err(error) => error_response(ControlError::Store(error)),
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
    body: Bytes,
}

impl HttpResponse {
    const fn static_json(status: u16, body: &'static [u8]) -> Self {
        Self {
            status,
            body: Bytes::from_static(body),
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
            body: Bytes::from(body),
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

    fn into_hyper(self) -> Response<Full<Bytes>> {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(self.body))
            .expect("valid HTTP response")
    }
}

fn error_response(error: impl std::fmt::Display) -> HttpResponse {
    let message = error.to_string();
    let status = if message.contains("already exists")
        || message.contains("revision conflict")
        || message.contains("optimistic revision conflict")
        || message.contains("stale")
    {
        409
    } else if message.contains("control store") {
        500
    } else {
        400
    };
    HttpResponse::error(status, message)
}

fn make_key(tenant: &str, sandbox: &str) -> Result<SandboxKey, ControlError> {
    SandboxKey::new(
        tenant.to_owned(),
        SandboxId::new(sandbox.to_owned())
            .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
    )
}

async fn handle_hyper_request(
    server: Arc<ControlServer>,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let authorization = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);

    if method == "GET" && path == "/healthz" {
        return Ok(HttpResponse::static_json(200, HEALTHZ_OK_JSON).into_hyper());
    }

    let body = match tokio::time::timeout(
        Duration::from_secs(10),
        Limited::new(request.into_body(), MAX_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(error)) => {
            return Ok(
                HttpResponse::error(400, format!("invalid HTTP request body: {error}"))
                    .into_hyper(),
            );
        }
        Err(_) => {
            return Ok(HttpResponse::error(408, "request body read timed out").into_hyper());
        }
    };

    let response = server
        .dispatch_async(&method, &path, authorization.as_deref(), &body)
        .await;
    Ok(response.into_hyper())
}

async fn serve_on_listener(server: Arc<ControlServer>, listener: TcpListener) -> io::Result<()> {
    if server.config.reaper_interval_ms > 0 {
        let reaper_server = Arc::clone(&server);
        let interval_ms = server.config.reaper_interval_ms;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                reaper_server.run_reaper_tick(unix_now_ms()).await;
            }
        });
    }
    loop {
        let (stream, _) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(stream);
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            let service = service_fn(move |req| {
                let server = Arc::clone(&server);
                handle_hyper_request(server, req)
            });
            if let Err(error) = http1::Builder::new()
                .keep_alive(true)
                .max_buf_size(MAX_HEADER_BYTES)
                .serve_connection(io, service)
                .await
                && !error.is_incomplete_message()
            {
                eprintln!("mabox-control-server HTTP connection error: {error}");
            }
        });
    }
}

async fn bind_and_serve(server: ControlServer, address: &str) -> Result<SocketAddr, io::Error> {
    let listener = TcpListener::bind(address).await?;
    let local_addr = listener.local_addr()?;
    eprintln!("mabox-control-server listening on {local_addr}");
    serve_on_listener(Arc::new(server), listener).await?;
    Ok(local_addr)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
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
    use mabox_control::SandboxPolicy;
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
        let err = DatabaseSchema::parse(Some("sqlite")).expect_err("invalid schema");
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

        // First valid create gets default hard TTL and default autopause policy injected.
        let create_1 = serde_json::to_vec(&serde_json::json!({
            "op": "create",
            "tenant": "t-quota",
            "sandbox": "sb-1",
            "spec": NodeSpec {
                image_ref: "/rootfs.ext4".into(),
                vcpu_count: 2,
                memory_mib: 512,
                hard_ttl_ms: None,
                lease_ttl_ms: None,
                renewal_window_ms: 1_000,
                policy: SandboxPolicy::default(),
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
}
