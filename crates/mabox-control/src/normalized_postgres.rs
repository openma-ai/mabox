//! Lock-free normalized relational `PostgreSQL` metadata store (ADR-009).
//!
//! Splits control-plane state into eight relational tables plus three lock-free
//! `PostgreSQL` sequences (`mabox_control_seq`, `mabox_order_seq`,
//! `mabox_revision_seq`). Backed by `deadpool-postgres` + `tokio-postgres`
//! with per-connection prepared statement caching (`prepare_cached`) and zero
//! Rust `Mutex`/`RwLock` or SQL `FOR UPDATE`/advisory locks on the hot path.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
#[cfg(test)]
use std::time::Duration;

use deadpool_postgres::{
    Client, Manager, ManagerConfig, Pool, RecyclingMethod, Runtime, Transaction,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_postgres::types::Json;
use tokio_postgres::{Config, IsolationLevel, Row};

use crate::normalized_ops;
use crate::pg_notify::{
    PgNotifyChannel, PgWakeItem, emit_pg_notify_items_in_tx, emit_pg_notify_items_on_client,
};
use crate::{
    ApiKeyRecord, AuditEvent, CheckpointDeleteEvent, CheckpointKind, CheckpointRecord,
    CheckpointRef, CheckpointStatus, ControlError, ControlState, ControlStore, CreateRequest,
    CreateTemplateBuildInput, DEFAULT_BUILD_WORKER_LEASE_MS, DEFRAG_MIGRATION_PLANNED_ACTION,
    DefragConfig, DefragExecutionReport, DesiredState, ExecOperationRef, ExecRecord, ExecRequest,
    IdempotencyKey, LeaseRecord, NodeApplyRequest, NodeCheckpointDeleteDispatch, NodeCommand,
    NodeCommandKind, NodeDispatch, NodeEvent, NodeExecDispatch, NodeExecRequest, NodeExecResult,
    NodeHeartbeatMetrics, NodeId, NodeRestartReconcileReport, NodeSpec, NodeTemplateBuildDispatch,
    OperationKind, OperationListFilter, OperationListPage, OperationPhase, OperationRef,
    PREEMPTION_PARKED_ACTION, PersistedExecRequest, PersistedExecResult, PersistedIdempotency,
    PersistedNode, PersistedOperation, PersistedSandbox, PersistedSpec, PruneStats,
    RebalanceAction, RebalanceConfig, RebalanceExecutionReport, ResolvedParentTemplate,
    STATE_VERSION, SandboxKey, SandboxListFilter, SandboxListPage, SandboxPolicy, SandboxRecord,
    SandboxStateWire, SchedulerStrategy, StoreError, TemplateBuildEvent, TemplateBuildRecord,
    TemplateRecord, TemplateStatus, allocate_template_build_on_record, apply_template_build_event,
    build_postgres_tls, cancel_template_build_on_record, check_template_delete_safety,
    claim_queued_template_build_on_record, decode_operation_cursor, decode_sandbox_cursor,
    encode_operation_cursor, encode_sandbox_cursor, extract_live_disk_snapshot_metadata,
    normalize_pool_id, normalize_template_record_with_parent,
    reap_expired_template_builds_on_record, resolve_and_validate_incremental_parent,
    start_template_build_on_record, unix_now_ms, validate_api_key_id, validate_api_key_record,
    validate_checkpoint_id, validate_template_id,
};

const DEFAULT_MAX_POOL_CONNECTIONS: usize = 32;

pub(crate) const SCHEMA_SQL: &str = "\
CREATE SEQUENCE IF NOT EXISTS mabox_control_seq START WITH 1;\
CREATE SEQUENCE IF NOT EXISTS mabox_order_seq START WITH 1;\
CREATE SEQUENCE IF NOT EXISTS mabox_revision_seq START WITH 1;\
CREATE TABLE IF NOT EXISTS mabox_control_meta (\
    id SMALLINT PRIMARY KEY CHECK (id = 1),\
    version INTEGER NOT NULL,\
    revision BIGINT NOT NULL,\
    next_sequence BIGINT NOT NULL,\
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\
);\
CREATE TABLE IF NOT EXISTS mabox_sandboxes (\
    tenant_id TEXT NOT NULL,\
    sandbox_id TEXT NOT NULL,\
    spec JSONB COMPRESSION lz4 NOT NULL,\
    desired TEXT NOT NULL,\
    observed TEXT NOT NULL,\
    runtime_generation BIGINT NOT NULL,\
    fence_token BIGINT NOT NULL,\
    assigned_node TEXT,\
    checkpoint JSONB COMPRESSION lz4,\
    lease_expires_at_unix_ms BIGINT,\
    lease_hard_deadline_unix_ms BIGINT,\
    lease_renewal_window_ms BIGINT NOT NULL,\
    revision BIGINT NOT NULL,\
    autopause_enabled BOOLEAN NOT NULL,\
    autopause_idle_ttl_ms BIGINT NOT NULL,\
    autopause_grace_period_ms BIGINT NOT NULL,\
    autopause_due_at_unix_ms BIGINT,\
    policy JSONB COMPRESSION lz4 NOT NULL,\
    last_activity_unix_ms BIGINT NOT NULL,\
    pending_assignment BOOLEAN NOT NULL DEFAULT FALSE,\
    insert_order BIGINT NOT NULL,\
    PRIMARY KEY (tenant_id, sandbox_id),\
    UNIQUE (sandbox_id)\
) WITH (fillfactor = 70);\
ALTER TABLE mabox_sandboxes ADD COLUMN IF NOT EXISTS pending_assignment BOOLEAN NOT NULL DEFAULT FALSE;\
CREATE INDEX IF NOT EXISTS idx_mabox_sandboxes_assigned_node \
    ON mabox_sandboxes (assigned_node) \
    WHERE assigned_node IS NOT NULL;\
CREATE INDEX IF NOT EXISTS idx_mabox_sandboxes_autopause_due \
    ON mabox_sandboxes (autopause_due_at_unix_ms) \
    WHERE autopause_enabled = TRUE AND observed = 'Running' AND autopause_due_at_unix_ms IS NOT NULL;\
CREATE INDEX IF NOT EXISTS idx_mabox_sandboxes_lease_deadline \
    ON mabox_sandboxes (lease_hard_deadline_unix_ms) \
    WHERE lease_hard_deadline_unix_ms IS NOT NULL;\
CREATE INDEX IF NOT EXISTS idx_mabox_sandboxes_pending_assignment \
    ON mabox_sandboxes (insert_order) \
    WHERE pending_assignment = TRUE AND observed = 'Creating' AND desired = 'Running' AND assigned_node IS NULL;\
CREATE TABLE IF NOT EXISTS mabox_operations (\
    operation_id TEXT PRIMARY KEY,\
    kind TEXT NOT NULL,\
    tenant_id TEXT NOT NULL,\
    sandbox_id TEXT NOT NULL,\
    phase TEXT NOT NULL,\
    generation BIGINT NOT NULL,\
    fence_token BIGINT NOT NULL,\
    command JSONB,\
    error TEXT,\
    insert_order BIGINT NOT NULL\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_operations_sandbox_phase \
    ON mabox_operations (tenant_id, sandbox_id, phase);\
CREATE INDEX IF NOT EXISTS idx_mabox_operations_running \
    ON mabox_operations (phase, kind) \
    WHERE phase IN ('Pending', 'Running');\
CREATE TABLE IF NOT EXISTS mabox_idempotency_keys (\
    tenant_id TEXT NOT NULL,\
    idempotency_key TEXT NOT NULL,\
    operation_id TEXT NOT NULL,\
    insert_order BIGINT NOT NULL,\
    PRIMARY KEY (tenant_id, idempotency_key)\
);\
CREATE TABLE IF NOT EXISTS mabox_nodes (\
    node_id TEXT PRIMARY KEY,\
    last_heartbeat_unix_ms BIGINT NOT NULL,\
    capacity_cpu BIGINT NOT NULL,\
    capacity_memory_mib BIGINT NOT NULL,\
    physical_cpu BIGINT NOT NULL DEFAULT 0,\
    physical_memory_mib BIGINT NOT NULL DEFAULT 0,\
    host_memory_used_pct SMALLINT NOT NULL DEFAULT 0,\
    host_cpu_used_pct SMALLINT NOT NULL DEFAULT 0,\
    preempting BOOLEAN NOT NULL DEFAULT FALSE,\
    pool TEXT NOT NULL DEFAULT 'default',\
    active_ingress_sandboxes JSONB NOT NULL DEFAULT '[]'::jsonb,\
    cached_artifacts JSONB NOT NULL DEFAULT '[]'::jsonb,\
    insert_order BIGINT NOT NULL\
) WITH (fillfactor = 50);\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS physical_cpu BIGINT NOT NULL DEFAULT 0;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS physical_memory_mib BIGINT NOT NULL DEFAULT 0;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS host_memory_used_pct SMALLINT NOT NULL DEFAULT 0;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS host_cpu_used_pct SMALLINT NOT NULL DEFAULT 0;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS preempting BOOLEAN NOT NULL DEFAULT FALSE;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS pool TEXT NOT NULL DEFAULT 'default';\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS active_ingress_sandboxes JSONB NOT NULL DEFAULT '[]'::jsonb;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS cached_artifacts JSONB NOT NULL DEFAULT '[]'::jsonb;\
CREATE TABLE IF NOT EXISTS mabox_exec_requests (\
    operation_id TEXT PRIMARY KEY,\
    tenant_id TEXT NOT NULL,\
    sandbox_id TEXT NOT NULL,\
    request JSONB COMPRESSION lz4 NOT NULL,\
    insert_order BIGINT NOT NULL\
);\
CREATE TABLE IF NOT EXISTS mabox_exec_results (\
    operation_id TEXT PRIMARY KEY,\
    request_id BIGINT NOT NULL,\
    stdout BYTEA COMPRESSION lz4 NOT NULL,\
    stderr BYTEA COMPRESSION lz4 NOT NULL,\
    exit_code INTEGER,\
    error TEXT,\
    insert_order BIGINT NOT NULL\
);\
CREATE TABLE IF NOT EXISTS mabox_audit_events (\
    event_id TEXT PRIMARY KEY,\
    at_unix_ms BIGINT NOT NULL,\
    tenant_id TEXT NOT NULL,\
    sandbox_id TEXT NOT NULL,\
    action TEXT NOT NULL,\
    actor TEXT NOT NULL,\
    operation_id TEXT,\
    details JSONB COMPRESSION lz4 NOT NULL,\
    insert_order BIGINT NOT NULL\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_audit_events_sandbox_time \
    ON mabox_audit_events (tenant_id, sandbox_id, at_unix_ms);\
CREATE TABLE IF NOT EXISTS mabox_autoscaler_state (\
    id SMALLINT PRIMARY KEY CHECK (id = 1),\
    lease_holder TEXT NOT NULL DEFAULT '',\
    lease_expires_at_unix_ms BIGINT NOT NULL DEFAULT 0,\
    idle_since_ms JSONB NOT NULL DEFAULT '{}'::jsonb\
);\
CREATE TABLE IF NOT EXISTS mabox_edges (\
    edge_id TEXT PRIMARY KEY,\
    pool TEXT NOT NULL DEFAULT 'default',\
    tunnel_addr TEXT NOT NULL,\
    public_addr TEXT NOT NULL DEFAULT '',\
    connected_workers BIGINT NOT NULL DEFAULT 0,\
    last_heartbeat_unix_ms BIGINT NOT NULL\
) WITH (fillfactor = 50);\
CREATE INDEX IF NOT EXISTS idx_mabox_edges_pool_hb \
    ON mabox_edges (pool, last_heartbeat_unix_ms DESC);\
CREATE TABLE IF NOT EXISTS mabox_templates (\
    tenant_id TEXT NOT NULL,\
    template_id TEXT NOT NULL,\
    alias TEXT,\
    pool TEXT NOT NULL DEFAULT 'default',\
    status TEXT NOT NULL,\
    version BIGINT NOT NULL,\
    payload JSONB COMPRESSION lz4 NOT NULL,\
    updated_unix_ms BIGINT NOT NULL,\
    PRIMARY KEY (tenant_id, template_id)\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_templates_pool_status \
    ON mabox_templates (pool, status);\
CREATE TABLE IF NOT EXISTS mabox_checkpoints (\
    tenant_id TEXT NOT NULL,\
    sandbox_id TEXT NOT NULL,\
    checkpoint_id TEXT NOT NULL,\
    status TEXT NOT NULL DEFAULT 'active',\
    pool TEXT NOT NULL DEFAULT 'default',\
    created_unix_ms BIGINT NOT NULL,\
    payload JSONB COMPRESSION lz4 NOT NULL,\
    PRIMARY KEY (tenant_id, sandbox_id, checkpoint_id)\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_checkpoints_pool_status \
    ON mabox_checkpoints (pool, status);\
CREATE TABLE IF NOT EXISTS mabox_api_keys (\
    key_id TEXT PRIMARY KEY,\
    tenant_id TEXT NOT NULL,\
    role TEXT NOT NULL,\
    created_unix_ms BIGINT NOT NULL,\
    payload JSONB COMPRESSION lz4 NOT NULL\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_api_keys_tenant \
    ON mabox_api_keys (tenant_id);";

/// Registered pool-local `mabox-edge-proxy` instance stored in `mabox_edges`
/// (or in-memory lock-free registry on non-PostgreSQL backends).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedEdge {
    pub edge_id: String,
    pub pool: String,
    pub tunnel_addr: String,
    #[serde(default)]
    pub public_addr: String,
    #[serde(default)]
    pub connected_workers: u64,
    pub last_heartbeat_unix_ms: u64,
}

const OPERATION_COL_COUNT: usize = 9;
const SANDBOX_COL_COUNT: usize = 16;

pub(crate) const SELECT_SANDBOX_COLS: &str = "\
    tenant_id, sandbox_id, spec, desired, observed, runtime_generation, \
    fence_token, assigned_node, checkpoint, lease_expires_at_unix_ms, \
    lease_hard_deadline_unix_ms, lease_renewal_window_ms, revision, \
    policy, last_activity_unix_ms, pending_assignment";

pub(crate) const SELECT_OPERATION_COLS: &str = "\
    operation_id, kind, tenant_id, sandbox_id, phase, \
    generation, fence_token, command, error";

struct NormalizedBackend {
    dsn: String,
    replica_origin: String,
    max_connections: usize,
    pool: OnceLock<Pool>,
    runtime: OnceLock<tokio::runtime::Runtime>,
    schema_ready: AtomicBool,
    external_audit_sink: papaya::HashMap<u8, Arc<dyn crate::AuditStore>>,
}

/// Lock-free normalized relational `PostgreSQL` control-plane store.
///
/// Clones share the same underlying `deadpool-postgres` connection pool and
/// prepared-statement cache via an atomic `Arc` reference count.
#[derive(Clone)]
pub struct NormalizedPostgresStore {
    inner: Arc<NormalizedBackend>,
}

impl fmt::Debug for NormalizedPostgresStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NormalizedPostgresStore")
            .field("dsn", &"[REDACTED]")
            .field("max_connections", &self.inner.max_connections)
            .finish()
    }
}

impl NormalizedPostgresStore {
    /// Creates a normalized relational store from a `PostgreSQL` connection string.
    #[must_use]
    pub fn new(dsn: impl Into<String>) -> Self {
        let max_connections = std::env::var("MABOX_DATABASE_MAX_CONNECTIONS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|&value| value > 0)
            .unwrap_or(DEFAULT_MAX_POOL_CONNECTIONS);
        Self::with_max_connections(dsn, max_connections)
    }

    /// Creates a normalized relational store with an explicit pool size cap.
    #[must_use]
    pub fn with_max_connections(dsn: impl Into<String>, max_connections: usize) -> Self {
        static ORIGIN_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = ORIGIN_SEQ.fetch_add(1, Ordering::Relaxed);
        let replica_origin = format!("pg-{}-{seq}", std::process::id());
        Self {
            inner: Arc::new(NormalizedBackend {
                dsn: dsn.into(),
                replica_origin,
                max_connections: max_connections.max(1),
                pool: OnceLock::new(),
                runtime: OnceLock::new(),
                schema_ready: AtomicBool::new(false),
                external_audit_sink: papaya::HashMap::new(),
            }),
        }
    }

    /// Returns the configured connection string.
    #[must_use]
    pub fn dsn(&self) -> &str {
        &self.inner.dsn
    }

    /// Returns this store instance's unique origin tag embedded in cross-replica
    /// PostgreSQL `pg_notify` payloads so each replica skips its own self-echo.
    #[must_use]
    pub fn replica_origin(&self) -> &str {
        &self.inner.replica_origin
    }

    /// Returns the configured pool concurrency limit.
    #[must_use]
    pub fn max_connections(&self) -> usize {
        self.inner.max_connections
    }

    /// Attaches (or clears) an external [`crate::AuditStore`] sink so the
    /// control-plane PostgreSQL database stops accumulating audit rows.
    pub fn set_audit_sink(&self, sink: Option<Arc<dyn crate::AuditStore>>) {
        let guard = self.inner.external_audit_sink.pin();
        if let Some(sink) = sink.filter(|s| s.is_external()) {
            guard.insert(0, sink);
        } else {
            guard.remove(&0);
        }
    }

    fn external_audit_sink(&self) -> Option<Arc<dyn crate::AuditStore>> {
        self.inner.external_audit_sink.pin().get(&0).cloned()
    }

    /// Resolves the sandbox ID already bound to `(tenant, idempotency_key)`, if any.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot be queried.
    pub async fn lookup_idempotency_sandbox_async(
        &self,
        tenant: &str,
        idempotency_key: &str,
    ) -> Result<Option<String>, StoreError> {
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT op.sandbox_id \
                 FROM mabox_idempotency_keys k \
                 JOIN mabox_operations op ON op.operation_id = k.operation_id \
                 WHERE k.tenant_id = $1 AND k.idempotency_key = $2",
            )
            .await
            .map_err(backend_err)?;
        let row = client
            .query_opt(&stmt, &[&tenant, &idempotency_key])
            .await
            .map_err(backend_err)?;
        row.map(|r| r.try_get::<_, String>(0).map_err(backend_err))
            .transpose()
    }

    fn build_pool(&self) -> Result<&Pool, StoreError> {
        if let Some(pool) = self.inner.pool.get() {
            return Ok(pool);
        }
        let (driver_dsn, tls_connector) = build_postgres_tls(&self.inner.dsn)?;
        let pg_config: Config = driver_dsn.parse().map_err(backend_err)?;
        let manager = Manager::from_config(
            pg_config,
            tls_connector,
            ManagerConfig {
                recycling_method: RecyclingMethod::Fast,
            },
        );
        let pool = Pool::builder(manager)
            .max_size(self.inner.max_connections)
            .runtime(Runtime::Tokio1)
            .build()
            .map_err(|error| {
                StoreError::Backend(format!("PostgreSQL pool build failed: {error}"))
            })?;
        let _ = self.inner.pool.set(pool);
        Ok(self.inner.pool.get().expect("pool was just initialized"))
    }

    fn runtime(&self) -> Result<&tokio::runtime::Runtime, StoreError> {
        if let Some(rt) = self.inner.runtime.get() {
            return Ok(rt);
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("mabox-pg-pool")
            .build()
            .map_err(|error| {
                StoreError::Backend(format!("failed to start async PostgreSQL runtime: {error}"))
            })?;
        let _ = self.inner.runtime.set(rt);
        Ok(self
            .inner
            .runtime
            .get()
            .expect("runtime was just initialized"))
    }

    fn block_on<T>(
        &self,
        fut: impl Future<Output = Result<T, StoreError>>,
    ) -> Result<T, StoreError> {
        self.runtime()?.block_on(fut)
    }

    fn block_on_control<T>(
        &self,
        fut: impl Future<Output = Result<T, ControlError>>,
    ) -> Result<T, ControlError> {
        self.runtime()?.block_on(fut)
    }

    async fn ensure_schema_async(&self, client: &Client) -> Result<(), StoreError> {
        if self.inner.schema_ready.load(Ordering::Acquire) {
            return Ok(());
        }
        let auto_migrate = std::env::var("MABOX_AUTO_MIGRATE").ok().is_none_or(|v| {
            !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            )
        });
        let release_id = std::env::var("MABOX_RELEASE_ID")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
        if auto_migrate {
            crate::migrations::apply_postgres_migrations(
                client,
                SCHEMA_SQL,
                crate::sqlite_store::SQLITE_SCHEMA_DDL,
                &release_id,
            )
            .await?;
        } else {
            let report = crate::migrations::check_postgres_migrations(
                client,
                SCHEMA_SQL,
                crate::sqlite_store::SQLITE_SCHEMA_DDL,
            )
            .await?;
            if report.current_version < crate::migrations::MIN_SUPPORTED_SCHEMA_VERSION
                || !report.pending_versions.is_empty()
            {
                return Err(StoreError::Backend(format!(
                    "MABOX_AUTO_MIGRATE=false and PostgreSQL schema v{} has pending migrations {:?} (run `mabox-control-server migrate --apply` first)",
                    report.current_version, report.pending_versions
                )));
            }
        }
        self.inner.schema_ready.store(true, Ordering::Release);
        Ok(())
    }

    /// Inspects PostgreSQL schema migration status without mutating DDL.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on connection, checksum, or version-compatibility errors.
    pub async fn check_migrations_async(
        &self,
    ) -> Result<crate::migrations::MigrationStatusReport, StoreError> {
        let pool = self.build_pool()?;
        let client = pool.get().await.map_err(|error| {
            StoreError::Backend(format!("PostgreSQL pool checkout failed: {error}"))
        })?;
        crate::migrations::check_postgres_migrations(
            &client,
            SCHEMA_SQL,
            crate::sqlite_store::SQLITE_SCHEMA_DDL,
        )
        .await
    }

    /// Applies all pending Expand-Contract PostgreSQL migrations under an
    /// advisory lock and marks this store schema-ready.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on connection, checksum, lock, or DDL errors.
    pub async fn apply_migrations_async(
        &self,
        release_id: &str,
    ) -> Result<crate::migrations::MigrationStatusReport, StoreError> {
        let pool = self.build_pool()?;
        let client = pool.get().await.map_err(|error| {
            StoreError::Backend(format!("PostgreSQL pool checkout failed: {error}"))
        })?;
        let report = crate::migrations::apply_postgres_migrations(
            &client,
            SCHEMA_SQL,
            crate::sqlite_store::SQLITE_SCHEMA_DDL,
            release_id,
        )
        .await?;
        self.inner.schema_ready.store(true, Ordering::Release);
        Ok(report)
    }

    async fn get_client(&self) -> Result<Client, StoreError> {
        let pool = self.build_pool()?;
        let client = pool.get().await.map_err(|error| {
            StoreError::Backend(format!("PostgreSQL pool checkout failed: {error}"))
        })?;
        self.ensure_schema_async(&client).await?;
        Ok(client)
    }

    /// Loads the complete control-plane state under a snapshot-consistent
    /// `REPEATABLE READ READ ONLY` transaction.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot be queried or decoded.
    pub async fn load_async(&self) -> Result<ControlState, StoreError> {
        let mut client = self.get_client().await?;
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(backend_err)?;
        let state = load_state_in_transaction(&tx).await?;
        tx.commit().await.map_err(backend_err)?;
        Ok(state)
    }

    /// Saves a full state snapshot via optimistic CAS without `FOR UPDATE`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Conflict`] on optimistic revision mismatch or a
    /// backend error on failure.
    pub async fn save_async(&self, state: &ControlState) -> Result<(), StoreError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let version = u32_to_i32(effective_version(state.version), "version")?;
        let new_revision = u64_to_i64(state.store_revision, "store_revision")?;
        let next_sequence = u64_to_i64(state.next_sequence, "next_sequence")?;
        let expected_revision =
            u64_to_i64(state.store_revision.saturating_sub(1), "expected_revision")?;

        let before = load_state_in_transaction(&tx).await?;
        cas_control_meta(
            &tx,
            version,
            expected_revision,
            new_revision,
            next_sequence,
            true,
        )
        .await?;

        let delta = compute_state_delta(&before, state);
        apply_state_delta(&tx, &delta).await?;
        sync_sequences(&tx, state).await?;
        tx.commit().await.map_err(backend_err)
    }

    /// Commits a delta transition from `before` to `after` via optimistic CAS.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Conflict`] on revision mismatch or a backend error.
    pub async fn commit_async(
        &self,
        before: &ControlState,
        after: &ControlState,
    ) -> Result<(), StoreError> {
        let delta = compute_state_delta(before, after);
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let version = u32_to_i32(effective_version(after.version), "version")?;
        let expected_revision = u64_to_i64(before.store_revision, "before.store_revision")?;
        let new_revision = u64_to_i64(after.store_revision, "after.store_revision")?;
        let next_sequence = u64_to_i64(after.next_sequence, "next_sequence")?;

        cas_control_meta(
            &tx,
            version,
            expected_revision,
            new_revision,
            next_sequence,
            false,
        )
        .await?;

        apply_state_delta(&tx, &delta).await?;
        sync_sequences(&tx, after).await?;
        tx.commit().await.map_err(backend_err)
    }

    /// Verifies database connectivity and schema readiness without scanning data.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL is unreachable.
    pub async fn check_ready_async(&self) -> Result<(), StoreError> {
        let client = self.get_client().await?;
        client.simple_query("SELECT 1").await.map_err(backend_err)?;
        Ok(())
    }

    /// Loads one sandbox by `(tenant_id, sandbox_id)` using the primary key.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot be queried.
    pub async fn get_sandbox_async(
        &self,
        key: &SandboxKey,
    ) -> Result<Option<PersistedSandbox>, StoreError> {
        let client = self.get_client().await?;
        let tenant = key.tenant.as_str();
        let sandbox = key.sandbox.as_str();
        let sql = format!(
            "SELECT {SELECT_SANDBOX_COLS} FROM mabox_sandboxes \
             WHERE tenant_id = $1 AND sandbox_id = $2"
        );
        let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
        let row = client
            .query_opt(&stmt, &[&tenant, &sandbox])
            .await
            .map_err(backend_err)?;
        row.as_ref().map(|row| decode_sandbox(row, 0)).transpose()
    }

    /// Loads active sandboxes whose hard lease deadline has elapsed using the
    /// partial `idx_mabox_sandboxes_lease_deadline` index.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot be queried.
    pub async fn expired_leases_due_async(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<PersistedSandbox>, StoreError> {
        let Ok(now_i64) = i64::try_from(now_unix_ms) else {
            return Ok(self
                .load_async()
                .await?
                .normalized()
                .sandboxes
                .into_iter()
                .filter(|sandbox| {
                    !matches!(
                        sandbox.observed,
                        SandboxStateWire::Stopped | SandboxStateWire::Failed
                    ) && sandbox.lease.is_hard_expired_at(now_unix_ms)
                })
                .collect());
        };
        let client = self.get_client().await?;
        let sql = format!(
            "SELECT {SELECT_SANDBOX_COLS} \
             FROM mabox_sandboxes \
             WHERE lease_hard_deadline_unix_ms IS NOT NULL \
               AND lease_hard_deadline_unix_ms <= $1 \
               AND desired <> 'Stopped' \
               AND observed NOT IN ('Stopped', 'Failed') \
             ORDER BY insert_order ASC"
        );
        let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
        let rows = client
            .query(&stmt, &[&now_i64])
            .await
            .map_err(backend_err)?;
        rows.iter().map(|row| decode_sandbox(row, 0)).collect()
    }

    /// Loads running sandboxes due for autopause using the partial index.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot be queried.
    pub async fn autopause_due_async(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<PersistedSandbox>, StoreError> {
        let Ok(now_i64) = i64::try_from(now_unix_ms) else {
            return Ok(self
                .load_async()
                .await?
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
                .collect());
        };
        let client = self.get_client().await?;
        let sql = format!(
            "SELECT {SELECT_SANDBOX_COLS} \
             FROM mabox_sandboxes \
             WHERE autopause_enabled = TRUE \
               AND desired = 'Running' \
               AND observed = 'Running' \
               AND autopause_due_at_unix_ms IS NOT NULL \
               AND autopause_due_at_unix_ms <= $1 \
               AND (lease_hard_deadline_unix_ms IS NULL OR lease_hard_deadline_unix_ms > $1) \
             ORDER BY insert_order ASC"
        );
        let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
        let rows = client
            .query(&stmt, &[&now_i64])
            .await
            .map_err(backend_err)?;
        rows.iter().map(|row| decode_sandbox(row, 0)).collect()
    }

    /// Loads all audit events in append order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot be queried.
    pub async fn audit_events_async(&self) -> Result<Vec<AuditEvent>, StoreError> {
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT event_id, at_unix_ms, tenant_id, sandbox_id, \
                        action, actor, operation_id, details \
                 FROM mabox_audit_events \
                 ORDER BY insert_order ASC",
            )
            .await
            .map_err(backend_err)?;
        let rows = client.query(&stmt, &[]).await.map_err(backend_err)?;
        rows.iter().map(decode_audit_event).collect()
    }

    /// Loads pending node lifecycle operations for one node.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot be queried.
    pub async fn pending_node_commands_async(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox)>, StoreError> {
        let client = self.get_client().await?;
        let node_id = node.0.as_str();
        let stmt = client
            .prepare_cached(
                "SELECT \
                     o.operation_id, o.kind, o.tenant_id, o.sandbox_id, o.phase, \
                     o.generation, o.fence_token, o.command, o.error, \
                     s.tenant_id, s.sandbox_id, s.spec, s.desired, s.observed, \
                     s.runtime_generation, s.fence_token, s.assigned_node, s.checkpoint, \
                     s.lease_expires_at_unix_ms, s.lease_hard_deadline_unix_ms, \
                     s.lease_renewal_window_ms, s.revision, s.policy, s.last_activity_unix_ms, \
                     s.pending_assignment \
                 FROM mabox_operations o \
                 INNER JOIN mabox_sandboxes s \
                     ON s.tenant_id = o.tenant_id AND s.sandbox_id = o.sandbox_id \
                 WHERE o.phase = 'Running' \
                   AND o.command IS NOT NULL \
                   AND s.assigned_node = $1 \
                   AND o.generation = s.runtime_generation \
                   AND o.fence_token = s.fence_token \
                 ORDER BY o.insert_order ASC",
            )
            .await
            .map_err(backend_err)?;
        let rows = client
            .query(&stmt, &[&node_id])
            .await
            .map_err(backend_err)?;
        rows.iter()
            .map(|row| {
                let operation = decode_operation(row, 0)?;
                let sandbox = decode_sandbox(row, OPERATION_COL_COUNT)?;
                Ok((operation, sandbox))
            })
            .collect()
    }

    /// Loads pending guest exec operations for one node.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot be queried.
    pub async fn pending_node_execs_async(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox, PersistedExecRequest)>, StoreError> {
        let client = self.get_client().await?;
        let node_id = node.0.as_str();
        let stmt = client
            .prepare_cached(
                "SELECT \
                     o.operation_id, o.kind, o.tenant_id, o.sandbox_id, o.phase, \
                     o.generation, o.fence_token, o.command, o.error, \
                     s.tenant_id, s.sandbox_id, s.spec, s.desired, s.observed, \
                     s.runtime_generation, s.fence_token, s.assigned_node, s.checkpoint, \
                     s.lease_expires_at_unix_ms, s.lease_hard_deadline_unix_ms, \
                     s.lease_renewal_window_ms, s.revision, s.policy, s.last_activity_unix_ms, \
                     s.pending_assignment, \
                     r.operation_id, r.tenant_id, r.sandbox_id, r.request \
                 FROM mabox_operations o \
                 INNER JOIN mabox_sandboxes s \
                     ON s.tenant_id = o.tenant_id AND s.sandbox_id = o.sandbox_id \
                 INNER JOIN mabox_exec_requests r \
                     ON r.operation_id = o.operation_id \
                 WHERE o.kind = 'Exec' \
                   AND o.phase = 'Running' \
                   AND s.assigned_node = $1 \
                   AND o.generation = s.runtime_generation \
                   AND o.fence_token = s.fence_token \
                 ORDER BY o.insert_order ASC",
            )
            .await
            .map_err(backend_err)?;
        let rows = client
            .query(&stmt, &[&node_id])
            .await
            .map_err(backend_err)?;
        rows.iter()
            .map(|row| {
                let operation = decode_operation(row, 0)?;
                let sandbox = decode_sandbox(row, OPERATION_COL_COUNT)?;
                let request = decode_exec_request(row, OPERATION_COL_COUNT + SANDBOX_COL_COUNT)?;
                Ok((operation, sandbox, request))
            })
            .collect()
    }

    /// Loads one durable operation and its optional exec result by id.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot be queried.
    pub async fn get_operation_async(
        &self,
        operation_id: &str,
    ) -> Result<Option<(PersistedOperation, Option<PersistedExecResult>)>, StoreError> {
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT \
                     o.operation_id, o.kind, o.tenant_id, o.sandbox_id, o.phase, \
                     o.generation, o.fence_token, o.command, o.error, \
                     r.operation_id, r.request_id, r.stdout, r.stderr, r.exit_code, r.error, r.attestation \
                 FROM mabox_operations o \
                 LEFT JOIN mabox_exec_results r \
                     ON r.operation_id = o.operation_id \
                 WHERE o.operation_id = $1",
            )
            .await
            .map_err(backend_err)?;
        let row = client
            .query_opt(&stmt, &[&operation_id])
            .await
            .map_err(backend_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let operation = decode_operation(&row, 0)?;
        let result_op_id: Option<String> = row.try_get(OPERATION_COL_COUNT).map_err(backend_err)?;
        let result = if result_op_id.is_some() {
            Some(decode_exec_result(&row, OPERATION_COL_COUNT)?)
        } else {
            None
        };
        Ok(Some((operation, result)))
    }

    /// Async lock-free `record_audit`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when persistence fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_audit_async(
        &self,
        tenant: &str,
        sandbox: &str,
        action: &str,
        actor: &str,
        at_unix_ms: u64,
        operation_id: Option<&str>,
        details: &Value,
    ) -> Result<AuditEvent, ControlError> {
        if let Some(sink) = self.external_audit_sink() {
            return sink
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
        let client = self.get_client().await?;
        normalized_ops::op_record_audit(
            &client,
            tenant,
            sandbox,
            action,
            actor,
            at_unix_ms,
            operation_id,
            details,
        )
        .await
    }

    /// Async lock-free `create_with_policy`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation, duplicate, idempotency conflict,
    /// or backend failure.
    pub async fn create_with_policy_async(
        &self,
        request: &CreateRequest,
        policy: &SandboxPolicy,
    ) -> Result<OperationRef, ControlError> {
        request
            .spec
            .validate()
            .map_err(|error| ControlError::InvalidSpec(error.to_string()))?;
        policy.validate()?;
        let normalized_policy;
        let policy = if policy.secrets.iter().any(|s| s.placeholder.is_empty()) {
            let mut copy = policy.clone();
            copy.ensure_secret_placeholders();
            normalized_policy = copy;
            &normalized_policy
        } else {
            policy
        };
        let client = self.get_client().await?;
        if let Some(net_id) = policy.network.private_network_id.as_deref() {
            let exists = client
                .query_opt(
                    "SELECT 1 FROM mabox_private_networks WHERE tenant_id = $1 AND network_id = $2",
                    &[&request.key.tenant, &net_id],
                )
                .await
                .map_err(backend_err)?;
            if exists.is_none() {
                return Err(ControlError::PrivateNetworkNotFound {
                    tenant: request.key.tenant.clone(),
                    network_id: net_id.to_owned(),
                });
            }
        }
        let ext = self.external_audit_sink();
        normalized_ops::op_create_with_policy(&client, request, policy, ext.as_deref()).await
    }

    /// Async lock-free `heartbeat`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on backend failure.
    pub async fn heartbeat_async(
        &self,
        node: &NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> Result<(), ControlError> {
        self.heartbeat_with_metrics_async(
            node,
            NodeHeartbeatMetrics {
                capacity_cpu,
                capacity_memory_mib,
                ..NodeHeartbeatMetrics::default()
            },
            now_unix_ms,
        )
        .await
    }

    /// Async lock-free `heartbeat` with physical baseline, RAM pressure, and Spot preemption flags.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on backend failure.
    pub async fn heartbeat_with_metrics_async(
        &self,
        node: &NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> Result<(), ControlError> {
        let client = self.get_client().await?;
        normalized_ops::op_heartbeat(&client, node, metrics, now_unix_ms).await
    }

    /// Async lock-free `exec`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation, revision conflict, or backend failure.
    pub async fn exec_async(
        &self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        request: &ExecRequest,
    ) -> Result<ExecOperationRef, ControlError> {
        if request.program.trim().is_empty() {
            return Err(ControlError::InvalidSpec(
                "exec program must not be empty".into(),
            ));
        }
        let client = self.get_client().await?;
        let ext = self.external_audit_sink();
        let exec_ref = normalized_ops::op_exec(
            &client,
            key,
            expected_revision,
            idempotency_key,
            request,
            ext.as_deref(),
        )
        .await?;
        if let Some(node) = &exec_ref.sandbox.assigned_node {
            emit_pg_notify_items_on_client(
                &client,
                PgNotifyChannel::Node,
                Some(self.replica_origin()),
                &[PgWakeItem::Node(node.0.clone())],
            )
            .await;
        }
        Ok(exec_ref)
    }

    /// Async lock-free `apply_node_exec_result`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on fence mismatch or backend failure.
    pub async fn apply_node_exec_result_async(
        &self,
        key: &SandboxKey,
        result: &NodeExecResult,
    ) -> Result<ExecRecord, ControlError> {
        let client = self.get_client().await?;
        let ext = self.external_audit_sink();
        let record =
            normalized_ops::op_apply_node_exec_result(&client, key, result, ext.as_deref()).await?;
        emit_pg_notify_items_on_client(
            &client,
            PgNotifyChannel::Operation,
            Some(self.replica_origin()),
            &[PgWakeItem::Operation(record.operation_id.clone())],
        )
        .await;
        Ok(record)
    }

    /// Async lock-free `reconcile_node_restart`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on backend failure.
    pub async fn reconcile_node_restart_async(&self, node: &NodeId) -> Result<u64, ControlError> {
        self.reconcile_node_restart_at_async(node, unix_now_ms())
            .await
    }

    /// Async lock-free `reconcile_node_restart` with an explicit audit timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on backend failure.
    pub async fn reconcile_node_restart_at_async(
        &self,
        node: &NodeId,
        at_unix_ms: u64,
    ) -> Result<u64, ControlError> {
        let client = self.get_client().await?;
        let ext = self.external_audit_sink();
        let failed =
            normalized_ops::op_reconcile_node_restart_at(&client, node, at_unix_ms, ext.as_deref())
                .await?;
        if failed > 0 {
            emit_pg_notify_items_on_client(
                &client,
                PgNotifyChannel::Operation,
                Some(self.replica_origin()),
                &[PgWakeItem::Wildcard],
            )
            .await;
        }
        Ok(failed)
    }

    /// Async lock-free Track A selective reattach reconciliation (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on backend failure.
    pub async fn reconcile_node_reattach_async(
        &self,
        node: &NodeId,
        reattached: &[crate::ReattachedSandbox],
        at_unix_ms: u64,
    ) -> Result<crate::ReattachReconciliationReport, ControlError> {
        let client = self.get_client().await?;
        let ext = self.external_audit_sink();
        let report = normalized_ops::op_reconcile_node_reattach_at(
            &client,
            node,
            reattached,
            at_unix_ms,
            ext.as_deref(),
        )
        .await?;
        if report.failed_closed_count > 0 {
            emit_pg_notify_items_on_client(
                &client,
                PgNotifyChannel::Operation,
                Some(self.replica_origin()),
                &[PgWakeItem::Wildcard],
            )
            .await;
        }
        Ok(report)
    }

    /// Async lock-free selective restart reconciliation preserving reattached sandboxes.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on backend failure.
    pub async fn reconcile_node_restart_preserving_async(
        &self,
        node: &NodeId,
        preserved_sandboxes: &HashSet<String>,
    ) -> Result<NodeRestartReconcileReport, ControlError> {
        self.reconcile_node_restart_preserving_at_async(node, preserved_sandboxes, unix_now_ms())
            .await
    }

    /// Async lock-free selective restart reconciliation with an explicit audit timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on backend failure.
    pub async fn reconcile_node_restart_preserving_at_async(
        &self,
        node: &NodeId,
        preserved_sandboxes: &HashSet<String>,
        at_unix_ms: u64,
    ) -> Result<NodeRestartReconcileReport, ControlError> {
        let client = self.get_client().await?;
        let ext = self.external_audit_sink();
        let report = normalized_ops::op_reconcile_node_restart_preserving_at(
            &client,
            node,
            preserved_sandboxes,
            at_unix_ms,
            ext.as_deref(),
        )
        .await?;
        if report.failed_sandboxes > 0 {
            emit_pg_notify_items_on_client(
                &client,
                PgNotifyChannel::Operation,
                Some(self.replica_origin()),
                &[PgWakeItem::Wildcard],
            )
            .await;
        }
        Ok(report)
    }

    /// Async paginated sandbox listing using keyset pagination directly in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid cursor or database failure.
    pub async fn list_sandboxes_page_async(
        &self,
        filter: &SandboxListFilter,
    ) -> Result<SandboxListPage, ControlError> {
        let cursor_pair = match filter.cursor.as_deref() {
            Some(raw) => {
                let (ct, cs) = decode_sandbox_cursor(raw).ok_or_else(|| {
                    ControlError::InvalidSpec(format!("invalid sandbox list cursor: {raw:?}"))
                })?;
                Some((ct.to_owned(), cs.to_owned()))
            }
            None => None,
        };
        let client = self.get_client().await?;
        let limit = filter.effective_limit();
        let fetch_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let statuses_param: Option<Vec<String>> = if filter.statuses.is_empty() {
            None
        } else {
            Some(
                filter
                    .statuses
                    .iter()
                    .map(|s| sandbox_state_to_str(*s).to_owned())
                    .collect(),
            )
        };
        let labels_param: Option<Value> = if filter.labels.is_empty() {
            None
        } else {
            Some(json!(filter.labels))
        };
        let cursor_tenant = cursor_pair.as_ref().map(|(t, _)| t.as_str());
        let cursor_sandbox = cursor_pair.as_ref().map(|(_, s)| s.as_str());

        let sql = format!(
            "SELECT {SELECT_SANDBOX_COLS} \
             FROM mabox_sandboxes \
             WHERE ($1::text IS NULL OR tenant_id = $1) \
               AND ($2::text[] IS NULL OR observed = ANY($2)) \
               AND ($3::text IS NULL OR assigned_node = $3) \
               AND ($4::jsonb IS NULL OR COALESCE(policy->'labels', '{{}}'::jsonb) @> $4) \
               AND ($5::text IS NULL OR (tenant_id, sandbox_id) > ($5, $6)) \
             ORDER BY tenant_id ASC, sandbox_id ASC \
             LIMIT $7"
        );
        let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
        let rows = client
            .query(
                &stmt,
                &[
                    &filter.tenant,
                    &statuses_param,
                    &filter.node_id,
                    &labels_param,
                    &cursor_tenant,
                    &cursor_sandbox,
                    &fetch_limit,
                ],
            )
            .await
            .map_err(backend_err)?;
        let mut sandboxes = Vec::with_capacity(rows.len().min(limit));
        let mut has_more = false;
        for row in rows {
            if sandboxes.len() == limit {
                has_more = true;
                break;
            }
            sandboxes.push(decode_sandbox(&row, 0)?);
        }
        let next_cursor = if has_more {
            sandboxes
                .last()
                .map(|sb| encode_sandbox_cursor(&sb.tenant, &sb.sandbox))
        } else {
            None
        };
        Ok(SandboxListPage {
            sandboxes,
            next_cursor,
        })
    }

    /// Async newest-first paginated operation listing directly in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid cursor or database failure.
    pub async fn list_operations_page_async(
        &self,
        filter: &OperationListFilter,
    ) -> Result<OperationListPage, ControlError> {
        let cursor_pair = match filter.cursor.as_deref() {
            Some(raw) => {
                let (ord, op_id) = decode_operation_cursor(raw).ok_or_else(|| {
                    ControlError::InvalidSpec(format!("invalid operation list cursor: {raw:?}"))
                })?;
                let ord_i64 = u64_to_i64(ord, "operation cursor order")?;
                Some((ord_i64, op_id.to_owned()))
            }
            None => None,
        };
        let client = self.get_client().await?;
        let limit = filter.effective_limit();
        let fetch_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let kind_param = filter.kind.map(operation_kind_to_str);
        let phase_param = filter.phase.map(operation_phase_to_str);
        let cursor_order = cursor_pair.as_ref().map(|(o, _)| *o);
        let cursor_id = cursor_pair.as_ref().map(|(_, id)| id.as_str());

        let sql = format!(
            "SELECT {SELECT_OPERATION_COLS}, insert_order \
             FROM mabox_operations \
             WHERE ($1::text IS NULL OR tenant_id = $1) \
               AND ($2::text IS NULL OR sandbox_id = $2) \
               AND ($3::text IS NULL OR kind = $3) \
               AND ($4::text IS NULL OR phase = $4) \
               AND ($5::bigint IS NULL OR (insert_order, operation_id) < ($5, $6)) \
             ORDER BY insert_order DESC, operation_id DESC \
             LIMIT $7"
        );
        let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
        let rows = client
            .query(
                &stmt,
                &[
                    &filter.tenant,
                    &filter.sandbox,
                    &kind_param,
                    &phase_param,
                    &cursor_order,
                    &cursor_id,
                    &fetch_limit,
                ],
            )
            .await
            .map_err(backend_err)?;
        let mut operations = Vec::with_capacity(rows.len().min(limit));
        let mut last_order: Option<u64> = None;
        let mut has_more = false;
        for row in rows {
            if operations.len() == limit {
                has_more = true;
                break;
            }
            let op = decode_operation(&row, 0)?;
            let order = i64_to_u64(
                row.try_get::<_, i64>(9).map_err(backend_err)?,
                "insert_order",
            )?;
            last_order = Some(order);
            operations.push(op);
        }
        let next_cursor = if has_more {
            match (last_order, operations.last()) {
                (Some(order), Some(op)) => Some(encode_operation_cursor(order, &op.id)),
                _ => None,
            }
        } else {
            None
        };
        Ok(OperationListPage {
            operations,
            next_cursor,
        })
    }

    /// Async lock-free `assign_node`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing node, revision conflict, or backend failure.
    pub async fn assign_node_async(
        &self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
    ) -> Result<NodeCommand, ControlError> {
        let client = self.get_client().await?;
        let ext = self.external_audit_sink();
        let cmd = normalized_ops::op_assign_node(
            &client,
            key,
            node,
            expected_revision,
            idempotency_key,
            false,
            ext.as_deref(),
        )
        .await?;
        emit_pg_notify_items_on_client(
            &client,
            PgNotifyChannel::Node,
            Some(self.replica_origin()),
            &[PgWakeItem::Node(node.0.clone())],
        )
        .await;
        Ok(cmd)
    }

    /// Async lock-free `restore`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when checkpoint is missing or assignment fails.
    pub async fn restore_async(
        &self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
    ) -> Result<NodeCommand, ControlError> {
        self.restore_checkpoint_async(key, node, expected_revision, idempotency_key, None)
            .await
    }

    /// Async lock-free `restore_checkpoint` targeting either latest (`None`) or
    /// a specific historical `checkpoint_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when checkpoint is missing/deleting or assignment fails.
    pub async fn restore_checkpoint_async(
        &self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        checkpoint_id: Option<&str>,
    ) -> Result<NodeCommand, ControlError> {
        self.restore_checkpoint_with_options_async(
            key,
            node,
            expected_revision,
            idempotency_key,
            checkpoint_id,
            &crate::RestoreOptions::default(),
        )
        .await
    }

    /// Async lock-free `restore_checkpoint` with optional [`crate::RestoreOptions`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when checkpoint is missing/deleting, resize
    /// violates strict memory restore, or assignment fails.
    pub async fn restore_checkpoint_with_options_async(
        &self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        checkpoint_id: Option<&str>,
        options: &crate::RestoreOptions,
    ) -> Result<NodeCommand, ControlError> {
        if let Some(cp_id) = checkpoint_id {
            validate_checkpoint_id(cp_id)?;
        }
        let client = self.get_client().await?;
        let idem_stmt = client
            .prepare_cached(
                "SELECT 1 FROM mabox_idempotency_keys WHERE tenant_id = $1 AND idempotency_key = $2",
            )
            .await
            .map_err(backend_err)?;
        let is_replay = client
            .query_opt(&idem_stmt, &[&key.tenant, &idempotency_key.0])
            .await
            .map_err(backend_err)?
            .is_some();
        let (override_cp, override_spec, override_policy) = if is_replay {
            (None, None, None)
        } else {
            let sb = self
                .get_sandbox_async(key)
                .await?
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            let resolved = normalized_ops::resolve_pg_checkpoint(
                &client,
                key,
                sb.checkpoint.as_ref(),
                checkpoint_id,
            )
            .await?;
            let snapshot_kind = normalized_ops::resolve_pg_checkpoint_snapshot_kind(
                &client,
                &key.tenant,
                &resolved,
            )
            .await?;
            let (next_spec, next_policy) = if options.is_empty() && !snapshot_kind.is_disk_only() {
                (None, None)
            } else {
                let mut spec = sb.spec.clone();
                let mut policy = sb.policy.clone();
                options.validate_and_apply_for_snapshot_kind(
                    &mut spec,
                    &mut policy,
                    snapshot_kind,
                )?;
                (Some(spec), Some(policy))
            };
            (checkpoint_id.map(|_| resolved), next_spec, next_policy)
        };
        let ext = self.external_audit_sink();
        let cmd = normalized_ops::op_assign_node_with_checkpoint_and_overrides(
            &client,
            key,
            node,
            expected_revision,
            idempotency_key,
            true,
            override_cp.as_ref(),
            override_spec.as_ref(),
            override_policy.as_ref(),
            ext.as_deref(),
        )
        .await?;
        emit_pg_notify_items_on_client(
            &client,
            PgNotifyChannel::Node,
            Some(self.replica_origin()),
            &[PgWakeItem::Node(node.0.clone())],
        )
        .await;
        Ok(cmd)
    }

    /// Async lock-free `apply_node_event`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on stale fence or backend failure.
    pub async fn apply_node_event_async(
        &self,
        key: &SandboxKey,
        event: &NodeEvent,
    ) -> Result<SandboxRecord, ControlError> {
        self.apply_node_event_at_async(key, event, unix_now_ms())
            .await
    }

    /// Async lock-free `apply_node_event` with an explicit audit timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on stale fence or backend failure.
    pub async fn apply_node_event_at_async(
        &self,
        key: &SandboxKey,
        event: &NodeEvent,
        at_unix_ms: u64,
    ) -> Result<SandboxRecord, ControlError> {
        let client = self.get_client().await?;
        let ext = self.external_audit_sink();
        let sb =
            normalized_ops::op_apply_node_event_at(&client, key, event, at_unix_ms, ext.as_deref())
                .await?;
        emit_pg_notify_items_on_client(
            &client,
            PgNotifyChannel::Operation,
            Some(self.replica_origin()),
            &[PgWakeItem::Operation(event.operation_id.clone())],
        )
        .await;
        if event.error.is_none()
            && let Some(cp) = &event.checkpoint
        {
            emit_pg_notify_items_on_client(
                &client,
                PgNotifyChannel::Checkpoint,
                Some(self.replica_origin()),
                &[PgWakeItem::Checkpoint {
                    tenant: key.tenant.clone(),
                    sandbox: cp.source_sandbox.clone(),
                    checkpoint_id: cp.checkpoint_id.clone(),
                }],
            )
            .await;
        }
        Ok(sb)
    }

    /// Async lock-free `execute_defrag_step`: advances pending fenced defragmentation
    /// restores and initiates pauses for newly planned low-utilization node migrations.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when metadata cannot be read or committed.
    #[allow(clippy::too_many_lines)]
    pub async fn execute_defrag_step_async(
        &self,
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

        if !dry_run {
            let state = self.load_async().await?;
            for pending in state.pending_defrag_restores()? {
                if restored_operations.len() >= config.max_migrations {
                    break;
                }
                match self
                    .restore_async(
                        &pending.key,
                        &pending.target_node,
                        pending.expected_revision,
                        &pending.idempotency_key,
                    )
                    .await
                {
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

        let plan_state = self.load_async().await?;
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
                    mabox_core::SandboxId::new(plan.sandbox.clone())
                        .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
                )?;
                let idem = IdempotencyKey::new(format!(
                    "defrag-pause-{}-g{}-r{}",
                    plan.sandbox, plan.current_generation, plan.current_revision
                ))?;
                let checkpoint_id =
                    format!("defrag-g{}-{}", plan.current_generation, plan.target_node);
                match self
                    .request_node_command_async(
                        &key,
                        plan.current_revision,
                        &idem,
                        OperationKind::Snapshot,
                        DesiredState::Paused,
                        &NodeCommandKind::Snapshot {
                            checkpoint_id: checkpoint_id.clone(),
                        },
                    )
                    .await
                {
                    Ok(op) => {
                        let op_id = op.operation_id.clone();
                        if !op.replayed {
                            self.record_audit_async(
                                &plan.tenant,
                                &plan.sandbox,
                                DEFRAG_MIGRATION_PLANNED_ACTION,
                                "control-plane",
                                audit_at,
                                Some(op_id.as_str()),
                                &json!({
                                    "source_node": plan.source_node,
                                    "target_node": plan.target_node,
                                    "source_generation": plan.current_generation,
                                    "fence_token": plan.current_fence_token,
                                    "checkpoint_id": checkpoint_id,
                                    "transport": plan.transport.as_str(),
                                    "eager_handoff": false,
                                }),
                            )
                            .await?;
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

        let drained_nodes = self.load_async().await?.drained_node_ids();
        Ok(DefragExecutionReport {
            planned,
            paused_operations,
            restored_operations,
            drained_nodes,
        })
    }

    /// Async lock-free two-phase smooth rebalance evacuation step.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when metadata cannot be read or committed.
    #[allow(clippy::too_many_lines)]
    pub async fn execute_rebalance_step_async(
        &self,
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
            let state = self.load_async().await?;
            for pending in state.pending_defrag_restores()? {
                if restored_operations.len() >= config.max_migrations {
                    break;
                }
                match self
                    .restore_async(
                        &pending.key,
                        &pending.target_node,
                        pending.expected_revision,
                        &pending.idempotency_key,
                    )
                    .await
                {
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

        let plan_state = self.load_async().await?;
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
                    mabox_core::SandboxId::new(plan.sandbox.clone())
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
                match self
                    .request_node_command_async(
                        &key,
                        plan.current_revision,
                        &idem,
                        OperationKind::Snapshot,
                        DesiredState::Paused,
                        &NodeCommandKind::Snapshot {
                            checkpoint_id: checkpoint_id.clone(),
                        },
                    )
                    .await
                {
                    Ok(op) => {
                        let op_id = op.operation_id.clone();
                        if !op.replayed {
                            let audit_action = match entry.action {
                                RebalanceAction::Migrate => DEFRAG_MIGRATION_PLANNED_ACTION,
                                RebalanceAction::ParkInObjectStore => PREEMPTION_PARKED_ACTION,
                            };
                            self.record_audit_async(
                                &plan.tenant,
                                &plan.sandbox,
                                audit_action,
                                "control-plane",
                                audit_at,
                                Some(op_id.as_str()),
                                &json!({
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
                                        crate::RebalanceReason::Draining
                                            | crate::RebalanceReason::Preempting
                                    ),
                                }),
                            )
                            .await?;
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

        let final_caps = self.load_async().await?.node_capacities();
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
            .filter(|node| node.lifecycle_state == crate::NodeLifecycleState::Draining)
            .map(|node| node.id.clone())
            .collect();
        draining_nodes.sort();
        let mut drained_nodes: Vec<String> = final_caps
            .iter()
            .filter(|node| node.lifecycle_state == crate::NodeLifecycleState::Drained)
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

    /// Transitions a worker node's native release/maintenance lifecycle state (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NodeNotFound`] if the node does not exist.
    pub async fn set_node_lifecycle_state_async(
        &self,
        node: &NodeId,
        requested_state: crate::NodeLifecycleState,
        reason: Option<String>,
        deadline_unix_ms: Option<u64>,
        now_unix_ms: u64,
    ) -> Result<crate::NodeCapacityView, ControlError> {
        let client = self.get_client().await?;
        let active_on_node: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM mabox_sandboxes \
                 WHERE assigned_node = $1 \
                   AND (observed IN ('Creating', 'Running', 'Stopping', 'Dormant') \
                        OR (observed = 'Paused' AND checkpoint IS NULL))",
                &[&node.0],
            )
            .await
            .map_err(backend_err)?
            .try_get(0)
            .map_err(backend_err)?;
        let effective_state =
            if requested_state == crate::NodeLifecycleState::Draining && active_on_node == 0 {
                crate::NodeLifecycleState::Drained
            } else {
                requested_state
            };
        let state_str = effective_state.as_str();
        let deadline_i64 = deadline_unix_ms
            .map(|v| u64_to_i64(v, "node.drain_deadline_unix_ms"))
            .transpose()?;
        let clear_drain = effective_state == crate::NodeLifecycleState::Active;
        let rows_updated = client
            .execute(
                "UPDATE mabox_nodes SET \
                     lifecycle_state = $2, \
                     drain_reason = CASE WHEN $5 THEN NULL ELSE COALESCE($3, drain_reason) END, \
                     drain_deadline_unix_ms = CASE WHEN $5 THEN NULL ELSE COALESCE($4, drain_deadline_unix_ms) END \
                 WHERE node_id = $1",
                &[&node.0, &state_str, &reason, &deadline_i64, &clear_drain],
            )
            .await
            .map_err(backend_err)?;
        if rows_updated == 0 {
            return Err(ControlError::NodeNotFound(node.clone()));
        }
        let action = format!("node.{state_str}");
        let details = json!({
            "node_id": node.as_str(),
            "lifecycle_state": state_str,
            "reason": reason,
            "drain_deadline_unix_ms": deadline_unix_ms,
            "active_sandboxes": active_on_node,
        });
        let _ = self
            .record_audit_async(
                "_system",
                node.as_str(),
                &action,
                "control-plane",
                now_unix_ms,
                None,
                &details,
            )
            .await?;
        self.load_async()
            .await?
            .node_capacities()
            .into_iter()
            .find(|v| v.id == node.0)
            .ok_or_else(|| ControlError::NodeNotFound(node.clone()))
    }

    /// Commits a fenced emergency preemption checkpoint in PostgreSQL (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NotFound`] or [`ControlError::StaleFence`] on mismatch.
    #[allow(clippy::too_many_lines)]
    pub async fn apply_emergency_checkpoint_async(
        &self,
        report: &crate::EmergencyCheckpointReport,
    ) -> Result<SandboxRecord, ControlError> {
        let key = SandboxKey::new(
            report.tenant.clone(),
            mabox_core::SandboxId::new(report.sandbox.clone())
                .map_err(|e| ControlError::InvalidIdentity(e.to_string()))?,
        )?;
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let current = tx
            .query_opt(
                &format!(
                    "SELECT {SELECT_SANDBOX_COLS} FROM mabox_sandboxes \
                     WHERE tenant_id = $1 AND sandbox_id = $2 FOR UPDATE"
                ),
                &[&key.tenant, &key.sandbox.as_str()],
            )
            .await
            .map_err(backend_err)?
            .map(|row| decode_sandbox(&row, 0))
            .transpose()?
            .ok_or_else(|| ControlError::NotFound(key.clone()))?;
        let _next_fence = match mabox_core::fsm::sandbox::validate_emergency_checkpoint(
            current.observed.into(),
            current.assigned_node.as_deref(),
            &report.node_id,
            mabox_core::fsm::FenceStamp::new(current.runtime_generation, current.fence_token),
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
                    current.observed
                )));
            }
        };
        let mut policy = current.policy.clone();
        if let Some(compat) = report.compat_class_id.as_deref().filter(|s| !s.is_empty()) {
            policy.required_compat_class = Some(compat.to_owned());
        }
        let next_rev = u64_to_i64(current.revision.saturating_add(1), "sandbox.revision")?;
        let cur_gen = u64_to_i64(report.generation, "sandbox.runtime_generation")?;
        let cur_fence = u64_to_i64(report.fence_token, "sandbox.fence_token")?;
        let activity = u64_to_i64(report.at_unix_ms, "sandbox.last_activity_unix_ms")?;
        let cp_json = Json(&report.checkpoint);
        let policy_json = Json(&policy);
        let updated_row = tx
            .query_opt(
                &format!(
                    "UPDATE mabox_sandboxes SET \
                         desired = 'Paused', observed = 'Paused', checkpoint = $5, \
                         assigned_node = NULL, pending_assignment = FALSE, \
                         autopause_due_at_unix_ms = NULL, \
                         fence_token = fence_token + 1, \
                         policy = $6, revision = $7, last_activity_unix_ms = $8 \
                     WHERE tenant_id = $1 AND sandbox_id = $2 \
                       AND runtime_generation = $3 AND fence_token = $4 \
                     RETURNING {SELECT_SANDBOX_COLS}"
                ),
                &[
                    &key.tenant,
                    &key.sandbox.as_str(),
                    &cur_gen,
                    &cur_fence,
                    &cp_json,
                    &policy_json,
                    &next_rev,
                    &activity,
                ],
            )
            .await
            .map_err(backend_err)?
            .ok_or(ControlError::StaleFence {
                expected_generation: current.runtime_generation,
                expected_fence: current.fence_token,
            })?;
        let persisted = decode_sandbox(&updated_row, 0)?;
        let _ = tx
            .execute(
                "UPDATE mabox_operations \
                 SET phase = 'Failed', error = 'sandbox preempted via emergency checkpoint' \
                 WHERE tenant_id = $1 AND sandbox_id = $2 AND phase IN ('Pending', 'Running')",
                &[&key.tenant, &key.sandbox.as_str()],
            )
            .await
            .map_err(backend_err)?;
        let durable_unix_ms = (!report.local_only_peer_handoff).then_some(report.at_unix_ms);
        let derived_gpu_compat = if persisted.policy.gpu_count > 0 {
            tx.query_opt(
                "SELECT capabilities, gpu_vram_mib, cuda_driver_version, gpu_arch, cuda_checkpoint_available \
                 FROM mabox_nodes WHERE node_id = $1",
                &[&report.node_id],
            )
            .await
            .map_err(backend_err)?
            .and_then(|nr| {
                let caps = nr
                    .try_get::<_, Json<Vec<crate::RuntimeCapability>>>(0)
                    .ok()?
                    .0;
                let vram = u32::try_from(nr.try_get::<_, i32>(1).ok()?.max(0)).unwrap_or(0);
                let drv: Option<String> = nr.try_get(2).ok()?;
                let arch: Option<String> = nr.try_get(3).ok()?;
                let cc_avail: bool = nr.try_get(4).ok()?;
                if !cc_avail
                    || !crate::normalize_runtime_capabilities(caps)
                        .contains(&crate::RuntimeCapability::GpuMemoryCheckpoint)
                {
                    return None;
                }
                mabox_core::fsm::node::GpuCheckpointCompatSpec::from_raw(
                    drv.as_deref()?,
                    arch.as_deref()?,
                    vram,
                    persisted.policy.gpu_count,
                )
            })
        } else {
            None
        };
        let cp_rec = CheckpointRecord {
            tenant: key.tenant.clone(),
            sandbox: report.checkpoint.source_sandbox.clone(),
            checkpoint_id: report.checkpoint.checkpoint_id.clone(),
            status: CheckpointStatus::Active,
            pool: persisted.pool_id().to_owned(),
            node_id: Some(report.node_id.clone()),
            storage_bytes: None,
            compat_class_id: report
                .compat_class_id
                .clone()
                .or_else(|| persisted.policy.required_compat_class.clone()),
            gpu_compat: derived_gpu_compat,
            created_unix_ms: report.at_unix_ms,
            deleted_unix_ms: None,
            error: None,
            remote_state: if report.local_only_peer_handoff {
                crate::CheckpointRemoteState::LocalOnly {
                    owner_node_id: report.node_id.clone(),
                }
            } else {
                crate::CheckpointRemoteState::Durable
            },
            durable_unix_ms,
            snapshot_kind: CheckpointKind::FullMemoryAndDisk,
            metadata: BTreeMap::new(),
            attestation: None,
        };
        let cp_payload = Json(&cp_rec);
        let _ = tx
            .execute(
                "INSERT INTO mabox_checkpoints \
                 (tenant_id, sandbox_id, checkpoint_id, status, pool, created_unix_ms, payload) \
                 VALUES ($1, $2, $3, 'active', $4, $5, $6) \
                 ON CONFLICT (tenant_id, sandbox_id, checkpoint_id) DO UPDATE SET \
                     status = 'active', pool = EXCLUDED.pool, payload = EXCLUDED.payload",
                &[
                    &cp_rec.tenant,
                    &cp_rec.sandbox,
                    &cp_rec.checkpoint_id,
                    &cp_rec.pool,
                    &activity,
                    &cp_payload,
                ],
            )
            .await
            .map_err(backend_err)?;
        emit_pg_notify_items_in_tx(
            &tx,
            PgNotifyChannel::Operation,
            Some(self.replica_origin()),
            &[PgWakeItem::Wildcard],
        )
        .await;
        emit_pg_notify_items_in_tx(
            &tx,
            PgNotifyChannel::Checkpoint,
            Some(self.replica_origin()),
            &[PgWakeItem::Checkpoint {
                tenant: cp_rec.tenant.clone(),
                sandbox: cp_rec.sandbox.clone(),
                checkpoint_id: cp_rec.checkpoint_id.clone(),
            }],
        )
        .await;
        tx.commit().await.map_err(backend_err)?;
        let details = json!({
            "node_id": report.node_id,
            "generation": report.generation,
            "fence_token": report.fence_token,
            "checkpoint_id": report.checkpoint.checkpoint_id,
            "compat_class_id": report.compat_class_id,
        });
        let _ = self
            .record_audit_async(
                &key.tenant,
                key.sandbox.as_str(),
                "sandbox.emergency_checkpoint",
                &report.node_id,
                report.at_unix_ms,
                None,
                &details,
            )
            .await?;
        persisted.to_public()
    }

    /// Registers an immutable release manifest in PostgreSQL (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid manifest, conflicting duplicate, or DB error.
    pub async fn register_release_async(
        &self,
        manifest: &crate::ReleaseManifest,
    ) -> Result<crate::ReleaseManifest, ControlError> {
        manifest.validate()?;
        let client = self.get_client().await?;
        if let Some(row) = client
            .query_opt(
                "SELECT payload FROM mabox_releases WHERE release_id = $1",
                &[&manifest.release_id],
            )
            .await
            .map_err(backend_err)?
        {
            let existing: Json<crate::ReleaseManifest> = row.try_get(0).map_err(backend_err)?;
            if &existing.0 == manifest {
                return Ok(existing.0);
            }
            return Err(ControlError::InvalidSpec(format!(
                "release_id {:?} already registered with a different immutable manifest",
                manifest.release_id
            )));
        }
        let created_i64 = u64_to_i64(manifest.created_unix_ms, "release.created_unix_ms")?;
        let payload = Json(manifest);
        let _ = client
            .execute(
                "INSERT INTO mabox_releases (release_id, created_unix_ms, payload) VALUES ($1, $2, $3)",
                &[&manifest.release_id, &created_i64, &payload],
            )
            .await
            .map_err(backend_err)?;
        let details = json!({
            "release_id": manifest.release_id,
            "git_sha": manifest.git_sha,
            "compat_class_id": manifest.runtime_compat.compat_class_id,
        });
        let _ = self
            .record_audit_async(
                "_system",
                &manifest.release_id,
                "release.registered",
                "control-plane",
                manifest.created_unix_ms,
                None,
                &details,
            )
            .await?;
        Ok(manifest.clone())
    }

    /// Looks up one registered release manifest in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn get_release_async(
        &self,
        release_id: &str,
    ) -> Result<Option<crate::ReleaseManifest>, ControlError> {
        let client = self.get_client().await?;
        let row = client
            .query_opt(
                "SELECT payload FROM mabox_releases WHERE release_id = $1",
                &[&release_id],
            )
            .await
            .map_err(backend_err)?;
        match row {
            Some(r) => {
                let payload: Json<crate::ReleaseManifest> = r.try_get(0).map_err(backend_err)?;
                Ok(Some(payload.0))
            }
            None => Ok(None),
        }
    }

    /// Lists all registered release manifests in PostgreSQL newest first.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn list_releases_async(&self) -> Result<Vec<crate::ReleaseManifest>, ControlError> {
        let client = self.get_client().await?;
        let rows = client
            .query(
                "SELECT payload FROM mabox_releases ORDER BY created_unix_ms DESC, release_id ASC",
                &[],
            )
            .await
            .map_err(backend_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: Json<crate::ReleaseManifest> = row.try_get(0).map_err(backend_err)?;
            out.push(payload.0);
        }
        Ok(out)
    }

    /// Creates a new native rollout record in PostgreSQL (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing release, active pool rollout, or DB error.
    #[allow(clippy::too_many_lines)]
    pub async fn create_rollout_async(
        &self,
        rollout: &crate::RolloutRecord,
    ) -> Result<crate::RolloutRecord, ControlError> {
        let mut client = self.get_client().await?;
        let norm_pool = crate::normalize_pool_id(&rollout.pool);
        let tx = client.transaction().await.map_err(backend_err)?;
        let _ = tx
            .execute(
                "SELECT pg_advisory_xact_lock(hashtextextended('mabox_rollout:' || $1, 0))",
                &[&norm_pool],
            )
            .await
            .map_err(backend_err)?;
        let has_rel = tx
            .query_opt(
                "SELECT 1 FROM mabox_releases WHERE release_id = $1",
                &[&rollout.target_release_id],
            )
            .await
            .map_err(backend_err)?
            .is_some();
        if !has_rel {
            return Err(ControlError::InvalidSpec(format!(
                "target release {:?} is not registered",
                rollout.target_release_id
            )));
        }
        let has_dup_id = tx
            .query_opt(
                "SELECT 1 FROM mabox_rollouts WHERE rollout_id = $1",
                &[&rollout.rollout_id],
            )
            .await
            .map_err(backend_err)?
            .is_some();
        if has_dup_id {
            return Err(ControlError::InvalidSpec(format!(
                "rollout_id {:?} already exists",
                rollout.rollout_id
            )));
        }
        let has_active = tx
            .query_opt(
                "SELECT rollout_id FROM mabox_rollouts \
                 WHERE pool = $1 AND status NOT IN ('succeeded', 'rolled_back', 'failed') LIMIT 1",
                &[&norm_pool],
            )
            .await
            .map_err(backend_err)?
            .is_some();
        if has_active {
            return Err(ControlError::InvalidSpec(format!(
                "pool {norm_pool:?} already has an active non-terminal rollout"
            )));
        }
        let updated_i64 = u64_to_i64(rollout.updated_unix_ms, "rollout.updated_unix_ms")?;
        let status_str = rollout.status.as_str();
        let payload = Json(rollout);
        let _ = tx
            .execute(
                "INSERT INTO mabox_rollouts \
                 (rollout_id, pool, status, from_release_id, target_release_id, updated_unix_ms, payload) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
                &[
                    &rollout.rollout_id,
                    &norm_pool,
                    &status_str,
                    &rollout.from_release_id,
                    &rollout.target_release_id,
                    &updated_i64,
                    &payload,
                ],
            )
            .await
            .map_err(backend_err)?;
        tx.commit().await.map_err(backend_err)?;
        let details = json!({
            "rollout_id": rollout.rollout_id,
            "pool": norm_pool,
            "from_release_id": rollout.from_release_id,
            "target_release_id": rollout.target_release_id,
            "effective_strategy": rollout.effective_strategy.as_str(),
        });
        let _ = self
            .record_audit_async(
                "_system",
                &rollout.rollout_id,
                "rollout.created",
                "control-plane",
                rollout.created_unix_ms,
                None,
                &details,
            )
            .await?;
        Ok(rollout.clone())
    }

    /// Looks up one rollout record by `rollout_id` in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn get_rollout_async(
        &self,
        rollout_id: &str,
    ) -> Result<Option<crate::RolloutRecord>, ControlError> {
        let client = self.get_client().await?;
        let row = client
            .query_opt(
                "SELECT payload FROM mabox_rollouts WHERE rollout_id = $1",
                &[&rollout_id],
            )
            .await
            .map_err(backend_err)?;
        match row {
            Some(r) => {
                let payload: Json<crate::RolloutRecord> = r.try_get(0).map_err(backend_err)?;
                Ok(Some(payload.0))
            }
            None => Ok(None),
        }
    }

    /// Lists rollout records in PostgreSQL, optionally filtered by `pool`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn list_rollouts_async(
        &self,
        pool: Option<&str>,
    ) -> Result<Vec<crate::RolloutRecord>, ControlError> {
        let client = self.get_client().await?;
        let rows = if let Some(p) = pool {
            let norm = crate::normalize_pool_id(p);
            client
                .query(
                    "SELECT payload FROM mabox_rollouts WHERE pool = $1 ORDER BY updated_unix_ms DESC, rollout_id ASC",
                    &[&norm],
                )
                .await
                .map_err(backend_err)?
        } else {
            client
                .query(
                    "SELECT payload FROM mabox_rollouts ORDER BY updated_unix_ms DESC, rollout_id ASC",
                    &[],
                )
                .await
                .map_err(backend_err)?
        };
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: Json<crate::RolloutRecord> = row.try_get(0).map_err(backend_err)?;
            out.push(payload.0);
        }
        Ok(out)
    }

    /// Updates an existing rollout record in PostgreSQL and records an audit event.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when missing or on DB error.
    pub async fn update_rollout_async(
        &self,
        rollout: &crate::RolloutRecord,
    ) -> Result<crate::RolloutRecord, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let updated_i64 = u64_to_i64(rollout.updated_unix_ms, "rollout.updated_unix_ms")?;
        let status_str = rollout.status.as_str();
        let payload = Json(rollout);
        let Some(existing_row) = tx
            .query_opt(
                "SELECT status FROM mabox_rollouts WHERE rollout_id = $1 FOR UPDATE",
                &[&rollout.rollout_id],
            )
            .await
            .map_err(backend_err)?
        else {
            return Err(ControlError::InvalidSpec(format!(
                "rollout {:?} not found",
                rollout.rollout_id
            )));
        };
        let existing_status: String = existing_row.try_get(0).map_err(backend_err)?;
        if matches!(
            existing_status.as_str(),
            "succeeded" | "rolled_back" | "failed"
        ) && existing_status != status_str
        {
            return Err(ControlError::InvalidSpec(format!(
                "cannot transition terminal rollout {:?} from {existing_status} to {status_str}",
                rollout.rollout_id
            )));
        }
        let _ = tx
            .execute(
                "UPDATE mabox_rollouts SET status = $2, updated_unix_ms = $3, payload = $4 \
                 WHERE rollout_id = $1",
                &[&rollout.rollout_id, &status_str, &updated_i64, &payload],
            )
            .await
            .map_err(backend_err)?;
        tx.commit().await.map_err(backend_err)?;
        let action = if rollout.status == crate::RolloutStatus::RolledBack {
            "rollout.rolled_back"
        } else if rollout.status == crate::RolloutStatus::Succeeded {
            "rollout.succeeded"
        } else {
            "rollout.updated"
        };
        let details = json!({
            "rollout_id": rollout.rollout_id,
            "pool": rollout.pool,
            "phase": rollout.phase.as_str(),
            "status": rollout.status.as_str(),
            "current_wave_index": rollout.current_wave_index,
            "rollback_reason": rollout.rollback_reason,
        });
        let _ = self
            .record_audit_async(
                "_system",
                &rollout.rollout_id,
                action,
                "control-plane",
                rollout.updated_unix_ms,
                None,
                &details,
            )
            .await?;
        Ok(rollout.clone())
    }

    /// Creates (or idempotently replays) a tenant-scoped artifact exchange in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation failure, idempotency conflict, or DB error.
    pub async fn create_exchange_async(
        &self,
        request: &crate::CreateExchangeRequest,
    ) -> Result<crate::ExchangeRecord, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let existing = tx
            .query_opt(
                "SELECT payload FROM mabox_exchanges WHERE tenant_id = $1 AND exchange_id = $2 FOR UPDATE",
                &[&request.tenant, &request.exchange_id],
            )
            .await
            .map_err(backend_err)?
            .map(|row| -> Result<crate::ExchangeRecord, StoreError> {
                let payload: Json<crate::ExchangeRecord> = row.try_get(0).map_err(backend_err)?;
                Ok(payload.0)
            })
            .transpose()?;
        let (record, created_new) = crate::apply_create_exchange(existing.as_ref(), request)?;
        if created_new {
            let expires_i64 = record
                .expires_at_unix_ms
                .map(|v| u64_to_i64(v, "exchange.expires_at_unix_ms"))
                .transpose()?;
            let updated_i64 = u64_to_i64(record.updated_at_unix_ms, "exchange.updated_at_unix_ms")?;
            let durability = record.durability.as_str();
            let payload = Json(&record);
            let _ = tx
                .execute(
                    "INSERT INTO mabox_exchanges \
                     (tenant_id, exchange_id, pool, durability, expires_at_unix_ms, updated_unix_ms, payload) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7) \
                     ON CONFLICT (tenant_id, exchange_id) DO UPDATE SET \
                       pool = EXCLUDED.pool, \
                       durability = EXCLUDED.durability, \
                       expires_at_unix_ms = EXCLUDED.expires_at_unix_ms, \
                       updated_unix_ms = EXCLUDED.updated_unix_ms, \
                       payload = EXCLUDED.payload",
                    &[
                        &record.tenant,
                        &record.exchange_id,
                        &record.pool,
                        &durability,
                        &expires_i64,
                        &updated_i64,
                        &payload,
                    ],
                )
                .await
                .map_err(backend_err)?;
        }
        tx.commit().await.map_err(backend_err)?;
        Ok(record)
    }

    /// Looks up one exchange record by `(tenant, exchange_id)` in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn get_exchange_async(
        &self,
        tenant: &str,
        exchange_id: &str,
    ) -> Result<Option<crate::ExchangeRecord>, ControlError> {
        let client = self.get_client().await?;
        let row = client
            .query_opt(
                "SELECT payload FROM mabox_exchanges WHERE tenant_id = $1 AND exchange_id = $2",
                &[&tenant, &exchange_id],
            )
            .await
            .map_err(backend_err)?;
        match row {
            Some(r) => {
                let payload: Json<crate::ExchangeRecord> = r.try_get(0).map_err(backend_err)?;
                Ok(Some(payload.0))
            }
            None => Ok(None),
        }
    }

    /// Lists exchange records in PostgreSQL, optionally filtered by `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn list_exchanges_async(
        &self,
        tenant: Option<&str>,
    ) -> Result<Vec<crate::ExchangeRecord>, ControlError> {
        let client = self.get_client().await?;
        let rows = if let Some(t) = tenant {
            client
                .query(
                    "SELECT payload FROM mabox_exchanges WHERE tenant_id = $1 \
                     ORDER BY updated_unix_ms DESC, exchange_id ASC",
                    &[&t],
                )
                .await
                .map_err(backend_err)?
        } else {
            client
                .query(
                    "SELECT payload FROM mabox_exchanges \
                     ORDER BY updated_unix_ms DESC, exchange_id ASC",
                    &[],
                )
                .await
                .map_err(backend_err)?
        };
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: Json<crate::ExchangeRecord> = row.try_get(0).map_err(backend_err)?;
            out.push(payload.0);
        }
        Ok(out)
    }

    /// Registers one sealed CAS Pack Blob on an exchange in PostgreSQL with
    /// transactional row-level locking, idempotency, and monotonic fencing.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing/expired exchange, stale fence, conflict, or DB error.
    pub async fn seal_exchange_pack_async(
        &self,
        request: &crate::SealPackRequest,
    ) -> Result<crate::ExchangeRecord, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let Some(row) = tx
            .query_opt(
                "SELECT payload FROM mabox_exchanges WHERE tenant_id = $1 AND exchange_id = $2 FOR UPDATE",
                &[&request.tenant, &request.exchange_id],
            )
            .await
            .map_err(backend_err)?
        else {
            return Err(ControlError::ExchangeNotFound {
                tenant: request.tenant.clone(),
                exchange_id: request.exchange_id.clone(),
            });
        };
        let existing: Json<crate::ExchangeRecord> = row.try_get(0).map_err(backend_err)?;
        let (updated, mutated) = crate::apply_seal_pack(&existing.0, request)?;
        if mutated {
            let updated_i64 =
                u64_to_i64(updated.updated_at_unix_ms, "exchange.updated_at_unix_ms")?;
            let payload = Json(&updated);
            let _ = tx
                .execute(
                    "UPDATE mabox_exchanges SET updated_unix_ms = $3, payload = $4 \
                     WHERE tenant_id = $1 AND exchange_id = $2",
                    &[
                        &updated.tenant,
                        &updated.exchange_id,
                        &updated_i64,
                        &payload,
                    ],
                )
                .await
                .map_err(backend_err)?;
        }
        tx.commit().await.map_err(backend_err)?;
        Ok(updated)
    }

    /// Commits a fenced exchange barrier in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing/expired exchange, stale fence, conflict, or DB error.
    pub async fn commit_exchange_barrier_async(
        &self,
        request: &crate::CommitBarrierRequest,
    ) -> Result<crate::ExchangeRecord, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let Some(row) = tx
            .query_opt(
                "SELECT payload FROM mabox_exchanges WHERE tenant_id = $1 AND exchange_id = $2 FOR UPDATE",
                &[&request.tenant, &request.exchange_id],
            )
            .await
            .map_err(backend_err)?
        else {
            return Err(ControlError::ExchangeNotFound {
                tenant: request.tenant.clone(),
                exchange_id: request.exchange_id.clone(),
            });
        };
        let existing: Json<crate::ExchangeRecord> = row.try_get(0).map_err(backend_err)?;
        let (updated, mutated) = crate::apply_commit_barrier(&existing.0, request)?;
        if mutated {
            let updated_i64 =
                u64_to_i64(updated.updated_at_unix_ms, "exchange.updated_at_unix_ms")?;
            let payload = Json(&updated);
            let _ = tx
                .execute(
                    "UPDATE mabox_exchanges SET updated_unix_ms = $3, payload = $4 \
                     WHERE tenant_id = $1 AND exchange_id = $2",
                    &[
                        &updated.tenant,
                        &updated.exchange_id,
                        &updated_i64,
                        &payload,
                    ],
                )
                .await
                .map_err(backend_err)?;
        }
        tx.commit().await.map_err(backend_err)?;
        Ok(updated)
    }

    /// Queries filtered exchange ranges in PostgreSQL, annotating each pack with
    /// live `peer_hints` from `mabox_nodes`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NotFound`] when missing or expired, or DB error.
    pub async fn list_exchange_ranges_async(
        &self,
        query: &crate::ExchangeRangeQuery,
    ) -> Result<crate::ExchangeRangesResponse, ControlError> {
        let client = self.get_client().await?;
        let Some(row) = client
            .query_opt(
                "SELECT payload FROM mabox_exchanges WHERE tenant_id = $1 AND exchange_id = $2",
                &[&query.tenant, &query.exchange_id],
            )
            .await
            .map_err(backend_err)?
        else {
            return Err(ControlError::ExchangeNotFound {
                tenant: query.tenant.clone(),
                exchange_id: query.exchange_id.clone(),
            });
        };
        let exchange: Json<crate::ExchangeRecord> = row.try_get(0).map_err(backend_err)?;
        let node_rows = client
            .query(
                "SELECT node_id, last_heartbeat_unix_ms, capacity_cpu, capacity_memory_mib, \
                        physical_cpu, physical_memory_mib, host_memory_used_pct, host_cpu_used_pct, \
                        preempting, pool, active_ingress_sandboxes, cached_artifacts, release_id, \
                        agent_version, supported_compat_classes, lifecycle_state, drain_reason, \
                        drain_deadline_unix_ms, reattach_capable, peer_advertise_addr, isolation_classes, capabilities, \
                        capacity_cpu_millicores, capacity_gpus, gpu_model, gpu_vram_mib, \
                        cuda_driver_version, gpu_arch, cuda_checkpoint_available, trusted_tenant_scope, availability_zone, node_role, host_zram, mesh_advertise_addr, attestation_public_key, surplus_telemetry \
                 FROM mabox_nodes ORDER BY insert_order ASC",
                &[],
            )
            .await
            .map_err(backend_err)?;
        let mut nodes = Vec::with_capacity(node_rows.len());
        for nr in &node_rows {
            nodes.push(decode_node(nr)?);
        }
        crate::build_exchange_ranges_response(&exchange.0, &nodes, query)
    }

    /// Returns healthy same-pool, same-AZ Tier-2 `CacheOnly` nodes from
    /// PostgreSQL for worker heartbeat discovery (Issue #85 Phase 2).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on DB query failure.
    pub async fn list_healthy_cache_nodes_async(
        &self,
        pool: &str,
        requester_az: Option<&str>,
        exclude_node_id: Option<&str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Result<Vec<crate::CacheNodeInfo>, StoreError> {
        let client = self.get_client().await?;
        let target_pool = crate::normalize_pool_id(pool);
        let rows = client
            .query(
                "SELECT node_id, last_heartbeat_unix_ms, capacity_cpu, capacity_memory_mib, \
                        physical_cpu, physical_memory_mib, host_memory_used_pct, host_cpu_used_pct, \
                        preempting, pool, active_ingress_sandboxes, cached_artifacts, release_id, \
                        agent_version, supported_compat_classes, lifecycle_state, drain_reason, \
                        drain_deadline_unix_ms, reattach_capable, peer_advertise_addr, isolation_classes, capabilities, \
                        capacity_cpu_millicores, capacity_gpus, gpu_model, gpu_vram_mib, \
                        cuda_driver_version, gpu_arch, cuda_checkpoint_available, trusted_tenant_scope, availability_zone, node_role, host_zram, mesh_advertise_addr, attestation_public_key, surplus_telemetry \
                 FROM mabox_nodes \
                 WHERE pool = $1 AND node_role = 'cache_only' \
                 ORDER BY node_id ASC",
                &[&target_pool],
            )
            .await
            .map_err(backend_err)?;
        let mut nodes = Vec::with_capacity(rows.len());
        for row in &rows {
            nodes.push(decode_node(row)?);
        }
        Ok(crate::collect_healthy_cache_nodes(
            &nodes,
            target_pool,
            requester_az,
            exclude_node_id,
            now_unix_ms,
            max_heartbeat_age_ms,
        ))
    }

    /// Narrow 1-table SQL projection returning all registered nodes in insertion order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on DB query failure.
    pub async fn list_nodes_async(&self) -> Result<Vec<PersistedNode>, StoreError> {
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT node_id, last_heartbeat_unix_ms, capacity_cpu, capacity_memory_mib, \
                        physical_cpu, physical_memory_mib, host_memory_used_pct, host_cpu_used_pct, \
                        preempting, pool, active_ingress_sandboxes, cached_artifacts, release_id, \
                        agent_version, supported_compat_classes, lifecycle_state, drain_reason, \
                        drain_deadline_unix_ms, reattach_capable, peer_advertise_addr, isolation_classes, capabilities, \
                        capacity_cpu_millicores, capacity_gpus, gpu_model, gpu_vram_mib, \
                        cuda_driver_version, gpu_arch, cuda_checkpoint_available, trusted_tenant_scope, availability_zone, node_role, host_zram, mesh_advertise_addr, attestation_public_key, surplus_telemetry \
                 FROM mabox_nodes ORDER BY insert_order ASC",
            )
            .await
            .map_err(backend_err)?;
        let rows = client.query(&stmt, &[]).await.map_err(backend_err)?;
        let mut nodes = Vec::with_capacity(rows.len());
        for row in &rows {
            nodes.push(decode_node(row)?);
        }
        Ok(nodes)
    }

    /// Narrow O(1) primary-key lookup of a single registered node by `node_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on DB query failure.
    pub async fn get_node_async(&self, node_id: &str) -> Result<Option<PersistedNode>, StoreError> {
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT node_id, last_heartbeat_unix_ms, capacity_cpu, capacity_memory_mib, \
                        physical_cpu, physical_memory_mib, host_memory_used_pct, host_cpu_used_pct, \
                        preempting, pool, active_ingress_sandboxes, cached_artifacts, release_id, \
                        agent_version, supported_compat_classes, lifecycle_state, drain_reason, \
                        drain_deadline_unix_ms, reattach_capable, peer_advertise_addr, isolation_classes, capabilities, \
                        capacity_cpu_millicores, capacity_gpus, gpu_model, gpu_vram_mib, \
                        cuda_driver_version, gpu_arch, cuda_checkpoint_available, trusted_tenant_scope, availability_zone, node_role, host_zram, mesh_advertise_addr, attestation_public_key, surplus_telemetry \
                 FROM mabox_nodes WHERE node_id = $1",
            )
            .await
            .map_err(backend_err)?;
        let Some(row) = client
            .query_opt(&stmt, &[&node_id])
            .await
            .map_err(backend_err)?
        else {
            return Ok(None);
        };
        Ok(Some(decode_node(&row)?))
    }

    /// Narrow 2-table SQL projection computing [`crate::NodeCapacityView`]
    /// without scanning operations, audit events, idempotency, checkpoints,
    /// templates, or terminal sandboxes.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on DB query failure.
    #[allow(clippy::too_many_lines)]
    pub async fn node_capacities_async(&self) -> Result<Vec<crate::NodeCapacityView>, StoreError> {
        let client = self.get_client().await?;
        let nodes_stmt = client
            .prepare_cached(
                "SELECT node_id, last_heartbeat_unix_ms, capacity_cpu, capacity_memory_mib, \
                        physical_cpu, physical_memory_mib, host_memory_used_pct, host_cpu_used_pct, \
                        preempting, pool, active_ingress_sandboxes, cached_artifacts, release_id, \
                        agent_version, supported_compat_classes, lifecycle_state, drain_reason, \
                        drain_deadline_unix_ms, reattach_capable, peer_advertise_addr, isolation_classes, capabilities, \
                        capacity_cpu_millicores, capacity_gpus, gpu_model, gpu_vram_mib, \
                        cuda_driver_version, gpu_arch, cuda_checkpoint_available, trusted_tenant_scope, availability_zone, node_role, host_zram, mesh_advertise_addr, attestation_public_key, surplus_telemetry \
                 FROM mabox_nodes ORDER BY insert_order ASC",
            )
            .await
            .map_err(backend_err)?;
        let node_rows = client.query(&nodes_stmt, &[]).await.map_err(backend_err)?;
        let mut nodes = Vec::with_capacity(node_rows.len());
        for row in &node_rows {
            nodes.push(decode_node(row)?);
        }

        let sb_stmt = client
            .prepare_cached(
                "SELECT assigned_node, observed, spec, policy, (checkpoint IS NOT NULL) \
                 FROM mabox_sandboxes \
                 WHERE assigned_node IS NOT NULL \
                   AND observed NOT IN ('Stopped', 'Failed')",
            )
            .await
            .map_err(backend_err)?;
        let sb_rows = client.query(&sb_stmt, &[]).await.map_err(backend_err)?;
        let node_vram_by_id: std::collections::HashMap<String, u32> = nodes
            .iter()
            .map(|node| (node.id.clone(), node.gpu_vram_mib))
            .collect();
        let mut usage: std::collections::HashMap<String, crate::NodeResourceUsage> =
            std::collections::HashMap::new();
        for row in &sb_rows {
            let node_id: String = row.try_get(0).map_err(backend_err)?;
            let observed_str: String = row.try_get(1).map_err(backend_err)?;
            let observed = str_to_sandbox_state(&observed_str)?;
            let spec: Json<PersistedSpec> = row.try_get(2).map_err(backend_err)?;
            let policy: Json<SandboxPolicy> = row.try_get(3).map_err(backend_err)?;
            let has_checkpoint: bool = row.try_get(4).map_err(backend_err)?;
            let active_resources = matches!(
                observed,
                SandboxStateWire::Creating | SandboxStateWire::Running | SandboxStateWire::Stopping
            );
            let blocks_drain = mabox_core::fsm::rollout::is_sandbox_blocking_node_delete(
                observed.into(),
                has_checkpoint,
            );
            if !active_resources && !blocks_drain {
                continue;
            }
            let per_gpu_vram = node_vram_by_id.get(&node_id).copied().unwrap_or(0);
            let entry = usage.entry(node_id).or_default();
            if active_resources {
                entry.record_active_sandbox(
                    spec.0.vcpu_count,
                    spec.0.memory_mib,
                    &policy.0,
                    per_gpu_vram,
                );
            }
            if blocks_drain {
                entry.drain_blocking_sandboxes = entry.drain_blocking_sandboxes.saturating_add(1);
            }
        }
        Ok(nodes
            .iter()
            .map(|node| {
                let node_usage = usage.get(&node.id).copied().unwrap_or_default();
                crate::build_node_capacity_view(node, node_usage)
            })
            .collect())
    }

    /// Narrow 1-query SQL sum of non-`Stopped` allocated disk MiB for `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on DB query failure.
    pub async fn tenant_allocated_disk_mib_async(&self, tenant: &str) -> Result<u64, StoreError> {
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT COALESCE(SUM(COALESCE((policy->>'disk_size_mib')::bigint, 0)), 0)::bigint \
                 FROM mabox_sandboxes \
                 WHERE tenant_id = $1 AND observed <> 'Stopped'",
            )
            .await
            .map_err(backend_err)?;
        let total: i64 = client
            .query_one(&stmt, &[&tenant])
            .await
            .map_err(backend_err)?
            .try_get(0)
            .map_err(backend_err)?;
        Ok(u64::try_from(total.max(0)).unwrap_or(0))
    }

    /// Narrow 1-query SQL projection returning active anti-affinity peers in
    /// `(tenant, anti_affinity_key)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on DB query failure.
    pub async fn active_anti_affinity_peers_async(
        &self,
        tenant: &str,
        anti_affinity_key: &str,
        exclude_sandbox: Option<&str>,
    ) -> Result<Vec<mabox_core::fsm::postgres_ha::PlacedPeer>, StoreError> {
        let normalized_key = anti_affinity_key.trim();
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT s.sandbox_id, s.assigned_node, s.policy, n.availability_zone \
                 FROM mabox_sandboxes s \
                 LEFT JOIN mabox_nodes n ON n.node_id = s.assigned_node \
                 WHERE s.tenant_id = $1 \
                   AND s.assigned_node IS NOT NULL \
                   AND s.observed IN ('Creating', 'Running', 'Stopping', 'Dormant') \
                   AND s.policy ? 'anti_affinity'",
            )
            .await
            .map_err(backend_err)?;
        let rows = client.query(&stmt, &[&tenant]).await.map_err(backend_err)?;
        let mut peers = Vec::new();
        for row in &rows {
            let sandbox_id: String = row.try_get(0).map_err(backend_err)?;
            if exclude_sandbox == Some(sandbox_id.as_str()) {
                continue;
            }
            let node_id: String = row.try_get(1).map_err(backend_err)?;
            let policy: Json<SandboxPolicy> = row.try_get(2).map_err(backend_err)?;
            let Some(peer_key) = policy
                .0
                .anti_affinity
                .as_ref()
                .map(mabox_core::AntiAffinityPolicy::normalized_key)
            else {
                continue;
            };
            if peer_key != normalized_key {
                continue;
            }
            let az: Option<String> = row.try_get(3).map_err(backend_err)?;
            peers.push(mabox_core::fsm::postgres_ha::PlacedPeer {
                node_id,
                availability_zone: az,
            });
        }
        Ok(peers)
    }

    /// Drops an exchange by `(tenant, exchange_id)` in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn drop_exchange_async(
        &self,
        tenant: &str,
        exchange_id: &str,
    ) -> Result<Option<crate::ExchangeRecord>, ControlError> {
        let client = self.get_client().await?;
        let row = client
            .query_opt(
                "DELETE FROM mabox_exchanges WHERE tenant_id = $1 AND exchange_id = $2 RETURNING payload",
                &[&tenant, &exchange_id],
            )
            .await
            .map_err(backend_err)?;
        match row {
            Some(r) => {
                let payload: Json<crate::ExchangeRecord> = r.try_get(0).map_err(backend_err)?;
                Ok(Some(payload.0))
            }
            None => Ok(None),
        }
    }

    /// Creates (or idempotently replays) a tenant-scoped `PrivateNetwork` in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation failure, overlapping CIDR, conflict, or DB error.
    pub async fn create_private_network_async(
        &self,
        request: &crate::CreatePrivateNetworkRequest,
    ) -> Result<crate::PrivateNetworkRecord, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let rows = tx
            .query(
                "SELECT payload FROM mabox_private_networks ORDER BY updated_unix_ms DESC, network_id ASC FOR UPDATE",
                &[],
            )
            .await
            .map_err(backend_err)?;
        let mut existing_all = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: Json<crate::PrivateNetworkRecord> = row.try_get(0).map_err(backend_err)?;
            existing_all.push(payload.0);
        }
        let (record, created_new) = crate::apply_create_private_network(&existing_all, request)?;
        if created_new {
            let updated_i64 = u64_to_i64(record.updated_at_unix_ms, "network.updated_at_unix_ms")?;
            let payload = Json(&record);
            let _ = tx
                .execute(
                    "INSERT INTO mabox_private_networks \
                     (tenant_id, network_id, environment, updated_unix_ms, payload) \
                     VALUES ($1, $2, $3, $4, $5) \
                     ON CONFLICT (tenant_id, network_id) DO UPDATE SET \
                       environment = EXCLUDED.environment, \
                       updated_unix_ms = EXCLUDED.updated_unix_ms, \
                       payload = EXCLUDED.payload",
                    &[
                        &record.tenant,
                        &record.network_id,
                        &record.environment,
                        &updated_i64,
                        &payload,
                    ],
                )
                .await
                .map_err(backend_err)?;
        }
        tx.commit().await.map_err(backend_err)?;
        Ok(record)
    }

    /// Looks up one `PrivateNetwork` by `(tenant, network_id)` in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn get_private_network_async(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Result<Option<crate::PrivateNetworkRecord>, ControlError> {
        let client = self.get_client().await?;
        let row = client
            .query_opt(
                "SELECT payload FROM mabox_private_networks WHERE tenant_id = $1 AND network_id = $2",
                &[&tenant, &network_id],
            )
            .await
            .map_err(backend_err)?;
        match row {
            Some(r) => {
                let payload: Json<crate::PrivateNetworkRecord> =
                    r.try_get(0).map_err(backend_err)?;
                Ok(Some(payload.0))
            }
            None => Ok(None),
        }
    }

    /// Lists `PrivateNetwork`s in PostgreSQL, optionally filtered by `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn list_private_networks_async(
        &self,
        tenant: Option<&str>,
    ) -> Result<Vec<crate::PrivateNetworkRecord>, ControlError> {
        let client = self.get_client().await?;
        let rows = if let Some(t) = tenant {
            client
                .query(
                    "SELECT payload FROM mabox_private_networks WHERE tenant_id = $1 \
                     ORDER BY updated_unix_ms DESC, network_id ASC",
                    &[&t],
                )
                .await
                .map_err(backend_err)?
        } else {
            client
                .query(
                    "SELECT payload FROM mabox_private_networks \
                     ORDER BY updated_unix_ms DESC, network_id ASC",
                    &[],
                )
                .await
                .map_err(backend_err)?
        };
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let payload: Json<crate::PrivateNetworkRecord> = r.try_get(0).map_err(backend_err)?;
            out.push(payload.0);
        }
        Ok(out)
    }

    /// Deletes a tenant-scoped `PrivateNetwork` in PostgreSQL if no active sandboxes remain attached.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when attached sandboxes remain, or DB error.
    pub async fn delete_private_network_async(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Result<Option<crate::PrivateNetworkRecord>, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let Some(existing) = tx
            .query_opt(
                "SELECT payload FROM mabox_private_networks WHERE tenant_id = $1 AND network_id = $2 FOR UPDATE",
                &[&tenant, &network_id],
            )
            .await
            .map_err(backend_err)?
        else {
            tx.commit().await.map_err(backend_err)?;
            return Ok(None);
        };
        let record: Json<crate::PrivateNetworkRecord> = existing.try_get(0).map_err(backend_err)?;
        let sb_sql =
            format!("SELECT {SELECT_SANDBOX_COLS} FROM mabox_sandboxes WHERE tenant_id = $1");
        let sb_rows = tx.query(&sb_sql, &[&tenant]).await.map_err(backend_err)?;
        let mut sandboxes = Vec::with_capacity(sb_rows.len());
        for row in &sb_rows {
            sandboxes.push(decode_sandbox(row, 0)?);
        }
        crate::ensure_private_network_deletable(tenant, network_id, &sandboxes, &[])?;
        let _ = tx
            .execute(
                "DELETE FROM mabox_private_networks WHERE tenant_id = $1 AND network_id = $2",
                &[&tenant, &network_id],
            )
            .await
            .map_err(backend_err)?;
        tx.commit().await.map_err(backend_err)?;
        Ok(Some(record.0))
    }

    /// Creates (or idempotently returns) a tenant-scoped persistent volume in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid spec, conflict, or DB error.
    pub async fn create_volume_async(
        &self,
        request: &crate::CreateVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let existing_row = tx
            .query_opt(
                "SELECT payload FROM mabox_volumes WHERE tenant_id = $1 AND volume_id = $2 FOR UPDATE",
                &[&request.tenant, &request.volume_id],
            )
            .await
            .map_err(backend_err)?;
        let existing = match existing_row {
            Some(row) => {
                let payload: Json<crate::VolumeRecord> = row.try_get(0).map_err(backend_err)?;
                Some(payload.0)
            }
            None => None,
        };
        let (record, created_new) = crate::apply_create_volume(existing.as_ref(), request)?;
        if created_new {
            let driver = match record.driver {
                crate::VolumeDriverKind::BlockUblk => "block_ublk",
                crate::VolumeDriverKind::SharedPosix => "shared_posix",
            };
            let status = match record.status {
                crate::VolumePhase::Available => "available",
                crate::VolumePhase::Attached => "attached",
                crate::VolumePhase::Deleted => "deleted",
            };
            let epoch_i64 = u64_to_i64(record.epoch, "volume.epoch")?;
            let updated_i64 = u64_to_i64(record.updated_unix_ms, "volume.updated_unix_ms")?;
            let payload = Json(&record);
            let _ = tx
                .execute(
                    "INSERT INTO mabox_volumes \
                     (tenant_id, volume_id, driver, status, epoch, updated_unix_ms, payload) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7) \
                     ON CONFLICT (tenant_id, volume_id) DO UPDATE SET \
                       driver = EXCLUDED.driver, \
                       status = EXCLUDED.status, \
                       epoch = EXCLUDED.epoch, \
                       updated_unix_ms = EXCLUDED.updated_unix_ms, \
                       payload = EXCLUDED.payload",
                    &[
                        &record.tenant,
                        &record.volume_id,
                        &driver,
                        &status,
                        &epoch_i64,
                        &updated_i64,
                        &payload,
                    ],
                )
                .await
                .map_err(backend_err)?;
        }
        tx.commit().await.map_err(backend_err)?;
        Ok(record)
    }

    /// Looks up one persistent volume by `(tenant, volume_id)` in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn get_volume_async(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<Option<crate::VolumeRecord>, ControlError> {
        let client = self.get_client().await?;
        let row = client
            .query_opt(
                "SELECT payload FROM mabox_volumes WHERE tenant_id = $1 AND volume_id = $2",
                &[&tenant, &volume_id],
            )
            .await
            .map_err(backend_err)?;
        match row {
            Some(r) => {
                let payload: Json<crate::VolumeRecord> = r.try_get(0).map_err(backend_err)?;
                Ok(Some(payload.0))
            }
            None => Ok(None),
        }
    }

    /// Lists persistent volumes in PostgreSQL, optionally filtered by `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn list_volumes_async(
        &self,
        tenant: Option<&str>,
    ) -> Result<Vec<crate::VolumeRecord>, ControlError> {
        let client = self.get_client().await?;
        let rows = if let Some(t) = tenant {
            client
                .query(
                    "SELECT payload FROM mabox_volumes WHERE tenant_id = $1 \
                     ORDER BY updated_unix_ms DESC, volume_id ASC",
                    &[&t],
                )
                .await
                .map_err(backend_err)?
        } else {
            client
                .query(
                    "SELECT payload FROM mabox_volumes \
                     ORDER BY updated_unix_ms DESC, volume_id ASC",
                    &[],
                )
                .await
                .map_err(backend_err)?
        };
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let payload: Json<crate::VolumeRecord> = r.try_get(0).map_err(backend_err)?;
            out.push(payload.0);
        }
        Ok(out)
    }

    /// Deletes a tenant-scoped persistent volume in PostgreSQL when unattached.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::VolumeConflict`] when attached, or DB error.
    pub async fn delete_volume_async(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<Option<crate::VolumeRecord>, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let Some(existing) = tx
            .query_opt(
                "SELECT payload FROM mabox_volumes WHERE tenant_id = $1 AND volume_id = $2 FOR UPDATE",
                &[&tenant, &volume_id],
            )
            .await
            .map_err(backend_err)?
        else {
            tx.commit().await.map_err(backend_err)?;
            return Ok(None);
        };
        let record: Json<crate::VolumeRecord> = existing.try_get(0).map_err(backend_err)?;
        crate::ensure_volume_deletable(&record.0, tenant)?;
        let _ = tx
            .execute(
                "DELETE FROM mabox_volumes WHERE tenant_id = $1 AND volume_id = $2",
                &[&tenant, &volume_id],
            )
            .await
            .map_err(backend_err)?;
        if record.0.driver == crate::VolumeDriverKind::BlockUblk
            && let Some(owner_node) = &record.0.owner_node
        {
            emit_pg_notify_items_in_tx(
                &tx,
                PgNotifyChannel::Node,
                Some(self.replica_origin()),
                &[PgWakeItem::VolumeDelete {
                    node_id: owner_node.clone(),
                    tenant: record.0.tenant.clone(),
                    volume_id: record.0.volume_id.clone(),
                }],
            )
            .await;
        }
        tx.commit().await.map_err(backend_err)?;
        Ok(Some(record.0))
    }

    /// Attaches a sandbox to a persistent volume in PostgreSQL with row-level `FOR UPDATE` locking.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::VolumeNotFound`], [`ControlError::VolumeConflict`], or DB error.
    pub async fn attach_volume_async(
        &self,
        request: &crate::AttachVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let Some(existing) = tx
            .query_opt(
                "SELECT payload FROM mabox_volumes WHERE tenant_id = $1 AND volume_id = $2 FOR UPDATE",
                &[&request.tenant, &request.volume_id],
            )
            .await
            .map_err(backend_err)?
        else {
            tx.rollback().await.ok();
            return Err(ControlError::VolumeNotFound {
                tenant: request.tenant.clone(),
                volume_id: request.volume_id.clone(),
            });
        };
        let mut record: crate::VolumeRecord = existing
            .try_get::<_, Json<crate::VolumeRecord>>(0)
            .map_err(backend_err)?
            .0;
        let _ = crate::apply_attach_volume(&mut record, request)?;
        let status = match record.status {
            crate::VolumePhase::Available => "available",
            crate::VolumePhase::Attached => "attached",
            crate::VolumePhase::Deleted => "deleted",
        };
        let epoch_i64 = u64_to_i64(record.epoch, "volume.epoch")?;
        let updated_i64 = u64_to_i64(record.updated_unix_ms, "volume.updated_unix_ms")?;
        let payload = Json(&record);
        let _ = tx
            .execute(
                "UPDATE mabox_volumes SET status = $3, epoch = $4, updated_unix_ms = $5, payload = $6 \
                 WHERE tenant_id = $1 AND volume_id = $2",
                &[
                    &record.tenant,
                    &record.volume_id,
                    &status,
                    &epoch_i64,
                    &updated_i64,
                    &payload,
                ],
            )
            .await
            .map_err(backend_err)?;
        tx.commit().await.map_err(backend_err)?;
        Ok(record)
    }

    /// Detaches a sandbox from a persistent volume in PostgreSQL, advancing `epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::VolumeNotFound`], [`ControlError::VolumeConflict`], or DB error.
    pub async fn detach_volume_async(
        &self,
        request: &crate::DetachVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let Some(existing) = tx
            .query_opt(
                "SELECT payload FROM mabox_volumes WHERE tenant_id = $1 AND volume_id = $2 FOR UPDATE",
                &[&request.tenant, &request.volume_id],
            )
            .await
            .map_err(backend_err)?
        else {
            tx.rollback().await.ok();
            return Err(ControlError::VolumeNotFound {
                tenant: request.tenant.clone(),
                volume_id: request.volume_id.clone(),
            });
        };
        let mut record: crate::VolumeRecord = existing
            .try_get::<_, Json<crate::VolumeRecord>>(0)
            .map_err(backend_err)?
            .0;
        crate::apply_detach_volume(&mut record, request)?;
        let status = match record.status {
            crate::VolumePhase::Available => "available",
            crate::VolumePhase::Attached => "attached",
            crate::VolumePhase::Deleted => "deleted",
        };
        let epoch_i64 = u64_to_i64(record.epoch, "volume.epoch")?;
        let updated_i64 = u64_to_i64(record.updated_unix_ms, "volume.updated_unix_ms")?;
        let payload = Json(&record);
        let _ = tx
            .execute(
                "UPDATE mabox_volumes SET status = $3, epoch = $4, updated_unix_ms = $5, payload = $6 \
                 WHERE tenant_id = $1 AND volume_id = $2",
                &[
                    &record.tenant,
                    &record.volume_id,
                    &status,
                    &epoch_i64,
                    &updated_i64,
                    &payload,
                ],
            )
            .await
            .map_err(backend_err)?;
        tx.commit().await.map_err(backend_err)?;
        Ok(record)
    }

    /// Fences the previous owner host of a co-located `SharedPosix` workspace in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing volume, guard rejection, or DB error.
    // Live PostgreSQL transactional SQL wrapper; pure fencing transitions are verified in `volumes::apply_fence_volume`.
    #[cfg_attr(mutants, mutants::skip)]
    pub async fn fence_volume_async(
        &self,
        request: &crate::FenceVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let Some(existing) = tx
            .query_opt(
                "SELECT payload FROM mabox_volumes WHERE tenant_id = $1 AND volume_id = $2 FOR UPDATE",
                &[&request.tenant, &request.volume_id],
            )
            .await
            .map_err(backend_err)?
        else {
            tx.rollback().await.ok();
            return Err(ControlError::VolumeNotFound {
                tenant: request.tenant.clone(),
                volume_id: request.volume_id.clone(),
            });
        };
        let mut record: crate::VolumeRecord = existing
            .try_get::<_, Json<crate::VolumeRecord>>(0)
            .map_err(backend_err)?
            .0;
        crate::apply_fence_volume(&mut record, request)?;
        let status = match record.status {
            crate::VolumePhase::Available => "available",
            crate::VolumePhase::Attached => "attached",
            crate::VolumePhase::Deleted => "deleted",
        };
        let epoch_i64 = u64_to_i64(record.epoch, "volume.epoch")?;
        let updated_i64 = u64_to_i64(record.updated_unix_ms, "volume.updated_unix_ms")?;
        let payload = Json(&record);
        let _ = tx
            .execute(
                "UPDATE mabox_volumes SET status = $3, epoch = $4, updated_unix_ms = $5, payload = $6 \
                 WHERE tenant_id = $1 AND volume_id = $2",
                &[
                    &record.tenant,
                    &record.volume_id,
                    &status,
                    &epoch_i64,
                    &updated_i64,
                    &payload,
                ],
            )
            .await
            .map_err(backend_err)?;
        tx.commit().await.map_err(backend_err)?;
        Ok(record)
    }

    /// Creates a live `#88` `CoW` branch from an existing co-located `SharedPosix`
    /// workspace in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing source, conflict, or DB error.
    // Live PostgreSQL transactional SQL wrapper; pure fork transitions are verified in `volumes::apply_fork_volume`.
    #[cfg_attr(mutants, mutants::skip)]
    pub async fn fork_volume_async(
        &self,
        request: &crate::ForkVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let Some(src_row) = tx
            .query_opt(
                "SELECT payload FROM mabox_volumes WHERE tenant_id = $1 AND volume_id = $2 FOR SHARE",
                &[&request.tenant, &request.source_volume_id],
            )
            .await
            .map_err(backend_err)?
        else {
            tx.rollback().await.ok();
            return Err(ControlError::VolumeNotFound {
                tenant: request.tenant.clone(),
                volume_id: request.source_volume_id.clone(),
            });
        };
        let source: crate::VolumeRecord = src_row
            .try_get::<_, Json<crate::VolumeRecord>>(0)
            .map_err(backend_err)?
            .0;
        let existing_target = match tx
            .query_opt(
                "SELECT payload FROM mabox_volumes WHERE tenant_id = $1 AND volume_id = $2 FOR UPDATE",
                &[&request.tenant, &request.target_volume_id],
            )
            .await
            .map_err(backend_err)?
        {
            Some(row) => Some(
                row.try_get::<_, Json<crate::VolumeRecord>>(0)
                    .map_err(backend_err)?
                    .0,
            ),
            None => None,
        };
        let (record, created_new) =
            crate::apply_fork_volume(&source, existing_target.as_ref(), request)?;
        if created_new {
            let driver = match record.driver {
                crate::VolumeDriverKind::BlockUblk => "block_ublk",
                crate::VolumeDriverKind::SharedPosix => "shared_posix",
            };
            let status = match record.status {
                crate::VolumePhase::Available => "available",
                crate::VolumePhase::Attached => "attached",
                crate::VolumePhase::Deleted => "deleted",
            };
            let epoch_i64 = u64_to_i64(record.epoch, "volume.epoch")?;
            let updated_i64 = u64_to_i64(record.updated_unix_ms, "volume.updated_unix_ms")?;
            let payload = Json(&record);
            let _ = tx
                .execute(
                    "INSERT INTO mabox_volumes \
                     (tenant_id, volume_id, driver, status, epoch, updated_unix_ms, payload) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7)",
                    &[
                        &record.tenant,
                        &record.volume_id,
                        &driver,
                        &status,
                        &epoch_i64,
                        &updated_i64,
                        &payload,
                    ],
                )
                .await
                .map_err(backend_err)?;
        }
        tx.commit().await.map_err(backend_err)?;
        Ok(record)
    }

    /// Detaches all volumes attached to `sandbox_id` on terminal transition in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn detach_sandbox_volumes_async(
        &self,
        tenant: &str,
        sandbox_id: &str,
        node_id: Option<&str>,
        now_unix_ms: u64,
    ) -> Result<usize, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let rows = tx
            .query(
                "SELECT payload FROM mabox_volumes WHERE tenant_id = $1 AND status = 'attached' FOR UPDATE",
                &[&tenant],
            )
            .await
            .map_err(backend_err)?;
        let mut detached = 0usize;
        for row in rows {
            let mut record: crate::VolumeRecord = row
                .try_get::<_, Json<crate::VolumeRecord>>(0)
                .map_err(backend_err)?
                .0;
            if !crate::apply_detach_sandbox_from_volume(
                &mut record,
                sandbox_id,
                node_id,
                now_unix_ms,
            ) {
                continue;
            }
            let status = match record.status {
                crate::VolumePhase::Available => "available",
                crate::VolumePhase::Attached => "attached",
                crate::VolumePhase::Deleted => "deleted",
            };
            let epoch_i64 = u64_to_i64(record.epoch, "volume.epoch")?;
            let updated_i64 = u64_to_i64(record.updated_unix_ms, "volume.updated_unix_ms")?;
            let payload = Json(&record);
            let _ = tx
                .execute(
                    "UPDATE mabox_volumes SET status = $3, epoch = $4, updated_unix_ms = $5, payload = $6 \
                     WHERE tenant_id = $1 AND volume_id = $2",
                    &[
                        &record.tenant,
                        &record.volume_id,
                        &status,
                        &epoch_i64,
                        &updated_i64,
                        &payload,
                    ],
                )
                .await
                .map_err(backend_err)?;
            detached = detached.saturating_add(1);
        }
        tx.commit().await.map_err(backend_err)?;
        Ok(detached)
    }
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing source, conflict, or DB error.
    pub async fn clone_private_network_async(
        &self,
        request: &crate::ClonePrivateNetworkRequest,
    ) -> Result<crate::PrivateNetworkRecord, ControlError> {
        let mut client = self.get_client().await?;
        let tx = client.transaction().await.map_err(backend_err)?;
        let rows = tx
            .query(
                "SELECT payload FROM mabox_private_networks ORDER BY updated_unix_ms DESC, network_id ASC FOR UPDATE",
                &[],
            )
            .await
            .map_err(backend_err)?;
        let mut existing_all = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: Json<crate::PrivateNetworkRecord> = row.try_get(0).map_err(backend_err)?;
            existing_all.push(payload.0);
        }
        let (record, created_new) = crate::apply_clone_private_network(&existing_all, request)?;
        if created_new {
            let updated_i64 = u64_to_i64(record.updated_at_unix_ms, "network.updated_at_unix_ms")?;
            let payload = Json(&record);
            let _ = tx
                .execute(
                    "INSERT INTO mabox_private_networks \
                     (tenant_id, network_id, environment, updated_unix_ms, payload) \
                     VALUES ($1, $2, $3, $4, $5)",
                    &[
                        &record.tenant,
                        &record.network_id,
                        &record.environment,
                        &updated_i64,
                        &payload,
                    ],
                )
                .await
                .map_err(backend_err)?;
        }
        tx.commit().await.map_err(backend_err)?;
        Ok(record)
    }

    /// Projects live internal DNS and private IP endpoint bindings for `(tenant, network_id)` in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::PrivateNetworkNotFound`] when missing or DB error.
    pub async fn list_private_network_endpoints_async(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Result<Vec<crate::PrivateNetworkEndpoint>, ControlError> {
        let Some(network) = self.get_private_network_async(tenant, network_id).await? else {
            return Err(ControlError::PrivateNetworkNotFound {
                tenant: tenant.to_owned(),
                network_id: network_id.to_owned(),
            });
        };
        let state = self.load_async().await?;
        Ok(crate::build_private_network_endpoints(
            &network,
            &state.sandboxes,
            &state.services,
            &state.service_revisions,
            &state.service_replicas,
            &state.nodes,
        ))
    }

    /// Returns scoped [`crate::NodePrivateNetworkSync`] snapshots strictly for
    /// networks active on `node_id` in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn node_private_network_syncs_async(
        &self,
        node_id: &str,
    ) -> Result<Vec<crate::NodePrivateNetworkSync>, ControlError> {
        // O(1) short-circuit: avoid full 17-table `load_async()` (including
        // `mabox_exec_results` BYTEA blobs) on every `POST /v1/node/poll` when
        // no private mesh networks exist in the cluster.
        {
            let client = self.get_client().await?;
            let exists_stmt = client
                .prepare_cached("SELECT EXISTS (SELECT 1 FROM mabox_private_networks LIMIT 1)")
                .await
                .map_err(backend_err)?;
            let has_networks: bool = client
                .query_one(&exists_stmt, &[])
                .await
                .map_err(backend_err)?
                .try_get(0)
                .map_err(backend_err)?;
            if !has_networks {
                return Ok(Vec::new());
            }
        }
        let state = self.load_async().await?;
        Ok(crate::build_node_private_network_syncs(
            node_id,
            &state.private_networks,
            &state.sandboxes,
            &state.services,
            &state.service_revisions,
            &state.service_replicas,
            &state.nodes,
        ))
    }

    /// Durably marks an unassigned `Creating` sandbox as queued for automatic
    /// placement once worker capacity arrives.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when the sandbox does not exist, its revision
    /// conflicts, or PostgreSQL fails.
    pub async fn queue_pending_assignment_async(
        &self,
        key: &SandboxKey,
        expected_revision: u64,
    ) -> Result<u64, ControlError> {
        let client = self.get_client().await?;
        let tenant = key.tenant.as_str();
        let sandbox_id = key.sandbox.as_str();
        let expected_i64 = u64_to_i64(expected_revision, "expected_revision")?;
        let stmt = client
            .prepare_cached(
                "WITH updated AS (\
                     UPDATE mabox_sandboxes \
                     SET pending_assignment = TRUE \
                     WHERE tenant_id = $1 \
                       AND sandbox_id = $2 \
                       AND revision = $3 \
                       AND observed = 'Creating' \
                       AND assigned_node IS NULL \
                     RETURNING revision\
                 ) \
                 SELECT revision, nextval('mabox_revision_seq') FROM updated",
            )
            .await
            .map_err(backend_err)?;
        if let Some(row) = client
            .query_opt(&stmt, &[&tenant, &sandbox_id, &expected_i64])
            .await
            .map_err(backend_err)?
        {
            let rev: i64 = row.try_get(0).map_err(backend_err)?;
            return i64_to_u64(rev, "revision").map_err(ControlError::Store);
        }
        let existing = self
            .get_sandbox_async(key)
            .await?
            .ok_or_else(|| ControlError::NotFound(key.clone()))?;
        if existing.revision != expected_revision {
            return Err(ControlError::RevisionConflict {
                expected: expected_revision,
                actual: existing.revision,
            });
        }
        Err(ControlError::InvalidNodeState(format!(
            "sandbox {} is not unassigned in Creating state ({:?})",
            existing.sandbox, existing.observed
        )))
    }

    /// Async lock-free auto-claim of durably queued `Creating` sandboxes onto available nodes.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when metadata cannot be read or committed.
    pub async fn claim_pending_assignments_async(
        &self,
        strategy: SchedulerStrategy,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Result<Vec<(NodeId, NodeCommand)>, ControlError> {
        // O(1) indexed short-circuit: avoid full 8-table `load_async()` on every
        // worker heartbeat when no sandboxes are queued for placement.
        {
            let client = self.get_client().await?;
            let exists_stmt = client
                .prepare_cached(
                    "SELECT EXISTS (\
                         SELECT 1 FROM mabox_sandboxes \
                         WHERE pending_assignment = TRUE \
                           AND observed = 'Creating' \
                           AND desired = 'Running' \
                           AND assigned_node IS NULL \
                         LIMIT 1\
                     )",
                )
                .await
                .map_err(backend_err)?;
            let has_pending: bool = client
                .query_one(&exists_stmt, &[])
                .await
                .map_err(backend_err)?
                .try_get(0)
                .map_err(backend_err)?;
            if !has_pending {
                return Ok(Vec::new());
            }
        }
        let mut state = self.load_async().await?;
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
                crate::sandbox_preferred_artifacts(&state.sandboxes[idx], None, None);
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
                mabox_core::SandboxId::new(sandbox_name.clone())
                    .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
            )?;
            let node_id = NodeId::new(target.id.clone())?;
            let idem = IdempotencyKey::new(format!("auto-claim-{sandbox_name}-r{revision}"))?;
            match self
                .assign_node_async(&key, &node_id, revision, &idem)
                .await
            {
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

    /// Lock-free 1-RTT SQL CAS lease acquisition for multi-replica embedded autoscaling.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on backend failure.
    pub async fn try_acquire_autoscaler_lease_async(
        &self,
        holder: &str,
        now_unix_ms: u64,
        lease_ttl_ms: u64,
    ) -> Result<Option<BTreeMap<String, u64>>, ControlError> {
        let client = self.get_client().await?;
        let now = u64_to_i64(now_unix_ms, "autoscaler.now_unix_ms")?;
        let expires = u64_to_i64(
            mabox_core::fsm::rollout::compute_autoscaler_lease_expiry(now_unix_ms, lease_ttl_ms),
            "autoscaler.lease_expires_at_unix_ms",
        )?;
        let stmt = client
            .prepare_cached(
                "INSERT INTO mabox_autoscaler_state (\
                     id, lease_holder, lease_expires_at_unix_ms, idle_since_ms\
                 ) VALUES (1, $1, $3, '{}'::jsonb) \
                 ON CONFLICT (id) DO UPDATE SET \
                     lease_holder = EXCLUDED.lease_holder, \
                     lease_expires_at_unix_ms = EXCLUDED.lease_expires_at_unix_ms \
                 WHERE mabox_autoscaler_state.lease_expires_at_unix_ms <= $2 \
                    OR mabox_autoscaler_state.lease_holder = $1 \
                    OR mabox_autoscaler_state.lease_holder = '' \
                 RETURNING idle_since_ms",
            )
            .await
            .map_err(backend_err)?;
        let maybe_row = client
            .query_opt(&stmt, &[&holder, &now, &expires])
            .await
            .map_err(backend_err)?;
        match maybe_row {
            Some(row) => {
                let idle: Json<BTreeMap<String, u64>> = row.try_get(0).map_err(backend_err)?;
                Ok(Some(idle.0))
            }
            None => Ok(None),
        }
    }

    /// Lock-free conditional CAS commit of updated autoscaler idle timestamps and
    /// optional lease release.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on backend failure.
    pub async fn commit_autoscaler_state_async(
        &self,
        holder: &str,
        idle_since_ms: &BTreeMap<String, u64>,
        release_lease: bool,
    ) -> Result<(), ControlError> {
        let client = self.get_client().await?;
        let idle_json = Json(idle_since_ms);
        let stmt = client
            .prepare_cached(
                "UPDATE mabox_autoscaler_state \
                 SET idle_since_ms = $2, \
                     lease_holder = CASE WHEN $3 THEN '' ELSE lease_holder END, \
                     lease_expires_at_unix_ms = CASE WHEN $3 THEN 0 ELSE lease_expires_at_unix_ms END \
                 WHERE id = 1 \
                   AND lease_holder = $1 \
                   AND ($3 OR lease_expires_at_unix_ms > 0)",
            )
            .await
            .map_err(backend_err)?;
        client
            .execute(&stmt, &[&holder, &idle_json, &release_lease])
            .await
            .map_err(backend_err)?;
        Ok(())
    }

    /// Async lock-free lifecycle command (`pause`, `resume`, `destroy`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on state/revision mismatch or backend failure.
    pub async fn request_node_command_async(
        &self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: &NodeCommandKind,
    ) -> Result<OperationRef, ControlError> {
        let client = self.get_client().await?;
        let ext = self.external_audit_sink();
        let op = normalized_ops::op_request_node_command(
            &client,
            key,
            expected_revision,
            idempotency_key,
            kind,
            desired,
            command_kind,
            ext.as_deref(),
        )
        .await?;
        if let Some(node) = &op.sandbox.assigned_node {
            emit_pg_notify_items_on_client(
                &client,
                PgNotifyChannel::Node,
                Some(self.replica_origin()),
                &[PgWakeItem::Node(node.0.clone())],
            )
            .await;
        }
        Ok(op)
    }

    /// Async lock-free `renew_lease`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid extension, hard expiry, or revision conflict.
    pub async fn renew_lease_async(
        &self,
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
        let client = self.get_client().await?;
        normalized_ops::op_renew_lease(&client, key, expected_revision, extension_ms, now_unix_ms)
            .await
    }

    /// Async lock-free durable update of a sandbox's [`crate::NetworkPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid policy, missing/terminal sandbox, or SQL error.
    pub async fn update_sandbox_network_policy_async(
        &self,
        key: &SandboxKey,
        network: &crate::NetworkPolicy,
        now_unix_ms: u64,
    ) -> Result<SandboxRecord, ControlError> {
        let client = self.get_client().await?;
        normalized_ops::op_update_sandbox_network_policy(&client, key, network, now_unix_ms).await
    }

    /// Async lock-free `fork`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when source has no checkpoint or child already exists.
    pub async fn fork_async(
        &self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
    ) -> Result<OperationRef, ControlError> {
        self.fork_with_policy_async(source, child, idempotency_key, now_unix_ms, None)
            .await
    }

    /// Async lock-free `fork` with optional runtime [`SandboxPolicy`] override.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing source/checkpoint, conflict, invalid
    /// policy override, or PostgreSQL error.
    pub async fn fork_with_policy_async(
        &self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&SandboxPolicy>,
    ) -> Result<OperationRef, ControlError> {
        self.fork_from_checkpoint_async(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            None,
        )
        .await
    }

    /// Async lock-free `fork_from_checkpoint` with optional explicit `checkpoint_id`
    /// and `policy_override`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing/deleting checkpoint, conflict, invalid
    /// policy override, or PostgreSQL error.
    pub async fn fork_from_checkpoint_async(
        &self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&SandboxPolicy>,
        checkpoint_id: Option<&str>,
    ) -> Result<OperationRef, ControlError> {
        self.fork_from_checkpoint_with_options_async(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            checkpoint_id,
            &crate::RestoreOptions::default(),
        )
        .await
    }

    /// Async lock-free `fork_from_checkpoint` with optional [`crate::RestoreOptions`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing source/checkpoint or invalid options.
    #[allow(clippy::too_many_arguments)]
    pub async fn fork_from_checkpoint_with_options_async(
        &self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&SandboxPolicy>,
        checkpoint_id: Option<&str>,
        options: &crate::RestoreOptions,
    ) -> Result<OperationRef, ControlError> {
        let client = self.get_client().await?;
        if let Some(net_id) = policy_override.and_then(|p| p.network.private_network_id.as_deref())
        {
            let exists = client
                .query_opt(
                    "SELECT 1 FROM mabox_private_networks WHERE tenant_id = $1 AND network_id = $2",
                    &[&child.tenant, &net_id],
                )
                .await
                .map_err(backend_err)?;
            if exists.is_none() {
                return Err(ControlError::PrivateNetworkNotFound {
                    tenant: child.tenant.clone(),
                    network_id: net_id.to_owned(),
                });
            }
        }
        let ext = self.external_audit_sink();
        normalized_ops::op_fork_from_checkpoint_with_options(
            &client,
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            checkpoint_id,
            options,
            ext.as_deref(),
        )
        .await
    }

    /// Async lock-free `get` returning a public [`SandboxRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when not found or backend fails.
    pub async fn get_public_sandbox_async(
        &self,
        key: &SandboxKey,
    ) -> Result<SandboxRecord, ControlError> {
        self.get_sandbox_async(key)
            .await?
            .ok_or_else(|| ControlError::NotFound(key.clone()))?
            .to_public()
    }

    /// Async lock-free `autopause_due` returning public [`SandboxRecord`]s.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on backend or decode failure.
    pub async fn autopause_due_records_async(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<SandboxRecord>, ControlError> {
        self.autopause_due_async(now_unix_ms)
            .await?
            .iter()
            .map(PersistedSandbox::to_public)
            .collect()
    }

    /// Looks up one sandbox by globally unique `sandbox_id` for ingress edge routing.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot be queried.
    pub async fn find_sandbox_by_id_async(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<PersistedSandbox>, StoreError> {
        let client = self.get_client().await?;
        let sql =
            format!("SELECT {SELECT_SANDBOX_COLS} FROM mabox_sandboxes WHERE sandbox_id = $1");
        let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
        let row = client
            .query_opt(&stmt, &[&sandbox_id])
            .await
            .map_err(backend_err)?;
        row.as_ref().map(|r| decode_sandbox(r, 0)).transpose()
    }

    /// Upserts a live `mabox-edge-proxy` registration in `mabox_edges` (lock-free 1-RTT).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL rejects the upsert.
    pub async fn upsert_edge_async(&self, edge: &PersistedEdge) -> Result<(), StoreError> {
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached(
                "INSERT INTO mabox_edges \
                 (edge_id, pool, tunnel_addr, public_addr, connected_workers, last_heartbeat_unix_ms) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (edge_id) DO UPDATE SET \
                 pool = EXCLUDED.pool, \
                 tunnel_addr = EXCLUDED.tunnel_addr, \
                 public_addr = EXCLUDED.public_addr, \
                 connected_workers = EXCLUDED.connected_workers, \
                 last_heartbeat_unix_ms = EXCLUDED.last_heartbeat_unix_ms",
            )
            .await
            .map_err(backend_err)?;
        let workers = u64_to_i64(edge.connected_workers, "connected_workers")?;
        let hb = u64_to_i64(edge.last_heartbeat_unix_ms, "last_heartbeat_unix_ms")?;
        client
            .execute(
                &stmt,
                &[
                    &edge.edge_id,
                    &edge.pool,
                    &edge.tunnel_addr,
                    &edge.public_addr,
                    &workers,
                    &hb,
                ],
            )
            .await
            .map_err(backend_err)?;
        Ok(())
    }

    /// Removes a `mabox-edge-proxy` registration from `mabox_edges` on graceful shutdown.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL rejects the delete.
    pub async fn delete_edge_async(&self, edge_id: &str) -> Result<bool, StoreError> {
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached("DELETE FROM mabox_edges WHERE edge_id = $1")
            .await
            .map_err(backend_err)?;
        let affected = client
            .execute(&stmt, &[&edge_id])
            .await
            .map_err(backend_err)?;
        Ok(affected > 0)
    }

    /// Lists healthy registered edge proxies with `last_heartbeat_unix_ms >= min_heartbeat_unix_ms`,
    /// optionally filtered to a single `pool`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot be queried.
    pub async fn list_healthy_edges_async(
        &self,
        pool: Option<&str>,
        min_heartbeat_unix_ms: u64,
    ) -> Result<Vec<PersistedEdge>, StoreError> {
        let client = self.get_client().await?;
        let min_hb = u64_to_i64(min_heartbeat_unix_ms, "min_heartbeat_unix_ms")?;
        let rows = if let Some(pool_filter) = pool.filter(|p| !p.trim().is_empty()) {
            let stmt = client
                .prepare_cached(
                    "SELECT edge_id, pool, tunnel_addr, public_addr, connected_workers, last_heartbeat_unix_ms \
                     FROM mabox_edges \
                     WHERE pool = $1 AND last_heartbeat_unix_ms >= $2 \
                     ORDER BY edge_id ASC",
                )
                .await
                .map_err(backend_err)?;
            client
                .query(&stmt, &[&pool_filter, &min_hb])
                .await
                .map_err(backend_err)?
        } else {
            let stmt = client
                .prepare_cached(
                    "SELECT edge_id, pool, tunnel_addr, public_addr, connected_workers, last_heartbeat_unix_ms \
                     FROM mabox_edges \
                     WHERE last_heartbeat_unix_ms >= $1 \
                     ORDER BY edge_id ASC",
                )
                .await
                .map_err(backend_err)?;
            client.query(&stmt, &[&min_hb]).await.map_err(backend_err)?
        };
        let mut edges = Vec::with_capacity(rows.len());
        for row in rows {
            edges.push(PersistedEdge {
                edge_id: row.get(0),
                pool: row.get(1),
                tunnel_addr: row.get(2),
                public_addr: row.get(3),
                connected_workers: i64_to_u64(row.get(4), "connected_workers")?,
                last_heartbeat_unix_ms: i64_to_u64(row.get(5), "last_heartbeat_unix_ms")?,
            });
        }
        Ok(edges)
    }

    /// Blocking convenience wrapper around [`Self::upsert_edge_async`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL rejects the upsert.
    pub fn upsert_edge(&self, edge: &PersistedEdge) -> Result<(), StoreError> {
        self.block_on(self.upsert_edge_async(edge))
    }

    /// Blocking convenience wrapper around [`Self::delete_edge_async`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL rejects the delete.
    pub fn delete_edge(&self, edge_id: &str) -> Result<bool, StoreError> {
        self.block_on(self.delete_edge_async(edge_id))
    }

    /// Blocking convenience wrapper around [`Self::list_healthy_edges_async`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot be queried.
    pub fn list_healthy_edges(
        &self,
        pool: Option<&str>,
        min_heartbeat_unix_ms: u64,
    ) -> Result<Vec<PersistedEdge>, StoreError> {
        self.block_on(self.list_healthy_edges_async(pool, min_heartbeat_unix_ms))
    }

    /// Upserts a durable dynamic template record in `mabox_templates`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation or PostgreSQL error.
    pub async fn upsert_template_async(
        &self,
        record: &TemplateRecord,
    ) -> Result<TemplateRecord, ControlError> {
        validate_template_id(&record.template_id)?;
        if let Some(alias) = &record.alias {
            validate_template_id(alias)?;
        }
        record.spec.validate()?;
        let mut normalized = record.clone();
        if normalized.effective_base_template_id().is_some() {
            let tenant_templates = self.list_templates_async(Some(&normalized.tenant)).await?;
            let require_ready = normalized.status == TemplateStatus::Pending;
            if let Some(parent) = resolve_and_validate_incremental_parent(
                &normalized,
                &tenant_templates,
                require_ready,
            )? {
                normalize_template_record_with_parent(&mut normalized, parent);
            }
        }
        let client = self.get_client().await?;
        let pool = normalized.pool().to_owned();
        let status = normalized.status.as_str();
        let version = u64_to_i64(normalized.version, "template.version")?;
        let updated = u64_to_i64(normalized.updated_unix_ms, "template.updated_unix_ms")?;
        let base_template_id = normalized.effective_base_template_id().map(str::to_owned);
        let stmt = client
            .prepare_cached(
                "INSERT INTO mabox_templates \
                 (tenant_id, template_id, alias, pool, status, version, payload, updated_unix_ms, \
                  canonical_rootfs_digest, artifacts_by_format_json, base_template_id) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
                 ON CONFLICT (tenant_id, template_id) DO UPDATE SET \
                   alias = EXCLUDED.alias, \
                   pool = EXCLUDED.pool, \
                   status = EXCLUDED.status, \
                   version = EXCLUDED.version, \
                   payload = EXCLUDED.payload, \
                   updated_unix_ms = EXCLUDED.updated_unix_ms, \
                   canonical_rootfs_digest = EXCLUDED.canonical_rootfs_digest, \
                   artifacts_by_format_json = EXCLUDED.artifacts_by_format_json, \
                   base_template_id = EXCLUDED.base_template_id",
            )
            .await
            .map_err(backend_err)?;
        client
            .execute(
                &stmt,
                &[
                    &normalized.tenant,
                    &normalized.template_id,
                    &normalized.alias,
                    &pool,
                    &status,
                    &version,
                    &Json(&normalized),
                    &updated,
                    &normalized.canonical_rootfs_digest,
                    &Json(&normalized.artifacts_by_format),
                    &base_template_id,
                ],
            )
            .await
            .map_err(backend_err)?;
        emit_pg_notify_items_on_client(
            &client,
            PgNotifyChannel::Template,
            Some(self.replica_origin()),
            &[PgWakeItem::Template {
                tenant: normalized.tenant.clone(),
                template_id: normalized.template_id.clone(),
            }],
        )
        .await;
        if normalized.status == TemplateStatus::Pending {
            emit_pg_notify_items_on_client(
                &client,
                PgNotifyChannel::Node,
                Some(self.replica_origin()),
                &[PgWakeItem::Wildcard],
            )
            .await;
        }
        Ok(normalized)
    }

    /// Looks up a template by `(tenant, template_id_or_alias)`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on PostgreSQL error.
    pub async fn get_template_async(
        &self,
        tenant: &str,
        id_or_alias: &str,
    ) -> Result<Option<TemplateRecord>, ControlError> {
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT payload FROM mabox_templates \
                 WHERE tenant_id = $1 AND (template_id = $2 OR alias = $2) \
                 ORDER BY CASE WHEN template_id = $2 THEN 0 ELSE 1 END \
                 LIMIT 1",
            )
            .await
            .map_err(backend_err)?;
        let row = client
            .query_opt(&stmt, &[&tenant, &id_or_alias])
            .await
            .map_err(backend_err)?;
        match row {
            Some(r) => {
                let payload: Json<TemplateRecord> = r.try_get(0).map_err(backend_err)?;
                Ok(Some(payload.0))
            }
            None => Ok(None),
        }
    }

    /// Lists durable templates, optionally filtered by tenant.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on PostgreSQL error.
    pub async fn list_templates_async(
        &self,
        tenant: Option<&str>,
    ) -> Result<Vec<TemplateRecord>, ControlError> {
        let client = self.get_client().await?;
        let rows = if let Some(t) = tenant {
            let stmt = client
                .prepare_cached(
                    "SELECT payload FROM mabox_templates \
                     WHERE tenant_id = $1 \
                     ORDER BY tenant_id ASC, template_id ASC",
                )
                .await
                .map_err(backend_err)?;
            client.query(&stmt, &[&t]).await.map_err(backend_err)?
        } else {
            let stmt = client
                .prepare_cached(
                    "SELECT payload FROM mabox_templates \
                     ORDER BY tenant_id ASC, template_id ASC",
                )
                .await
                .map_err(backend_err)?;
            client.query(&stmt, &[]).await.map_err(backend_err)?
        };
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: Json<TemplateRecord> = row.try_get(0).map_err(backend_err)?;
            out.push(payload.0);
        }
        Ok(out)
    }

    /// Deletes a template by `(tenant, template_id_or_alias)` and returns the
    /// removed record when present.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on PostgreSQL error.
    pub async fn delete_template_async(
        &self,
        tenant: &str,
        id_or_alias: &str,
    ) -> Result<Option<TemplateRecord>, ControlError> {
        let Some(target) = self.get_template_async(tenant, id_or_alias).await? else {
            return Ok(None);
        };
        let tenant_templates = self.list_templates_async(Some(tenant)).await?;
        check_template_delete_safety(tenant, &target.template_id, &tenant_templates)?;
        let client = self.get_client().await?;
        let by_id_stmt = client
            .prepare_cached(
                "DELETE FROM mabox_templates \
                 WHERE tenant_id = $1 AND template_id = $2 \
                 RETURNING payload",
            )
            .await
            .map_err(backend_err)?;
        let row = client
            .query_opt(&by_id_stmt, &[&tenant, &target.template_id])
            .await
            .map_err(backend_err)?;
        match row {
            Some(r) => {
                let payload: Json<TemplateRecord> = r.try_get(0).map_err(backend_err)?;
                Ok(Some(payload.0))
            }
            None => Ok(None),
        }
    }

    /// Allocates a two-phase [`TemplateBuildRecord`] in `mabox_templates`
    /// without touching an existing live `Ready` version (`INV-S23`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation, FSM, or PostgreSQL error.
    pub async fn create_template_build_async(
        &self,
        input: &CreateTemplateBuildInput,
        now_unix_ms: u64,
    ) -> Result<(TemplateRecord, TemplateBuildRecord), ControlError> {
        let tenant_templates = self.list_templates_async(Some(&input.tenant)).await?;
        let existing = tenant_templates
            .iter()
            .find(|t| t.tenant == input.tenant && t.template_id == input.template_id);
        let (updated, build) =
            allocate_template_build_on_record(existing, input, &tenant_templates, now_unix_ms)?;
        let saved = self.upsert_template_async(&updated).await?;
        Ok((saved, build))
    }

    /// Starts (enqueues) a Phase 1 `Waiting`/`Uploading` build (`INV-S23`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when missing, expired/invalid phase, or on PostgreSQL error.
    pub async fn start_template_build_async(
        &self,
        tenant: &str,
        template_id: &str,
        build_id: &str,
        now_unix_ms: u64,
    ) -> Result<(TemplateRecord, TemplateBuildRecord), ControlError> {
        let Some(mut record) = self.get_template_async(tenant, template_id).await? else {
            return Err(ControlError::InvalidSpec(format!(
                "template {tenant}/{template_id} not found"
            )));
        };
        let tenant_templates = self.list_templates_async(Some(tenant)).await?;
        let started =
            start_template_build_on_record(&mut record, build_id, &tenant_templates, now_unix_ms)?;
        let saved = self.upsert_template_async(&record).await?;
        Ok((saved, started))
    }

    /// Explicitly cancels a two-phase build prior to `Publishing` (`INV-S23`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when missing, `Publishing`/terminal, or on PostgreSQL error.
    pub async fn cancel_template_build_async(
        &self,
        tenant: &str,
        template_id: &str,
        build_id: &str,
        reason: Option<&str>,
        now_unix_ms: u64,
    ) -> Result<(TemplateRecord, TemplateBuildRecord), ControlError> {
        let Some(mut record) = self.get_template_async(tenant, template_id).await? else {
            return Err(ControlError::InvalidSpec(format!(
                "template {tenant}/{template_id} not found"
            )));
        };
        let cancelled =
            cancel_template_build_on_record(&mut record, build_id, reason, now_unix_ms)?;
        let saved = self.upsert_template_async(&record).await?;
        Ok((saved, cancelled))
    }

    /// Reaps expired orphan allocations and expired worker leases (`INV-L10`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on PostgreSQL error.
    pub async fn reap_expired_template_builds_async(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<TemplateBuildRecord>, ControlError> {
        let all = self.list_templates_async(None).await?;
        let mut reaped_all = Vec::new();
        for mut tmpl in all {
            if tmpl.builds.is_empty() {
                continue;
            }
            let reaped = reap_expired_template_builds_on_record(&mut tmpl, now_unix_ms);
            if !reaped.is_empty() {
                let _ = self.upsert_template_async(&tmpl).await?;
                reaped_all.extend(reaped);
            }
        }
        Ok(reaped_all)
    }

    /// Atomically claims up to `max_claims` `Pending`/`Queued` template builds
    /// in `pool` using `FOR UPDATE SKIP LOCKED` so concurrent workers never
    /// claim the same build.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on PostgreSQL error.
    pub async fn claim_pending_template_builds_async(
        &self,
        node_id: &str,
        pool: &str,
        max_claims: usize,
        now_unix_ms: u64,
    ) -> Result<Vec<NodeTemplateBuildDispatch>, ControlError> {
        if max_claims == 0 {
            return Ok(Vec::new());
        }
        let mut client = self.get_client().await?;
        let target_pool = normalize_pool_id(pool);
        let limit = i64::try_from(max_claims).unwrap_or(16);
        let tx = client.transaction().await.map_err(backend_err)?;
        let select_stmt = tx
            .prepare_cached(
                "SELECT tenant_id, template_id, payload \
                 FROM mabox_templates \
                 WHERE (pool = $1 AND status = 'pending') \
                    OR EXISTS ( \
                        SELECT 1 \
                        FROM jsonb_array_elements(COALESCE(payload->'builds', '[]'::jsonb)) b \
                        WHERE b->>'phase' = 'queued' \
                    ) \
                 ORDER BY updated_unix_ms ASC \
                 LIMIT $2 \
                 FOR UPDATE SKIP LOCKED",
            )
            .await
            .map_err(backend_err)?;
        let rows = tx
            .query(&select_stmt, &[&target_pool, &limit])
            .await
            .map_err(backend_err)?;
        let update_stmt = tx
            .prepare_cached(
                "UPDATE mabox_templates \
                 SET status = $3, updated_unix_ms = $4, payload = $5 \
                 WHERE tenant_id = $1 AND template_id = $2",
            )
            .await
            .map_err(backend_err)?;
        let mut claimed_raw = Vec::new();
        for row in rows {
            if claimed_raw.len() >= max_claims {
                break;
            }
            let payload: Json<TemplateRecord> = row.try_get(2).map_err(backend_err)?;
            let mut record = payload.0;
            let mut dirty = false;
            while claimed_raw.len() < max_claims {
                if let Some(dispatch) = claim_queued_template_build_on_record(
                    &mut record,
                    node_id,
                    target_pool,
                    now_unix_ms,
                    DEFAULT_BUILD_WORKER_LEASE_MS,
                ) {
                    claimed_raw.push(dispatch);
                    dirty = true;
                } else {
                    break;
                }
            }
            if dirty {
                let status = record.status.as_str();
                let updated_i64 = u64_to_i64(record.updated_unix_ms, "template.updated_unix_ms")?;
                tx.execute(
                    &update_stmt,
                    &[
                        &record.tenant,
                        &record.template_id,
                        &status,
                        &updated_i64,
                        &Json(&record),
                    ],
                )
                .await
                .map_err(backend_err)?;
            }
        }
        tx.commit().await.map_err(backend_err)?;
        let mut out = Vec::with_capacity(claimed_raw.len());
        for raw in claimed_raw {
            let parent = if let Some(parent_id) = raw.base_template_id.as_deref() {
                self.get_template_async(&raw.tenant, parent_id)
                    .await?
                    .map(|p| ResolvedParentTemplate::from_record(&p))
            } else {
                None
            };
            out.push(NodeTemplateBuildDispatch {
                tenant: raw.tenant,
                template_id: raw.template_id,
                version: raw.version,
                build_id: raw.build_id,
                build_epoch: raw.build_epoch,
                spec: raw.spec,
                parent,
            });
        }
        Ok(out)
    }

    /// Applies a worker [`TemplateBuildEvent`] onto `mabox_templates`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when missing or on PostgreSQL error.
    pub async fn apply_template_build_event_async(
        &self,
        event: &TemplateBuildEvent,
    ) -> Result<TemplateRecord, ControlError> {
        let Some(mut record) = self
            .get_template_async(&event.tenant, &event.template_id)
            .await?
        else {
            return Err(ControlError::InvalidSpec(format!(
                "template {}/{} not found",
                event.tenant, event.template_id
            )));
        };
        if apply_template_build_event(&mut record, event) {
            self.upsert_template_async(&record).await
        } else {
            Ok(record)
        }
    }

    /// Upserts a durable checkpoint record into `mabox_checkpoints`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation or PostgreSQL error.
    pub async fn upsert_checkpoint_async(
        &self,
        record: &CheckpointRecord,
    ) -> Result<CheckpointRecord, ControlError> {
        validate_checkpoint_id(&record.checkpoint_id)?;
        let client = self.get_client().await?;
        let created_i64 = u64_to_i64(record.created_unix_ms, "checkpoint.created_unix_ms")?;
        let pool = normalize_pool_id(&record.pool);
        let stmt = client
            .prepare_cached(
                "INSERT INTO mabox_checkpoints \
                 (tenant_id, sandbox_id, checkpoint_id, status, pool, created_unix_ms, payload) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (tenant_id, sandbox_id, checkpoint_id) DO UPDATE SET \
                     status = EXCLUDED.status, \
                     pool = EXCLUDED.pool, \
                     created_unix_ms = LEAST(mabox_checkpoints.created_unix_ms, EXCLUDED.created_unix_ms), \
                     payload = jsonb_set(\
                         EXCLUDED.payload, \
                         '{created_unix_ms}', \
                         to_jsonb(LEAST(mabox_checkpoints.created_unix_ms, EXCLUDED.created_unix_ms))\
                     ) \
                 RETURNING payload",
            )
            .await
            .map_err(backend_err)?;
        let row = client
            .query_one(
                &stmt,
                &[
                    &record.tenant,
                    &record.sandbox,
                    &record.checkpoint_id,
                    &record.status.as_str(),
                    &pool,
                    &created_i64,
                    &Json(record),
                ],
            )
            .await
            .map_err(backend_err)?;
        let payload: Json<CheckpointRecord> = row.try_get(0).map_err(backend_err)?;
        emit_pg_notify_items_on_client(
            &client,
            PgNotifyChannel::Checkpoint,
            Some(self.replica_origin()),
            &[PgWakeItem::Checkpoint {
                tenant: payload.0.tenant.clone(),
                sandbox: payload.0.sandbox.clone(),
                checkpoint_id: payload.0.checkpoint_id.clone(),
            }],
        )
        .await;
        if payload.0.status == CheckpointStatus::Deleting {
            emit_pg_notify_items_on_client(
                &client,
                PgNotifyChannel::Node,
                Some(self.replica_origin()),
                &[PgWakeItem::Wildcard],
            )
            .await;
        }
        Ok(payload.0)
    }

    /// Fetches one checkpoint record by `(tenant, sandbox, checkpoint_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] on PostgreSQL error.
    pub async fn get_checkpoint_async(
        &self,
        tenant: &str,
        sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<Option<CheckpointRecord>, ControlError> {
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT payload FROM mabox_checkpoints \
                 WHERE tenant_id = $1 AND sandbox_id = $2 AND checkpoint_id = $3",
            )
            .await
            .map_err(backend_err)?;
        let row = client
            .query_opt(&stmt, &[&tenant, &sandbox, &checkpoint_id])
            .await
            .map_err(backend_err)?;
        match row {
            Some(row) => {
                let payload: Json<CheckpointRecord> = row.try_get(0).map_err(backend_err)?;
                Ok(Some(payload.0))
            }
            None => Ok(None),
        }
    }

    /// Lists checkpoint records filtered by optional `tenant` and `sandbox`, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] on PostgreSQL error.
    pub async fn list_checkpoints_async(
        &self,
        tenant: Option<&str>,
        sandbox: Option<&str>,
    ) -> Result<Vec<CheckpointRecord>, ControlError> {
        let client = self.get_client().await?;
        let rows = match (tenant, sandbox) {
            (Some(t), Some(s)) => {
                let stmt = client
                    .prepare_cached(
                        "SELECT payload FROM mabox_checkpoints \
                         WHERE tenant_id = $1 AND sandbox_id = $2 \
                         ORDER BY created_unix_ms DESC, checkpoint_id ASC",
                    )
                    .await
                    .map_err(backend_err)?;
                client.query(&stmt, &[&t, &s]).await.map_err(backend_err)?
            }
            (Some(t), None) => {
                let stmt = client
                    .prepare_cached(
                        "SELECT payload FROM mabox_checkpoints \
                         WHERE tenant_id = $1 \
                         ORDER BY created_unix_ms DESC, checkpoint_id ASC",
                    )
                    .await
                    .map_err(backend_err)?;
                client.query(&stmt, &[&t]).await.map_err(backend_err)?
            }
            (None, Some(s)) => {
                let stmt = client
                    .prepare_cached(
                        "SELECT payload FROM mabox_checkpoints \
                         WHERE sandbox_id = $1 \
                         ORDER BY created_unix_ms DESC, checkpoint_id ASC",
                    )
                    .await
                    .map_err(backend_err)?;
                client.query(&stmt, &[&s]).await.map_err(backend_err)?
            }
            (None, None) => {
                let stmt = client
                    .prepare_cached(
                        "SELECT payload FROM mabox_checkpoints \
                         ORDER BY created_unix_ms DESC, checkpoint_id ASC",
                    )
                    .await
                    .map_err(backend_err)?;
                client.query(&stmt, &[]).await.map_err(backend_err)?
            }
        };
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: Json<CheckpointRecord> = row.try_get(0).map_err(backend_err)?;
            out.push(payload.0);
        }
        Ok(out)
    }

    /// Marks a checkpoint `deleting` after fail-closed pin safety checks against
    /// active templates, non-`Stopped` sandboxes, and in-flight restore ops.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`], [`ControlError::MissingCheckpoint`],
    /// [`ControlError::InvalidNodeState`] (pinned), or [`ControlError::Store`].
    #[allow(clippy::too_many_lines)]
    pub async fn request_delete_checkpoint_async(
        &self,
        tenant: &str,
        sandbox: &str,
        checkpoint_id: &str,
        now_unix_ms: u64,
    ) -> Result<CheckpointRecord, ControlError> {
        validate_checkpoint_id(checkpoint_id)?;
        let client = self.get_client().await?;
        let tmpl_pin = client
            .prepare_cached(
                "SELECT template_id FROM mabox_templates \
                 WHERE tenant_id = $1 \
                   AND status <> 'deleting' \
                   AND (\
                     (payload->'golden_snapshot'->>'source_sandbox' = $2 \
                      AND payload->'golden_snapshot'->>'checkpoint_id' = $3) \
                     OR EXISTS (\
                         SELECT 1 \
                         FROM jsonb_each(COALESCE(payload->'golden_snapshots_by_compat', '{}'::jsonb)) kv \
                         WHERE kv.value->>'source_sandbox' = $2 \
                           AND kv.value->>'checkpoint_id' = $3\
                     )\
                   ) \
                 LIMIT 1",
            )
            .await
            .map_err(backend_err)?;
        if let Some(row) = client
            .query_opt(&tmpl_pin, &[&tenant, &sandbox, &checkpoint_id])
            .await
            .map_err(backend_err)?
        {
            let tmpl_id: String = row.try_get(0).map_err(backend_err)?;
            return Err(ControlError::InvalidNodeState(format!(
                "checkpoint {sandbox}/{checkpoint_id} is pinned by template {tmpl_id}"
            )));
        }

        let sb_pin = client
            .prepare_cached(
                "SELECT sandbox_id FROM mabox_sandboxes \
                 WHERE tenant_id = $1 \
                   AND observed <> 'Stopped' \
                   AND (\
                     (checkpoint->>'source_sandbox' = $2 AND checkpoint->>'checkpoint_id' = $3) \
                     OR (policy->'template_snapshot'->>'source_sandbox' = $2 \
                         AND policy->'template_snapshot'->>'checkpoint_id' = $3)\
                   ) \
                 LIMIT 1",
            )
            .await
            .map_err(backend_err)?;
        if let Some(row) = client
            .query_opt(&sb_pin, &[&tenant, &sandbox, &checkpoint_id])
            .await
            .map_err(backend_err)?
        {
            let sb_id: String = row.try_get(0).map_err(backend_err)?;
            return Err(ControlError::InvalidNodeState(format!(
                "checkpoint {sandbox}/{checkpoint_id} is pinned by active sandbox {sb_id}"
            )));
        }

        let op_pin = client
            .prepare_cached(
                "SELECT operation_id FROM mabox_operations \
                 WHERE tenant_id = $1 \
                   AND phase IN ('Pending', 'Running') \
                   AND command->'Restore'->'checkpoint'->>'source_sandbox' = $2 \
                   AND command->'Restore'->'checkpoint'->>'checkpoint_id' = $3 \
                 LIMIT 1",
            )
            .await
            .map_err(backend_err)?;
        if let Some(row) = client
            .query_opt(&op_pin, &[&tenant, &sandbox, &checkpoint_id])
            .await
            .map_err(backend_err)?
        {
            let op_id: String = row.try_get(0).map_err(backend_err)?;
            return Err(ControlError::InvalidNodeState(format!(
                "checkpoint {sandbox}/{checkpoint_id} is referenced by in-flight restore operation {op_id}"
            )));
        }

        let Some(mut record) = self
            .get_checkpoint_async(tenant, sandbox, checkpoint_id)
            .await?
        else {
            return Err(mabox_core::SandboxId::new(sandbox.to_owned())
                .ok()
                .and_then(|sb_id| SandboxKey::new(tenant, sb_id).ok())
                .map_or_else(
                    || {
                        ControlError::InvalidSpec(format!(
                            "checkpoint {tenant}/{sandbox}/{checkpoint_id} not found"
                        ))
                    },
                    ControlError::MissingCheckpoint,
                ));
        };
        record.status = CheckpointStatus::Deleting;
        record.deleted_unix_ms = Some(now_unix_ms);
        record.error = None;
        self.upsert_checkpoint_async(&record).await
    }

    /// Lists up to `max_items` pending `deleting` checkpoints for `pool`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] on PostgreSQL error.
    pub async fn pending_checkpoint_deletes_async(
        &self,
        pool: &str,
        max_items: usize,
    ) -> Result<Vec<NodeCheckpointDeleteDispatch>, ControlError> {
        if max_items == 0 {
            return Ok(Vec::new());
        }
        let target_pool = normalize_pool_id(pool);
        let limit = i64::try_from(max_items).unwrap_or(64);
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT payload FROM mabox_checkpoints \
                 WHERE status = 'deleting' AND pool = $1 \
                 ORDER BY created_unix_ms ASC \
                 LIMIT $2",
            )
            .await
            .map_err(backend_err)?;
        let rows = client
            .query(&stmt, &[&target_pool, &limit])
            .await
            .map_err(backend_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let rec: CheckpointRecord = row
                .try_get::<_, Json<CheckpointRecord>>(0)
                .map_err(backend_err)?
                .0;
            let (target_node_id, local_only) = match rec.remote_state {
                crate::CheckpointRemoteState::LocalOnly { owner_node_id } => {
                    (Some(owner_node_id), true)
                }
                _ => (None, false),
            };
            out.push(NodeCheckpointDeleteDispatch {
                tenant: rec.tenant,
                source_sandbox: rec.sandbox,
                checkpoint_id: rec.checkpoint_id,
                pool: rec.pool,
                target_node_id,
                local_only,
            });
        }
        Ok(out)
    }

    /// Commits a worker [`CheckpointDeleteEvent`] onto `mabox_checkpoints`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] on PostgreSQL error.
    pub async fn apply_checkpoint_delete_event_async(
        &self,
        event: &CheckpointDeleteEvent,
    ) -> Result<Option<CheckpointRecord>, ControlError> {
        let client = self.get_client().await?;
        if event.deleted {
            let del_stmt = client
                .prepare_cached(
                    "DELETE FROM mabox_checkpoints \
                     WHERE tenant_id = $1 AND sandbox_id = $2 AND checkpoint_id = $3 \
                       AND status = 'deleting' \
                     RETURNING payload",
                )
                .await
                .map_err(backend_err)?;
            let Some(row) = client
                .query_opt(
                    &del_stmt,
                    &[&event.tenant, &event.source_sandbox, &event.checkpoint_id],
                )
                .await
                .map_err(backend_err)?
            else {
                if let Some(existing) = self
                    .get_checkpoint_async(
                        &event.tenant,
                        &event.source_sandbox,
                        &event.checkpoint_id,
                    )
                    .await?
                    && mabox_core::fsm::checkpoint::evaluate_checkpoint_delete_event(
                        existing.status.as_fsm_status(),
                        true,
                    )
                    .is_err()
                {
                    return Err(ControlError::InvalidNodeState(format!(
                        "cannot finalize delete for checkpoint {}/{}/{} in status {:?}",
                        event.tenant, event.source_sandbox, event.checkpoint_id, existing.status
                    )));
                }
                return Ok(None);
            };
            let mut removed: CheckpointRecord = row
                .try_get::<_, Json<CheckpointRecord>>(0)
                .map_err(backend_err)?
                .0;
            removed.deleted_unix_ms = Some(event.at_unix_ms);
            removed.error = None;
            let details = json!({
                "checkpoint_id": event.checkpoint_id,
                "gc_deleted_blobs": event.gc_deleted_blobs,
            });
            let _ = self
                .record_audit_async(
                    &event.tenant,
                    &event.source_sandbox,
                    "checkpoint.deleted",
                    &event.node_id,
                    event.at_unix_ms,
                    None,
                    &details,
                )
                .await?;
            emit_pg_notify_items_on_client(
                &client,
                PgNotifyChannel::Checkpoint,
                Some(self.replica_origin()),
                &[PgWakeItem::Checkpoint {
                    tenant: event.tenant.clone(),
                    sandbox: event.source_sandbox.clone(),
                    checkpoint_id: event.checkpoint_id.clone(),
                }],
            )
            .await;
            Ok(Some(removed))
        } else {
            let Some(mut rec) = self
                .get_checkpoint_async(&event.tenant, &event.source_sandbox, &event.checkpoint_id)
                .await?
            else {
                return Ok(None);
            };
            match mabox_core::fsm::checkpoint::evaluate_checkpoint_delete_event(
                rec.status.as_fsm_status(),
                false,
            ) {
                Ok(mabox_core::fsm::checkpoint::CheckpointDeleteOutcome::KeepDeletingWithError) => {
                    rec.error.clone_from(&event.error);
                    Ok(Some(self.upsert_checkpoint_async(&rec).await?))
                }
                Ok(mabox_core::fsm::checkpoint::CheckpointDeleteOutcome::FinalizeDeleted)
                | Err(_) => Err(ControlError::InvalidNodeState(format!(
                    "cannot finalize delete for checkpoint {}/{}/{} in status {:?}",
                    event.tenant, event.source_sandbox, event.checkpoint_id, rec.status
                ))),
            }
        }
    }

    /// Commits a worker [`crate::CheckpointDurabilityEvent`] onto `mabox_checkpoints`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::Store`] on PostgreSQL error.
    #[allow(clippy::too_many_lines)]
    pub async fn apply_checkpoint_durability_event_async(
        &self,
        event: &crate::CheckpointDurabilityEvent,
    ) -> Result<Option<CheckpointRecord>, ControlError> {
        let existing = if event.tenant.is_empty() {
            let client = self.get_client().await?;
            let stmt = client
                .prepare_cached(
                    "SELECT payload FROM mabox_checkpoints \
                     WHERE sandbox_id = $1 AND checkpoint_id = $2 LIMIT 1",
                )
                .await
                .map_err(backend_err)?;
            let row = client
                .query_opt(&stmt, &[&event.source_sandbox, &event.checkpoint_id])
                .await
                .map_err(backend_err)?;
            match row {
                Some(row) => Some(
                    row.try_get::<_, Json<CheckpointRecord>>(0)
                        .map_err(backend_err)?
                        .0,
                ),
                None => return Ok(None),
            }
        } else {
            self.get_checkpoint_async(&event.tenant, &event.source_sandbox, &event.checkpoint_id)
                .await?
        };
        let mut rec = if let Some(existing) = existing {
            if existing.status == CheckpointStatus::Deleting {
                return Err(ControlError::InvalidNodeState(format!(
                    "cannot update durability for deleting checkpoint {}/{}/{}",
                    existing.tenant, existing.sandbox, existing.checkpoint_id
                )));
            }
            existing
        } else {
            let client = self.get_client().await?;
            let inflight_stmt = client
                .prepare_cached(
                    "SELECT kind, command FROM mabox_operations \
                     WHERE tenant_id = $1 AND sandbox_id = $2 \
                       AND phase IN ('Pending', 'Running') \
                       AND kind IN ('Pause', 'Snapshot', 'LiveDiskSnapshot') \
                     LIMIT 1",
                )
                .await
                .map_err(backend_err)?;
            let inflight_row = client
                .query_opt(&inflight_stmt, &[&event.tenant, &event.source_sandbox])
                .await
                .map_err(backend_err)?;
            let deleted_stmt = client
                .prepare_cached(
                    "SELECT 1 FROM mabox_audit_events \
                     WHERE tenant_id = $1 AND sandbox_id = $2 \
                       AND action = 'checkpoint.deleted' \
                       AND details->>'checkpoint_id' = $3 \
                     LIMIT 1",
                )
                .await
                .map_err(backend_err)?;
            let already_deleted = client
                .query_opt(
                    &deleted_stmt,
                    &[&event.tenant, &event.source_sandbox, &event.checkpoint_id],
                )
                .await
                .map_err(backend_err)?
                .is_some();
            let Some(inflight_row) = inflight_row else {
                return Ok(None);
            };
            if already_deleted {
                return Ok(None);
            }
            let inflight_kind: String = inflight_row.try_get(0).map_err(backend_err)?;
            let inflight_cmd: Option<Json<NodeCommandKind>> =
                inflight_row.try_get(1).map_err(backend_err)?;
            let snapshot_kind = if inflight_kind == "LiveDiskSnapshot" {
                CheckpointKind::DiskOnly
            } else {
                CheckpointKind::FullMemoryAndDisk
            };
            let metadata = extract_live_disk_snapshot_metadata(inflight_cmd.as_ref().map(|j| &j.0));
            let pool_stmt = client
                .prepare_cached(
                    "SELECT COALESCE(NULLIF(BTRIM(policy->>'pool'), ''), 'default') \
                     FROM mabox_sandboxes WHERE tenant_id = $1 AND sandbox_id = $2",
                )
                .await
                .map_err(backend_err)?;
            let pool = client
                .query_opt(&pool_stmt, &[&event.tenant, &event.source_sandbox])
                .await
                .map_err(backend_err)?
                .and_then(|r| r.try_get::<_, String>(0).ok())
                .unwrap_or_else(crate::default_pool_id);
            CheckpointRecord {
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
                error: None,
                remote_state: event.remote_state.clone(),
                durable_unix_ms: event.remote_state.is_durable().then_some(event.at_unix_ms),
                snapshot_kind,
                metadata,
                attestation: None,
            }
        };
        match mabox_core::fsm::checkpoint::evaluate_checkpoint_durability_transition(
            rec.status.as_fsm_status(),
            rec.durable_unix_ms.is_some(),
            event.remote_state.as_fsm_kind(),
        ) {
            Err(_) => {
                return Err(ControlError::InvalidNodeState(format!(
                    "cannot update durability for deleting checkpoint {}/{}/{}",
                    rec.tenant, rec.sandbox, rec.checkpoint_id
                )));
            }
            Ok(mabox_core::fsm::checkpoint::DurabilityTransition::IgnoreMonotonicRegression) => {
                return Ok(Some(rec));
            }
            Ok(mabox_core::fsm::checkpoint::DurabilityTransition::Apply) => {}
        }
        rec.remote_state = event.remote_state.clone();
        match &event.remote_state {
            crate::CheckpointRemoteState::Durable => {
                rec.durable_unix_ms = Some(event.at_unix_ms);
                rec.error = None;
            }
            crate::CheckpointRemoteState::Failed { reason } => {
                rec.error = Some(reason.clone());
            }
            crate::CheckpointRemoteState::Uploading { owner_node_id }
            | crate::CheckpointRemoteState::LocalOnly { owner_node_id } => {
                if rec.node_id.is_none() {
                    rec.node_id = Some(owner_node_id.clone());
                }
            }
        }
        let saved = self.upsert_checkpoint_async(&rec).await?;
        if !matches!(
            event.remote_state,
            crate::CheckpointRemoteState::Uploading { .. }
        ) {
            let action = match &event.remote_state {
                crate::CheckpointRemoteState::Durable => "checkpoint.durable",
                crate::CheckpointRemoteState::LocalOnly { .. } => "checkpoint.local_only",
                crate::CheckpointRemoteState::Failed { .. } => "checkpoint.upload_failed",
                crate::CheckpointRemoteState::Uploading { .. } => unreachable!(),
            };
            let details = json!({
                "checkpoint_id": event.checkpoint_id,
                "remote_state": event.remote_state,
            });
            let _ = self
                .record_audit_async(
                    &saved.tenant,
                    &event.source_sandbox,
                    action,
                    &event.node_id,
                    event.at_unix_ms,
                    None,
                    &details,
                )
                .await?;
        }
        Ok(Some(saved))
    }

    /// Creates a new scoped API key record (hash-only) in `mabox_api_keys`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation, duplicate `key_id`, or PostgreSQL failure.
    pub async fn create_api_key_async(
        &self,
        record: &ApiKeyRecord,
    ) -> Result<ApiKeyRecord, ControlError> {
        validate_api_key_record(record)?;
        let client = self.get_client().await?;
        let created_i64 = u64_to_i64(record.created_unix_ms, "api_key.created_unix_ms")?;
        let stmt = client
            .prepare_cached(
                "INSERT INTO mabox_api_keys (key_id, tenant_id, role, created_unix_ms, payload) \
                 VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT (key_id) DO NOTHING \
                 RETURNING key_id",
            )
            .await
            .map_err(backend_err)?;
        let row = client
            .query_opt(
                &stmt,
                &[
                    &record.key_id,
                    &record.tenant,
                    &record.role.as_str(),
                    &created_i64,
                    &Json(record),
                ],
            )
            .await
            .map_err(backend_err)?;
        if row.is_none() {
            return Err(ControlError::InvalidNodeState(format!(
                "api key {} already exists",
                record.key_id
            )));
        }
        let details = json!({
            "key_id": record.key_id,
            "role": record.role.as_str(),
            "tenant": record.tenant,
        });
        if let Some(sink) = self.external_audit_sink() {
            sink.emit_background(AuditEvent {
                event_id: String::new(),
                at_unix_ms: record.created_unix_ms,
                tenant: record.tenant.clone(),
                sandbox: record.key_id.clone(),
                action: "api_key.created".to_owned(),
                actor: "control-plane".to_owned(),
                operation_id: None,
                details,
            });
        } else {
            let audit_stmt = client
                .prepare_cached(
                    "INSERT INTO mabox_audit_events \
                     (insert_order, event_id, at_unix_ms, tenant_id, sandbox_id, action, actor, operation_id, details) \
                     VALUES (nextval('mabox_order_seq'), 'audit-' || nextval('mabox_control_seq'), $1, $2, $3, 'api_key.created', 'control-plane', NULL, $4)",
                )
                .await
                .map_err(backend_err)?;
            client
                .execute(
                    &audit_stmt,
                    &[
                        &created_i64,
                        &record.tenant,
                        &record.key_id,
                        &Json(&details),
                    ],
                )
                .await
                .map_err(backend_err)?;
        }
        Ok(record.clone())
    }

    /// Looks up one API key record by `key_id` from `mabox_api_keys`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on PostgreSQL failure.
    pub async fn get_api_key_async(
        &self,
        key_id: &str,
    ) -> Result<Option<ApiKeyRecord>, ControlError> {
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached("SELECT payload FROM mabox_api_keys WHERE key_id = $1")
            .await
            .map_err(backend_err)?;
        let row = client
            .query_opt(&stmt, &[&key_id])
            .await
            .map_err(backend_err)?;
        row.map(|r| {
            let payload: Json<ApiKeyRecord> = r.try_get(0).map_err(backend_err)?;
            Ok(payload.0)
        })
        .transpose()
    }

    /// Lists API key records from `mabox_api_keys`, optionally filtered by `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on PostgreSQL failure.
    pub async fn list_api_keys_async(
        &self,
        tenant: Option<&str>,
    ) -> Result<Vec<ApiKeyRecord>, ControlError> {
        let client = self.get_client().await?;
        let rows = if let Some(t) = tenant {
            let stmt = client
                .prepare_cached(
                    "SELECT payload FROM mabox_api_keys WHERE tenant_id = $1 \
                     ORDER BY created_unix_ms DESC, key_id ASC",
                )
                .await
                .map_err(backend_err)?;
            client.query(&stmt, &[&t]).await.map_err(backend_err)?
        } else {
            let stmt = client
                .prepare_cached(
                    "SELECT payload FROM mabox_api_keys ORDER BY created_unix_ms DESC, key_id ASC",
                )
                .await
                .map_err(backend_err)?;
            client.query(&stmt, &[]).await.map_err(backend_err)?
        };
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: Json<ApiKeyRecord> = row.try_get(0).map_err(backend_err)?;
            out.push(payload.0);
        }
        Ok(out)
    }

    /// Revokes and removes a persisted API key from `mabox_api_keys`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation or PostgreSQL failure.
    pub async fn revoke_api_key_async(
        &self,
        key_id: &str,
        now_unix_ms: u64,
    ) -> Result<Option<ApiKeyRecord>, ControlError> {
        validate_api_key_id(key_id)?;
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached("DELETE FROM mabox_api_keys WHERE key_id = $1 RETURNING payload")
            .await
            .map_err(backend_err)?;
        let Some(row) = client
            .query_opt(&stmt, &[&key_id])
            .await
            .map_err(backend_err)?
        else {
            return Ok(None);
        };
        let payload: Json<ApiKeyRecord> = row.try_get(0).map_err(backend_err)?;
        let mut removed = payload.0;
        removed.revoked = true;
        let now_i64 = u64_to_i64(now_unix_ms, "api_key.revoked_at")?;
        let details = json!({
            "key_id": removed.key_id,
            "role": removed.role.as_str(),
            "tenant": removed.tenant,
        });
        if let Some(sink) = self.external_audit_sink() {
            sink.emit_background(AuditEvent {
                event_id: String::new(),
                at_unix_ms: now_unix_ms,
                tenant: removed.tenant.clone(),
                sandbox: removed.key_id.clone(),
                action: "api_key.revoked".to_owned(),
                actor: "control-plane".to_owned(),
                operation_id: None,
                details,
            });
        } else {
            let audit_stmt = client
                .prepare_cached(
                    "INSERT INTO mabox_audit_events \
                     (insert_order, event_id, at_unix_ms, tenant_id, sandbox_id, action, actor, operation_id, details) \
                     VALUES (nextval('mabox_order_seq'), 'audit-' || nextval('mabox_control_seq'), $1, $2, $3, 'api_key.revoked', 'control-plane', NULL, $4)",
                )
                .await
                .map_err(backend_err)?;
            client
                .execute(
                    &audit_stmt,
                    &[&now_i64, &removed.tenant, &removed.key_id, &Json(&details)],
                )
                .await
                .map_err(backend_err)?;
        }
        Ok(Some(removed))
    }

    /// Async lock-free `reconcile_autopause`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when pausing a candidate fails.
    pub async fn reconcile_autopause_async(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<OperationRef>, ControlError> {
        let (active_ingress, in_flight_ops) = {
            let client = self.get_client().await?;
            let min_hb = i64::try_from(now_unix_ms.saturating_sub(60_000)).unwrap_or(i64::MAX);
            let stmt = client
                .prepare_cached(
                    "SELECT node_id, active_ingress_sandboxes \
                     FROM mabox_nodes \
                     WHERE last_heartbeat_unix_ms >= $1",
                )
                .await
                .map_err(backend_err)?;
            let rows = client.query(&stmt, &[&min_hb]).await.map_err(backend_err)?;
            let mut ingress_set: HashSet<(String, String)> = HashSet::new();
            for row in rows {
                let node_id: String = row.try_get(0).map_err(backend_err)?;
                let ids: Json<Vec<String>> = row.try_get(1).map_err(backend_err)?;
                for sb_id in ids.0 {
                    ingress_set.insert((node_id.clone(), sb_id));
                }
            }
            let op_stmt = client
                .prepare_cached(
                    "SELECT o.tenant_id, o.sandbox_id \
                     FROM mabox_operations o \
                     INNER JOIN mabox_sandboxes s \
                         ON s.tenant_id = o.tenant_id AND s.sandbox_id = o.sandbox_id \
                     WHERE o.phase IN ('Pending', 'Running') \
                       AND o.generation = s.runtime_generation \
                       AND o.fence_token = s.fence_token",
                )
                .await
                .map_err(backend_err)?;
            let op_rows = client.query(&op_stmt, &[]).await.map_err(backend_err)?;
            let mut op_set: HashSet<(String, String)> = HashSet::new();
            for row in op_rows {
                let tenant: String = row.try_get(0).map_err(backend_err)?;
                let sandbox: String = row.try_get(1).map_err(backend_err)?;
                op_set.insert((tenant, sandbox));
            }
            (ingress_set, op_set)
        };
        let candidates = self.autopause_due_records_async(now_unix_ms).await?;
        let mut operations = Vec::new();
        for sandbox in candidates {
            let Some(assigned_node) = sandbox.assigned_node.as_ref() else {
                continue;
            };
            if sandbox.desired != DesiredState::Running
                || active_ingress.contains(&(
                    assigned_node.as_str().to_owned(),
                    sandbox.key.sandbox.as_str().to_owned(),
                ))
                || in_flight_ops.contains(&(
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
            match self
                .request_node_command_async(
                    &sandbox.key,
                    sandbox.revision,
                    &idempotency_key,
                    OperationKind::Snapshot,
                    DesiredState::Paused,
                    &NodeCommandKind::Snapshot { checkpoint_id },
                )
                .await
            {
                Ok(op) => operations.push(op),
                Err(ControlError::RevisionConflict { .. } | ControlError::InvalidNodeState(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(operations)
    }

    /// Async lock-free `expired_leases_due` returning public [`SandboxRecord`]s.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on backend or decoding failure.
    pub async fn expired_leases_due_records_async(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<SandboxRecord>, ControlError> {
        self.expired_leases_due_async(now_unix_ms)
            .await?
            .iter()
            .map(PersistedSandbox::to_public)
            .collect()
    }

    /// Async lock-free hard-TTL lease reclamation.
    ///
    /// Assigned running/paused sandboxes are converted into idempotent
    /// `Destroy` commands; unassigned sandboxes are stopped directly in 1 RTT.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on persistence failure.
    pub async fn reconcile_expired_leases_async(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<OperationRef>, ControlError> {
        let candidates = self.expired_leases_due_records_async(now_unix_ms).await?;
        let mut operations = Vec::new();
        for sandbox in candidates {
            if sandbox.desired == DesiredState::Stopped {
                continue;
            }
            let idempotency_key = IdempotencyKey::new(format!(
                "lease-expire-{}-g{}-f{}",
                sandbox.key.sandbox, sandbox.runtime_generation, sandbox.fence_token
            ))?;
            if sandbox.assigned_node.is_some()
                && matches!(
                    sandbox.observed,
                    mabox_core::SandboxState::Running
                        | mabox_core::SandboxState::Paused
                        | mabox_core::SandboxState::Dormant
                )
            {
                match self
                    .request_node_command_async(
                        &sandbox.key,
                        sandbox.revision,
                        &idempotency_key,
                        OperationKind::Destroy,
                        DesiredState::Stopped,
                        &NodeCommandKind::Destroy,
                    )
                    .await
                {
                    Ok(op) => operations.push(op),
                    Err(
                        ControlError::RevisionConflict { .. } | ControlError::InvalidNodeState(_),
                    ) => {}
                    Err(error) => return Err(error),
                }
            } else {
                let client = self.get_client().await?;
                let ext = self.external_audit_sink();
                if let Some(op) = normalized_ops::op_expire_unassigned_sandbox(
                    &client,
                    &sandbox.key,
                    sandbox.revision,
                    &idempotency_key,
                    ext.as_deref(),
                )
                .await?
                {
                    operations.push(op);
                }
            }
        }
        Ok(operations)
    }

    /// Counts non-terminal sandboxes belonging to `tenant` for quota admission.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot be queried.
    pub async fn active_sandbox_count_async(&self, tenant: &str) -> Result<u64, StoreError> {
        let client = self.get_client().await?;
        let stmt = client
            .prepare_cached(
                "SELECT count(*)::bigint FROM mabox_sandboxes \
                 WHERE tenant_id = $1 AND observed NOT IN ('Stopped', 'Failed')",
            )
            .await
            .map_err(backend_err)?;
        let count: i64 = client
            .query_one(&stmt, &[&tenant])
            .await
            .map_err(backend_err)?
            .try_get(0)
            .map_err(backend_err)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Reclaims up to `max_rows` aged historical operations and audit events
    /// in bounded lock-free CTE batches.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when PostgreSQL cannot execute the prune batch.
    pub async fn prune_history_async(
        &self,
        audit_before_unix_ms: Option<u64>,
        ops_before_unix_ms: Option<u64>,
        max_rows: u64,
    ) -> Result<PruneStats, StoreError> {
        let client = self.get_client().await?;
        normalized_ops::op_prune_history(
            &client,
            audit_before_unix_ms,
            ops_before_unix_ms,
            max_rows,
        )
        .await
    }

    /// Async lock-free node poll returning pending commands and execs.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on backend failure.
    pub async fn pending_dispatches_async(
        &self,
        node: &NodeId,
    ) -> Result<(Vec<NodeDispatch>, Vec<NodeExecDispatch>), ControlError> {
        let (cmd_rows, exec_rows) = tokio::try_join!(
            self.pending_node_commands_async(node),
            self.pending_node_execs_async(node)
        )?;
        let commands = cmd_rows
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
            .collect::<Result<Vec<_>, ControlError>>()?;
        let execs = exec_rows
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
            .collect();
        Ok((commands, execs))
    }

    /// Loads the authoritative Serverless Service snapshot (`mabox_services`,
    /// `mabox_service_domains`, `mabox_service_revisions`, `mabox_service_replicas`)
    /// directly from PostgreSQL (O(1) short-circuit when no services exist).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on PostgreSQL error.
    pub async fn load_service_store_state_async(
        &self,
    ) -> Result<crate::ServiceStoreState, StoreError> {
        let mut client = self.get_client().await?;
        crate::normalized_services::pg_load_service_store_state(&mut client).await
    }

    /// Allocates one cluster-unique replica sequence number from PostgreSQL's
    /// `mabox_control_seq` sequence so concurrent active-active replicas never
    /// collide on service replica sandbox IDs.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on PostgreSQL error.
    pub async fn next_service_replica_seq_async(&self) -> Result<u64, StoreError> {
        let client = self.get_client().await?;
        crate::normalized_services::pg_next_service_replica_seq(&client).await
    }

    /// Creates or updates a Serverless [`crate::ServiceRecord`] (and optional
    /// initial [`crate::ServiceRevision`]) atomically in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation, domain collision, or DB error.
    pub async fn upsert_service_async(
        &self,
        service: &crate::ServiceRecord,
        initial_revision: Option<&crate::ServiceRevision>,
        now_unix_ms: u64,
    ) -> Result<(crate::ServiceRecord, Option<crate::ServiceRevision>), ControlError> {
        let mut client = self.get_client().await?;
        crate::normalized_services::pg_upsert_service(
            &mut client,
            service,
            initial_revision,
            now_unix_ms,
        )
        .await
    }

    /// Fetches one Serverless [`crate::ServiceRecord`] from PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn get_service_async(
        &self,
        tenant: &str,
        service_id: &str,
    ) -> Result<Option<crate::ServiceRecord>, ControlError> {
        let mut client = self.get_client().await?;
        crate::normalized_services::pg_get_service(&mut client, tenant, service_id).await
    }

    /// Lists Serverless [`crate::ServiceRecord`]s directly from PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn list_services_async(
        &self,
        tenant: Option<&str>,
    ) -> Result<Vec<crate::ServiceRecord>, ControlError> {
        let mut client = self.get_client().await?;
        crate::normalized_services::pg_list_services(&mut client, tenant).await
    }

    /// Lists immutable [`crate::ServiceRevision`]s for `(tenant, service_id)` in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn list_service_revisions_async(
        &self,
        tenant: &str,
        service_id: &str,
    ) -> Result<Vec<crate::ServiceRevision>, ControlError> {
        let client = self.get_client().await?;
        crate::normalized_services::pg_list_service_revisions(&client, tenant, service_id).await
    }

    /// Lists managed [`crate::ServiceReplica`]s for `(tenant, service_id)` in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn list_service_replicas_async(
        &self,
        tenant: &str,
        service_id: &str,
    ) -> Result<Vec<crate::ServiceReplica>, ControlError> {
        let client = self.get_client().await?;
        crate::normalized_services::pg_list_service_replicas(&client, tenant, service_id).await
    }

    /// Atomically deletes a service and its domains, revisions, and replicas in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn delete_service_async(
        &self,
        tenant: &str,
        service_id: &str,
    ) -> Result<Option<crate::ServiceRecord>, ControlError> {
        let mut client = self.get_client().await?;
        crate::normalized_services::pg_delete_service(&mut client, tenant, service_id).await
    }

    /// Publishes an immutable [`crate::ServiceRevision`] directly to PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation, immutability conflict, or DB error.
    pub async fn publish_service_revision_async(
        &self,
        revision: &crate::ServiceRevision,
        now_unix_ms: u64,
    ) -> Result<crate::ServiceRevision, ControlError> {
        let mut client = self.get_client().await?;
        crate::normalized_services::pg_publish_service_revision(&mut client, revision, now_unix_ms)
            .await
    }

    /// Atomically updates traffic weights for a service in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation or DB error.
    pub async fn set_service_traffic_async(
        &self,
        tenant: &str,
        service_id: &str,
        targets: &[crate::TrafficTarget],
        now_unix_ms: u64,
    ) -> Result<crate::ServiceRecord, ControlError> {
        let mut client = self.get_client().await?;
        crate::normalized_services::pg_set_service_traffic(
            &mut client,
            tenant,
            service_id,
            targets,
            now_unix_ms,
        )
        .await
    }

    /// Atomically promotes a new immutable [`crate::ServiceRevision`] with
    /// weighted/canary traffic cutover directly in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on tenant mismatch, validation, or DB error.
    #[allow(clippy::too_many_arguments)]
    pub async fn promote_service_revision_with_traffic_async(
        &self,
        caller_tenant: &mabox_core::fsm::TenantScope,
        service_defaults: &crate::ServiceRecord,
        revision: &crate::ServiceRevision,
        canary_percent: Option<u8>,
        replace_domains: bool,
        now_unix_ms: u64,
    ) -> Result<(crate::ServiceRecord, crate::ServiceRevision), ControlError> {
        let mut client = self.get_client().await?;
        crate::normalized_services::pg_promote_service_revision_with_traffic(
            &mut client,
            caller_tenant,
            service_defaults,
            revision,
            canary_percent,
            replace_domains,
            now_unix_ms,
        )
        .await
    }

    /// Validates that requested custom domains are syntactically valid and not
    /// owned by another service in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on malformed domain, collision, or DB error.
    pub async fn validate_service_domains_available_async(
        &self,
        tenant: &str,
        service_id: &str,
        domains: &[String],
    ) -> Result<(), ControlError> {
        let client = self.get_client().await?;
        crate::normalized_services::pg_validate_service_domains_available(
            &client, tenant, service_id, domains,
        )
        .await
    }

    /// Upserts a managed [`crate::ServiceReplica`] directly in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing revision, sandbox conflict, or DB error.
    pub async fn upsert_service_replica_async(
        &self,
        replica: &crate::ServiceReplica,
        now_unix_ms: u64,
    ) -> Result<crate::ServiceReplica, ControlError> {
        let mut client = self.get_client().await?;
        crate::normalized_services::pg_upsert_service_replica(&mut client, replica, now_unix_ms)
            .await
    }

    /// Updates a replica's health/node/isolation directly in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_service_replica_health_async(
        &self,
        tenant: &str,
        sandbox_id: &str,
        health_state: crate::ReplicaHealthState,
        node_id: Option<&str>,
        isolation_class: Option<crate::IsolationClass>,
        now_unix_ms: u64,
    ) -> Result<Option<crate::ServiceReplica>, ControlError> {
        let mut client = self.get_client().await?;
        crate::normalized_services::pg_update_service_replica_health(
            &mut client,
            tenant,
            sandbox_id,
            health_state,
            node_id,
            isolation_class,
            now_unix_ms,
        )
        .await
    }

    /// Records non-parked live activity for a managed replica in PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn record_service_replica_activity_async(
        &self,
        tenant: &str,
        sandbox_id: &str,
        active_non_parked: u64,
        waking: u64,
        now_unix_ms: u64,
    ) -> Result<bool, ControlError> {
        let client = self.get_client().await?;
        crate::normalized_services::pg_record_service_replica_activity(
            &client,
            tenant,
            sandbox_id,
            active_non_parked,
            waking,
            now_unix_ms,
        )
        .await
    }

    /// Removes one managed replica from PostgreSQL and bumps `route_version`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn remove_service_replica_async(
        &self,
        tenant: &str,
        sandbox_id: &str,
        now_unix_ms: u64,
    ) -> Result<Option<crate::ServiceReplica>, ControlError> {
        let mut client = self.get_client().await?;
        crate::normalized_services::pg_remove_service_replica(
            &mut client,
            tenant,
            sandbox_id,
            now_unix_ms,
        )
        .await
    }

    /// Resolves a public `Host` header into a versioned
    /// [`crate::ServiceRouteSnapshot`] directly from PostgreSQL.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on DB error.
    pub async fn resolve_service_route_async(
        &self,
        raw_host: &str,
    ) -> Result<Option<crate::ServiceRouteSnapshot>, ControlError> {
        let mut client = self.get_client().await?;
        crate::normalized_services::pg_resolve_service_route(&mut client, raw_host).await
    }
}

impl ControlStore for NormalizedPostgresStore {
    fn load(&self) -> Result<ControlState, StoreError> {
        self.block_on(self.load_async())
    }

    fn save(&mut self, state: &ControlState) -> Result<(), StoreError> {
        self.block_on(self.save_async(state))
    }

    fn commit(&mut self, before: &ControlState, after: &ControlState) -> Result<(), StoreError> {
        self.block_on(self.commit_async(before, after))
    }

    fn get_sandbox(&self, key: &SandboxKey) -> Result<Option<PersistedSandbox>, StoreError> {
        self.block_on(self.get_sandbox_async(key))
    }

    fn expired_leases_due(&self, now_unix_ms: u64) -> Result<Vec<PersistedSandbox>, StoreError> {
        self.block_on(self.expired_leases_due_async(now_unix_ms))
    }

    fn autopause_due(&self, now_unix_ms: u64) -> Result<Vec<PersistedSandbox>, StoreError> {
        self.block_on(self.autopause_due_async(now_unix_ms))
    }

    fn audit_events(&self) -> Result<Vec<AuditEvent>, StoreError> {
        self.block_on(self.audit_events_async())
    }

    fn pending_node_commands(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox)>, StoreError> {
        self.block_on(self.pending_node_commands_async(node))
    }

    fn pending_node_execs(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox, PersistedExecRequest)>, StoreError> {
        self.block_on(self.pending_node_execs_async(node))
    }

    fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<(PersistedOperation, Option<PersistedExecResult>)>, StoreError> {
        self.block_on(self.get_operation_async(operation_id))
    }

    fn check_ready(&self) -> Result<(), StoreError> {
        self.block_on(self.check_ready_async())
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
        self.block_on_control(self.record_audit_async(
            tenant,
            sandbox,
            action,
            actor,
            at_unix_ms,
            operation_id,
            details,
        ))
        .map(Some)
    }

    fn try_create_with_policy(
        &mut self,
        request: &CreateRequest,
        policy: &SandboxPolicy,
    ) -> Result<Option<OperationRef>, ControlError> {
        self.block_on_control(self.create_with_policy_async(request, policy))
            .map(Some)
    }

    fn try_heartbeat(
        &mut self,
        node: &NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        self.block_on_control(self.heartbeat_async(
            node,
            capacity_cpu,
            capacity_memory_mib,
            now_unix_ms,
        ))
        .map(Some)
    }

    fn try_heartbeat_with_metrics(
        &mut self,
        node: &NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        self.block_on_control(self.heartbeat_with_metrics_async(node, metrics, now_unix_ms))
            .map(Some)
    }

    fn try_exec(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        request: &ExecRequest,
    ) -> Result<Option<ExecOperationRef>, ControlError> {
        self.block_on_control(self.exec_async(key, expected_revision, idempotency_key, request))
            .map(Some)
    }

    fn try_apply_node_exec_result(
        &mut self,
        key: &SandboxKey,
        result: &NodeExecResult,
    ) -> Result<Option<ExecRecord>, ControlError> {
        self.block_on_control(self.apply_node_exec_result_async(key, result))
            .map(Some)
    }

    fn try_reconcile_node_restart(&mut self, node: &NodeId) -> Result<Option<u64>, ControlError> {
        self.block_on_control(self.reconcile_node_restart_async(node))
            .map(Some)
    }

    fn try_reconcile_node_restart_at(
        &mut self,
        node: &NodeId,
        at_unix_ms: u64,
    ) -> Result<Option<u64>, ControlError> {
        self.block_on_control(self.reconcile_node_restart_at_async(node, at_unix_ms))
            .map(Some)
    }

    fn try_reconcile_node_restart_preserving_at(
        &mut self,
        node: &NodeId,
        preserved_sandboxes: &HashSet<String>,
        at_unix_ms: u64,
    ) -> Result<Option<NodeRestartReconcileReport>, ControlError> {
        self.block_on_control(self.reconcile_node_restart_preserving_at_async(
            node,
            preserved_sandboxes,
            at_unix_ms,
        ))
        .map(Some)
    }

    fn try_list_sandboxes_page(
        &self,
        filter: &SandboxListFilter,
    ) -> Result<Option<SandboxListPage>, StoreError> {
        self.block_on_control(self.list_sandboxes_page_async(filter))
            .map(Some)
            .map_err(|err| StoreError::Backend(err.to_string()))
    }

    fn try_list_operations_page(
        &self,
        filter: &OperationListFilter,
    ) -> Result<Option<OperationListPage>, StoreError> {
        self.block_on_control(self.list_operations_page_async(filter))
            .map(Some)
            .map_err(|err| StoreError::Backend(err.to_string()))
    }

    fn try_assign_node(
        &mut self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
    ) -> Result<Option<NodeCommand>, ControlError> {
        self.block_on_control(self.assign_node_async(key, node, expected_revision, idempotency_key))
            .map(Some)
    }

    fn try_apply_node_event(
        &mut self,
        key: &SandboxKey,
        event: &NodeEvent,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        self.block_on_control(self.apply_node_event_async(key, event))
            .map(Some)
    }

    fn try_apply_node_event_at(
        &mut self,
        key: &SandboxKey,
        event: &NodeEvent,
        at_unix_ms: u64,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        self.block_on_control(self.apply_node_event_at_async(key, event, at_unix_ms))
            .map(Some)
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
        self.block_on_control(self.request_node_command_async(
            key,
            expected_revision,
            idempotency_key,
            kind,
            desired,
            command_kind,
        ))
        .map(Some)
    }

    fn try_renew_lease(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        self.block_on_control(self.renew_lease_async(
            key,
            expected_revision,
            extension_ms,
            now_unix_ms,
        ))
        .map(Some)
    }

    fn try_fork(
        &mut self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
    ) -> Result<Option<OperationRef>, ControlError> {
        self.block_on_control(self.fork_async(source, child, idempotency_key, now_unix_ms))
            .map(Some)
    }
}

async fn cas_control_meta(
    tx: &Transaction<'_>,
    version: i32,
    expected_revision: i64,
    new_revision: i64,
    next_sequence: i64,
    allow_initial_insert: bool,
) -> Result<(), StoreError> {
    let meta = tx
        .query_opt("SELECT revision FROM mabox_control_meta WHERE id = 1", &[])
        .await
        .map_err(backend_err)?;
    let rev_seq: i64 = tx
        .query_one(
            "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM mabox_revision_seq",
            &[],
        )
        .await
        .map_err(backend_err)?
        .try_get(0)
        .map_err(backend_err)?;

    if let Some(row) = meta {
        let meta_rev: i64 = row.try_get(0).map_err(backend_err)?;
        if meta_rev.max(rev_seq) != expected_revision {
            return Err(StoreError::Conflict);
        }
        let updated = tx
            .execute(
                "UPDATE mabox_control_meta \
                 SET version = $1, revision = $2, next_sequence = $3, updated_at = NOW() \
                 WHERE id = 1 AND revision = $4",
                &[&version, &new_revision, &next_sequence, &meta_rev],
            )
            .await
            .map_err(backend_err)?;
        if updated == 0 {
            return Err(StoreError::Conflict);
        }
    } else {
        let initial_empty = allow_initial_insert && rev_seq == 0;
        if !initial_empty && rev_seq != expected_revision {
            return Err(StoreError::Conflict);
        }
        let inserted = tx
            .execute(
                "INSERT INTO mabox_control_meta (id, version, revision, next_sequence) \
                 VALUES (1, $1, $2, $3) \
                 ON CONFLICT (id) DO NOTHING",
                &[&version, &new_revision, &next_sequence],
            )
            .await
            .map_err(backend_err)?;
        if inserted == 0 {
            return Err(StoreError::Conflict);
        }
    }
    Ok(())
}

async fn sync_sequences(tx: &Transaction<'_>, state: &ControlState) -> Result<(), StoreError> {
    let rev = u64_to_i64(state.store_revision, "store_revision")?;
    let seq = u64_to_i64(state.next_sequence, "next_sequence")?;
    let max_len = [
        state.sandboxes.len(),
        state.operations.len(),
        state.idempotency.len(),
        state.nodes.len(),
        state.exec_requests.len(),
        state.exec_results.len(),
        state.audit_events.len(),
    ]
    .into_iter()
    .max()
    .unwrap_or(0);
    let max_order = usize_to_i64(max_len, "order_seq")?;
    tx.execute(
        "SELECT setval('mabox_revision_seq', GREATEST($1::bigint, 1), $1::bigint > 0), \
                setval('mabox_control_seq', GREATEST($2::bigint, 1), $2::bigint > 0), \
                setval('mabox_order_seq', GREATEST($3::bigint, 1), $3::bigint > 0)",
        &[&rev, &seq, &max_order],
    )
    .await
    .map_err(backend_err)?;
    Ok(())
}

// Requires live PostgreSQL `Transaction<'_>` (covered by fvdd-deep Postgres TCK).
#[cfg_attr(mutants, mutants::skip)]
#[allow(clippy::too_many_lines)]
async fn load_state_in_transaction(tx: &Transaction<'_>) -> Result<ControlState, StoreError> {
    let meta = tx
        .query_opt(
            "SELECT version, revision, next_sequence FROM mabox_control_meta WHERE id = 1",
            &[],
        )
        .await
        .map_err(backend_err)?;
    let seq_row = tx
        .query_one(
            "SELECT \
                 (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM mabox_revision_seq), \
                 (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM mabox_control_seq)",
            &[],
        )
        .await
        .map_err(backend_err)?;
    let rev_seq = i64_to_u64(
        seq_row.try_get::<_, i64>(0).map_err(backend_err)?,
        "mabox_revision_seq",
    )?;
    let ctrl_seq = i64_to_u64(
        seq_row.try_get::<_, i64>(1).map_err(backend_err)?,
        "mabox_control_seq",
    )?;

    let (version, meta_rev, meta_seq) = if let Some(row) = meta {
        (
            i32_to_u32(row.try_get::<_, i32>(0).map_err(backend_err)?, "version")?,
            i64_to_u64(
                row.try_get::<_, i64>(1).map_err(backend_err)?,
                "store_revision",
            )?,
            i64_to_u64(
                row.try_get::<_, i64>(2).map_err(backend_err)?,
                "next_sequence",
            )?,
        )
    } else if rev_seq == 0 && ctrl_seq == 0 {
        return Ok(ControlState::default());
    } else {
        (STATE_VERSION, 0, 0)
    };

    let sandboxes = query_all(
        tx,
        &format!("SELECT {SELECT_SANDBOX_COLS} FROM mabox_sandboxes ORDER BY insert_order ASC"),
        |row| decode_sandbox(row, 0),
    )
    .await?;
    let operations = query_all(
        tx,
        &format!("SELECT {SELECT_OPERATION_COLS} FROM mabox_operations ORDER BY insert_order ASC"),
        |row| decode_operation(row, 0),
    )
    .await?;
    let idempotency = query_all(
        tx,
        "SELECT tenant_id, idempotency_key, operation_id \
         FROM mabox_idempotency_keys ORDER BY insert_order ASC",
        decode_idempotency,
    )
    .await?;
    let nodes = query_all(
        tx,
        "SELECT node_id, last_heartbeat_unix_ms, capacity_cpu, capacity_memory_mib, \
                physical_cpu, physical_memory_mib, host_memory_used_pct, host_cpu_used_pct, \
                preempting, pool, active_ingress_sandboxes, cached_artifacts, release_id, \
                agent_version, supported_compat_classes, lifecycle_state, drain_reason, \
                drain_deadline_unix_ms, reattach_capable, peer_advertise_addr, isolation_classes, capabilities, \
                capacity_cpu_millicores, capacity_gpus, gpu_model, gpu_vram_mib, \
                cuda_driver_version, gpu_arch, cuda_checkpoint_available, trusted_tenant_scope, availability_zone, node_role, host_zram, mesh_advertise_addr, attestation_public_key, surplus_telemetry \
         FROM mabox_nodes ORDER BY insert_order ASC",
        decode_node,
    )
    .await?;
    let exec_requests = query_all(
        tx,
        "SELECT operation_id, tenant_id, sandbox_id, request \
         FROM mabox_exec_requests ORDER BY insert_order ASC",
        |row| decode_exec_request(row, 0),
    )
    .await?;
    let exec_results = query_all(
        tx,
        "SELECT operation_id, request_id, stdout, stderr, exit_code, error, attestation \
         FROM mabox_exec_results ORDER BY insert_order ASC",
        |row| decode_exec_result(row, 0),
    )
    .await?;
    let audit_events = query_all(
        tx,
        "SELECT event_id, at_unix_ms, tenant_id, sandbox_id, \
                action, actor, operation_id, details \
         FROM mabox_audit_events ORDER BY insert_order ASC",
        decode_audit_event,
    )
    .await?;

    let autoscaler = match tx
        .query_opt(
            "SELECT lease_holder, lease_expires_at_unix_ms, idle_since_ms \
             FROM mabox_autoscaler_state WHERE id = 1",
            &[],
        )
        .await
        .map_err(backend_err)?
    {
        Some(row) => {
            let idle: Json<BTreeMap<String, u64>> = row.try_get(2).map_err(backend_err)?;
            crate::autoscaler::PersistedAutoscalerState {
                lease_holder: row.try_get(0).map_err(backend_err)?,
                lease_expires_at_unix_ms: i64_to_u64(
                    row.try_get::<_, i64>(1).map_err(backend_err)?,
                    "autoscaler.lease_expires_at_unix_ms",
                )?,
                idle_since_ms: idle.0,
            }
        }
        None => crate::autoscaler::PersistedAutoscalerState::default(),
    };

    let templates = query_all(
        tx,
        "SELECT payload FROM mabox_templates ORDER BY tenant_id ASC, template_id ASC",
        |row| {
            let payload: Json<TemplateRecord> = row.try_get(0).map_err(backend_err)?;
            Ok(payload.0)
        },
    )
    .await?;

    let checkpoints = query_all(
        tx,
        "SELECT payload FROM mabox_checkpoints ORDER BY created_unix_ms DESC, checkpoint_id ASC",
        |row| {
            let payload: Json<CheckpointRecord> = row.try_get(0).map_err(backend_err)?;
            Ok(payload.0)
        },
    )
    .await?;

    let api_keys = query_all(
        tx,
        "SELECT payload FROM mabox_api_keys ORDER BY created_unix_ms DESC, key_id ASC",
        |row| {
            let payload: Json<ApiKeyRecord> = row.try_get(0).map_err(backend_err)?;
            Ok(payload.0)
        },
    )
    .await?;

    let releases = query_all(
        tx,
        "SELECT payload FROM mabox_releases ORDER BY created_unix_ms DESC, release_id ASC",
        |row| {
            let payload: Json<crate::ReleaseManifest> = row.try_get(0).map_err(backend_err)?;
            Ok(payload.0)
        },
    )
    .await?;

    let rollouts = query_all(
        tx,
        "SELECT payload FROM mabox_rollouts ORDER BY updated_unix_ms DESC, rollout_id ASC",
        |row| {
            let payload: Json<crate::RolloutRecord> = row.try_get(0).map_err(backend_err)?;
            Ok(payload.0)
        },
    )
    .await?;

    let exchanges = query_all(
        tx,
        "SELECT payload FROM mabox_exchanges ORDER BY updated_unix_ms DESC, exchange_id ASC",
        |row| {
            let payload: Json<crate::ExchangeRecord> = row.try_get(0).map_err(backend_err)?;
            Ok(payload.0)
        },
    )
    .await?;

    let private_networks = query_all(
        tx,
        "SELECT payload FROM mabox_private_networks ORDER BY updated_unix_ms DESC, network_id ASC",
        |row| {
            let payload: Json<crate::PrivateNetworkRecord> = row.try_get(0).map_err(backend_err)?;
            Ok(payload.0)
        },
    )
    .await?;

    let volumes = query_all(
        tx,
        "SELECT payload FROM mabox_volumes ORDER BY updated_unix_ms DESC, volume_id ASC",
        |row| {
            let payload: Json<crate::VolumeRecord> = row.try_get(0).map_err(backend_err)?;
            Ok(payload.0)
        },
    )
    .await?;

    let svc_state = crate::normalized_services::pg_load_service_store_state_from_tx(tx).await?;

    let mut attestation_keys = Vec::new();
    for node in &nodes {
        if let Some(pk) = &node.attestation_public_key {
            crate::upsert_attestation_key_in_vec(&mut attestation_keys, pk.clone());
        }
    }

    Ok(ControlState {
        version,
        store_revision: meta_rev.max(rev_seq),
        sandboxes,
        operations,
        idempotency,
        nodes,
        exec_requests,
        exec_results,
        audit_events,
        autoscaler,
        templates,
        checkpoints,
        api_keys,
        releases,
        rollouts,
        services: svc_state.services,
        service_revisions: svc_state.revisions,
        service_replicas: svc_state.replicas,
        exchanges,
        private_networks,
        volumes,
        attestation_keys,
        next_sequence: meta_seq.max(ctrl_seq),
    })
}

async fn query_all<T>(
    tx: &Transaction<'_>,
    sql: &str,
    decode: impl Fn(&Row) -> Result<T, StoreError>,
) -> Result<Vec<T>, StoreError> {
    let stmt = tx.prepare_cached(sql).await.map_err(backend_err)?;
    tx.query(&stmt, &[])
        .await
        .map_err(backend_err)?
        .iter()
        .map(decode)
        .collect()
}

#[derive(Debug, Default)]
pub(crate) struct StateDelta<'a> {
    pub(crate) delete_sandboxes: Vec<(&'a str, &'a str)>,
    pub(crate) upsert_sandboxes: Vec<(usize, &'a PersistedSandbox)>,
    pub(crate) delete_operations: Vec<&'a str>,
    pub(crate) upsert_operations: Vec<(usize, &'a PersistedOperation)>,
    pub(crate) delete_idempotency: Vec<(&'a str, &'a str)>,
    pub(crate) upsert_idempotency: Vec<(usize, &'a PersistedIdempotency)>,
    pub(crate) delete_nodes: Vec<&'a str>,
    pub(crate) upsert_nodes: Vec<(usize, &'a PersistedNode)>,
    pub(crate) delete_exec_requests: Vec<&'a str>,
    pub(crate) upsert_exec_requests: Vec<(usize, &'a PersistedExecRequest)>,
    pub(crate) delete_exec_results: Vec<&'a str>,
    pub(crate) upsert_exec_results: Vec<(usize, &'a PersistedExecResult)>,
    pub(crate) delete_audit_events: Vec<&'a str>,
    pub(crate) upsert_audit_events: Vec<(usize, &'a AuditEvent)>,
}

pub(crate) fn compute_state_delta<'a>(
    before: &'a ControlState,
    after: &'a ControlState,
) -> StateDelta<'a> {
    let (delete_sandboxes, upsert_sandboxes) =
        diff_collection(&before.sandboxes, &after.sandboxes, |item| {
            (item.tenant.as_str(), item.sandbox.as_str())
        });
    let (delete_operations, upsert_operations) =
        diff_collection(&before.operations, &after.operations, |item| {
            item.id.as_str()
        });
    let (delete_idempotency, upsert_idempotency) =
        diff_collection(&before.idempotency, &after.idempotency, |item| {
            (item.tenant.as_str(), item.key.as_str())
        });
    let (delete_nodes, upsert_nodes) =
        diff_collection(&before.nodes, &after.nodes, |item| item.id.as_str());
    let (delete_exec_requests, upsert_exec_requests) =
        diff_collection(&before.exec_requests, &after.exec_requests, |item| {
            item.operation_id.as_str()
        });
    let (delete_exec_results, upsert_exec_results) =
        diff_collection(&before.exec_results, &after.exec_results, |item| {
            item.operation_id.as_str()
        });
    let (delete_audit_events, upsert_audit_events) = if after.audit_events.len()
        >= before.audit_events.len()
        && after.audit_events[..before.audit_events.len()] == before.audit_events[..]
    {
        (
            Vec::new(),
            after
                .audit_events
                .iter()
                .enumerate()
                .skip(before.audit_events.len())
                .collect(),
        )
    } else {
        diff_collection(&before.audit_events, &after.audit_events, |item| {
            item.event_id.as_str()
        })
    };

    StateDelta {
        delete_sandboxes,
        upsert_sandboxes,
        delete_operations,
        upsert_operations,
        delete_idempotency,
        upsert_idempotency,
        delete_nodes,
        upsert_nodes,
        delete_exec_requests,
        upsert_exec_requests,
        delete_exec_results,
        upsert_exec_results,
        delete_audit_events,
        upsert_audit_events,
    }
}

fn diff_collection<'a, T, K>(
    before: &'a [T],
    after: &'a [T],
    key_fn: impl Fn(&'a T) -> K,
) -> (Vec<K>, Vec<(usize, &'a T)>)
where
    T: PartialEq,
    K: Copy + Eq + std::hash::Hash,
{
    let mut before_index = HashMap::with_capacity(before.len());
    for (index, item) in before.iter().enumerate() {
        before_index.insert(key_fn(item), (index, item));
    }

    let mut seen = HashSet::with_capacity(after.len());
    let mut upserts = Vec::new();
    for (index, item) in after.iter().enumerate() {
        let key = key_fn(item);
        seen.insert(key);
        let unchanged = before_index
            .get(&key)
            .is_some_and(|(prev_idx, prev_item)| *prev_idx == index && *prev_item == item);
        if !unchanged {
            upserts.push((index, item));
        }
    }

    let mut deletes = Vec::new();
    for item in before {
        let key = key_fn(item);
        if !seen.contains(&key) {
            deletes.push(key);
        }
    }

    (deletes, upserts)
}

async fn apply_state_delta(tx: &Transaction<'_>, delta: &StateDelta<'_>) -> Result<(), StoreError> {
    apply_sandbox_delta(tx, &delta.delete_sandboxes, &delta.upsert_sandboxes).await?;
    apply_operation_delta(tx, &delta.delete_operations, &delta.upsert_operations).await?;
    apply_idempotency_delta(tx, &delta.delete_idempotency, &delta.upsert_idempotency).await?;
    apply_node_delta(tx, &delta.delete_nodes, &delta.upsert_nodes).await?;
    apply_exec_request_delta(tx, &delta.delete_exec_requests, &delta.upsert_exec_requests).await?;
    apply_exec_result_delta(tx, &delta.delete_exec_results, &delta.upsert_exec_results).await?;
    apply_audit_delta(tx, &delta.delete_audit_events, &delta.upsert_audit_events).await?;
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn apply_sandbox_delta(
    tx: &Transaction<'_>,
    deletes: &[(&str, &str)],
    upserts: &[(usize, &PersistedSandbox)],
) -> Result<(), StoreError> {
    for &(tenant, sandbox) in deletes {
        tx.execute(
            "DELETE FROM mabox_sandboxes WHERE tenant_id = $1 AND sandbox_id = $2",
            &[&tenant, &sandbox],
        )
        .await
        .map_err(backend_err)?;
    }
    for &(order, sandbox) in upserts {
        let desired = desired_state_to_str(sandbox.desired);
        let observed = sandbox_state_to_str(sandbox.observed);
        let runtime_generation = u64_to_i64(sandbox.runtime_generation, "runtime_generation")?;
        let fence_token = u64_to_i64(sandbox.fence_token, "fence_token")?;
        let checkpoint = sandbox.checkpoint.as_ref().map(Json);
        let lease_expires = sandbox
            .lease
            .expires_at_unix_ms
            .map(|value| u64_to_i64(value, "lease.expires_at_unix_ms"))
            .transpose()?;
        let lease_hard = sandbox
            .lease
            .hard_deadline_unix_ms
            .map(|value| u64_to_i64(value, "lease.hard_deadline_unix_ms"))
            .transpose()?;
        let lease_renewal = u64_to_i64(sandbox.lease.renewal_window_ms, "lease.renewal_window_ms")?;
        let revision = u64_to_i64(sandbox.revision, "sandbox.revision")?;
        let autopause_enabled = sandbox.policy.autopause.enabled;
        let autopause_idle_ttl = u64_to_i64(
            sandbox.policy.autopause.idle_ttl_ms,
            "policy.autopause.idle_ttl_ms",
        )?;
        let autopause_grace = u64_to_i64(
            sandbox.policy.autopause.grace_period_ms,
            "policy.autopause.grace_period_ms",
        )?;
        let autopause_due = autopause_due_at(sandbox);
        let last_activity = u64_to_i64(sandbox.last_activity_unix_ms, "last_activity_unix_ms")?;
        let insert_order = usize_to_i64(order, "sandbox.insert_order")?;
        let stmt = tx
            .prepare_cached(
                "INSERT INTO mabox_sandboxes (\
                     tenant_id, sandbox_id, spec, desired, observed, runtime_generation, \
                     fence_token, assigned_node, checkpoint, lease_expires_at_unix_ms, \
                     lease_hard_deadline_unix_ms, lease_renewal_window_ms, revision, \
                     autopause_enabled, autopause_idle_ttl_ms, autopause_grace_period_ms, \
                     autopause_due_at_unix_ms, policy, last_activity_unix_ms, pending_assignment, insert_order\
                 ) VALUES (\
                     $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, \
                     $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21\
                 ) \
                 ON CONFLICT (tenant_id, sandbox_id) DO UPDATE SET \
                     spec = EXCLUDED.spec, \
                     desired = EXCLUDED.desired, \
                     observed = EXCLUDED.observed, \
                     runtime_generation = EXCLUDED.runtime_generation, \
                     fence_token = EXCLUDED.fence_token, \
                     assigned_node = EXCLUDED.assigned_node, \
                     checkpoint = EXCLUDED.checkpoint, \
                     lease_expires_at_unix_ms = EXCLUDED.lease_expires_at_unix_ms, \
                     lease_hard_deadline_unix_ms = EXCLUDED.lease_hard_deadline_unix_ms, \
                     lease_renewal_window_ms = EXCLUDED.lease_renewal_window_ms, \
                     revision = EXCLUDED.revision, \
                     autopause_enabled = EXCLUDED.autopause_enabled, \
                     autopause_idle_ttl_ms = EXCLUDED.autopause_idle_ttl_ms, \
                     autopause_grace_period_ms = EXCLUDED.autopause_grace_period_ms, \
                     autopause_due_at_unix_ms = EXCLUDED.autopause_due_at_unix_ms, \
                     policy = EXCLUDED.policy, \
                     last_activity_unix_ms = EXCLUDED.last_activity_unix_ms, \
                     pending_assignment = EXCLUDED.pending_assignment, \
                     insert_order = EXCLUDED.insert_order",
            )
            .await
            .map_err(backend_err)?;
        tx.execute(
            &stmt,
            &[
                &sandbox.tenant,
                &sandbox.sandbox,
                &Json(&sandbox.spec),
                &desired,
                &observed,
                &runtime_generation,
                &fence_token,
                &sandbox.assigned_node,
                &checkpoint,
                &lease_expires,
                &lease_hard,
                &lease_renewal,
                &revision,
                &autopause_enabled,
                &autopause_idle_ttl,
                &autopause_grace,
                &autopause_due,
                &Json(&sandbox.policy),
                &last_activity,
                &sandbox.pending_assignment,
                &insert_order,
            ],
        )
        .await
        .map_err(backend_err)?;
    }
    Ok(())
}

async fn apply_operation_delta(
    tx: &Transaction<'_>,
    deletes: &[&str],
    upserts: &[(usize, &PersistedOperation)],
) -> Result<(), StoreError> {
    for &operation_id in deletes {
        tx.execute(
            "DELETE FROM mabox_operations WHERE operation_id = $1",
            &[&operation_id],
        )
        .await
        .map_err(backend_err)?;
    }
    for &(order, operation) in upserts {
        let kind = operation_kind_to_str(operation.kind);
        let phase = operation_phase_to_str(operation.phase);
        let generation = u64_to_i64(operation.generation, "operation.generation")?;
        let fence_token = u64_to_i64(operation.fence_token, "operation.fence_token")?;
        let command = operation.command.as_ref().map(Json);
        let insert_order = usize_to_i64(order, "operation.insert_order")?;
        let stmt = tx
            .prepare_cached(
                "INSERT INTO mabox_operations (\
                     operation_id, kind, tenant_id, sandbox_id, phase, \
                     generation, fence_token, command, error, insert_order\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
                 ON CONFLICT (operation_id) DO UPDATE SET \
                     kind = EXCLUDED.kind, \
                     tenant_id = EXCLUDED.tenant_id, \
                     sandbox_id = EXCLUDED.sandbox_id, \
                     phase = EXCLUDED.phase, \
                     generation = EXCLUDED.generation, \
                     fence_token = EXCLUDED.fence_token, \
                     command = EXCLUDED.command, \
                     error = EXCLUDED.error, \
                     insert_order = EXCLUDED.insert_order",
            )
            .await
            .map_err(backend_err)?;
        tx.execute(
            &stmt,
            &[
                &operation.id,
                &kind,
                &operation.tenant,
                &operation.sandbox,
                &phase,
                &generation,
                &fence_token,
                &command,
                &operation.error,
                &insert_order,
            ],
        )
        .await
        .map_err(backend_err)?;
    }
    Ok(())
}

async fn apply_idempotency_delta(
    tx: &Transaction<'_>,
    deletes: &[(&str, &str)],
    upserts: &[(usize, &PersistedIdempotency)],
) -> Result<(), StoreError> {
    for &(tenant, key) in deletes {
        tx.execute(
            "DELETE FROM mabox_idempotency_keys WHERE tenant_id = $1 AND idempotency_key = $2",
            &[&tenant, &key],
        )
        .await
        .map_err(backend_err)?;
    }
    for &(order, entry) in upserts {
        let insert_order = usize_to_i64(order, "idempotency.insert_order")?;
        let stmt = tx
            .prepare_cached(
                "INSERT INTO mabox_idempotency_keys (\
                     tenant_id, idempotency_key, operation_id, insert_order\
                 ) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (tenant_id, idempotency_key) DO UPDATE SET \
                     operation_id = EXCLUDED.operation_id, \
                     insert_order = EXCLUDED.insert_order",
            )
            .await
            .map_err(backend_err)?;
        tx.execute(
            &stmt,
            &[
                &entry.tenant,
                &entry.key,
                &entry.operation_id,
                &insert_order,
            ],
        )
        .await
        .map_err(backend_err)?;
    }
    Ok(())
}

// Requires live PostgreSQL `Transaction<'_>` (covered by fvdd-deep Postgres TCK).
#[cfg_attr(mutants, mutants::skip)]
#[allow(clippy::too_many_lines)]
async fn apply_node_delta(
    tx: &Transaction<'_>,
    deletes: &[&str],
    upserts: &[(usize, &PersistedNode)],
) -> Result<(), StoreError> {
    for &node_id in deletes {
        tx.execute("DELETE FROM mabox_nodes WHERE node_id = $1", &[&node_id])
            .await
            .map_err(backend_err)?;
    }
    for &(order, node) in upserts {
        let heartbeat = u64_to_i64(node.last_heartbeat_unix_ms, "node.last_heartbeat_unix_ms")?;
        let capacity_cpu = i64::from(node.capacity_cpu);
        let capacity_memory = u64_to_i64(node.capacity_memory_mib, "node.capacity_memory_mib")?;
        let physical_cpu = i64::from(node.physical_cpu);
        let physical_memory = u64_to_i64(node.physical_memory_mib, "node.physical_memory_mib")?;
        let host_mem_pct = i16::from(node.host_memory_used_pct);
        let host_cpu_pct = i16::from(node.host_cpu_used_pct);
        let preempting = node.preempting;
        let pool = node.pool_id();
        let active_ingress = Json(&node.active_ingress_sandboxes);
        let cached_artifacts = Json(&node.cached_artifacts);
        let release_id = node.release_id.as_str();
        let agent_version = node.agent_version.as_str();
        let supported_compat = Json(&node.supported_compat_classes);
        let lifecycle_state = node.lifecycle_state.as_str();
        let drain_deadline = node
            .drain_deadline_unix_ms
            .map(|v| u64_to_i64(v, "node.drain_deadline_unix_ms"))
            .transpose()?;
        let reattach_capable = node.reattach_capable;
        let peer_advertise_addr = node.peer_advertise_addr.as_deref().unwrap_or("");
        let mesh_advertise_addr = node.mesh_advertise_addr.as_deref().unwrap_or("");
        let normalized_isolation = if node.isolation_classes.is_empty() {
            Vec::new()
        } else {
            crate::normalize_isolation_classes(node.isolation_classes.clone())
        };
        let normalized_caps = if node.capabilities.is_empty() {
            Vec::new()
        } else {
            crate::normalize_runtime_capabilities(node.capabilities.clone())
        };
        let isolation_classes = Json(&normalized_isolation);
        let capabilities = Json(&normalized_caps);
        let capacity_cpu_millicores =
            u64_to_i64(node.capacity_cpu_millicores, "node.capacity_cpu_millicores")?;
        let capacity_gpus = i32::try_from(node.capacity_gpus).unwrap_or(i32::MAX);
        let gpu_vram_mib = i32::try_from(node.gpu_vram_mib).unwrap_or(i32::MAX);
        let cuda_checkpoint_available = node.cuda_checkpoint_available;
        let availability_zone = crate::normalize_availability_zone(node.availability_zone.clone());
        let node_role = node.role.as_str();
        let host_zram = node.host_zram.as_ref().map(Json);
        let surplus_telemetry = node.surplus_telemetry.as_ref().map(Json);
        let attestation_public_key = node.attestation_public_key.as_ref().map(Json);
        let insert_order = usize_to_i64(order, "node.insert_order")?;
        let stmt = tx
            .prepare_cached(
                "INSERT INTO mabox_nodes (\
                     node_id, last_heartbeat_unix_ms, capacity_cpu, \
                     capacity_memory_mib, physical_cpu, physical_memory_mib, \
                     host_memory_used_pct, host_cpu_used_pct, preempting, pool, active_ingress_sandboxes, \
                     cached_artifacts, release_id, agent_version, supported_compat_classes, lifecycle_state, \
                     drain_reason, drain_deadline_unix_ms, reattach_capable, peer_advertise_addr, \
                     isolation_classes, capabilities, capacity_cpu_millicores, capacity_gpus, \
                     gpu_model, gpu_vram_mib, cuda_driver_version, gpu_arch, cuda_checkpoint_available, trusted_tenant_scope, \
                     availability_zone, node_role, host_zram, mesh_advertise_addr, attestation_public_key, surplus_telemetry, insert_order\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34, $35, $36, $37) \
                 ON CONFLICT (node_id) DO UPDATE SET \
                     last_heartbeat_unix_ms = EXCLUDED.last_heartbeat_unix_ms, \
                     capacity_cpu = EXCLUDED.capacity_cpu, \
                     capacity_memory_mib = EXCLUDED.capacity_memory_mib, \
                     physical_cpu = EXCLUDED.physical_cpu, \
                     physical_memory_mib = EXCLUDED.physical_memory_mib, \
                     host_memory_used_pct = EXCLUDED.host_memory_used_pct, \
                     host_cpu_used_pct = EXCLUDED.host_cpu_used_pct, \
                     preempting = EXCLUDED.preempting, \
                     pool = EXCLUDED.pool, \
                     active_ingress_sandboxes = EXCLUDED.active_ingress_sandboxes, \
                     cached_artifacts = EXCLUDED.cached_artifacts, \
                     release_id = EXCLUDED.release_id, \
                     agent_version = EXCLUDED.agent_version, \
                     supported_compat_classes = EXCLUDED.supported_compat_classes, \
                     lifecycle_state = EXCLUDED.lifecycle_state, \
                     drain_reason = EXCLUDED.drain_reason, \
                     drain_deadline_unix_ms = EXCLUDED.drain_deadline_unix_ms, \
                     reattach_capable = EXCLUDED.reattach_capable, \
                     peer_advertise_addr = EXCLUDED.peer_advertise_addr, \
                     isolation_classes = EXCLUDED.isolation_classes, \
                     capabilities = EXCLUDED.capabilities, \
                     capacity_cpu_millicores = EXCLUDED.capacity_cpu_millicores, \
                     capacity_gpus = EXCLUDED.capacity_gpus, \
                     gpu_model = EXCLUDED.gpu_model, \
                     gpu_vram_mib = EXCLUDED.gpu_vram_mib, \
                     cuda_driver_version = EXCLUDED.cuda_driver_version, \
                     gpu_arch = EXCLUDED.gpu_arch, \
                     cuda_checkpoint_available = EXCLUDED.cuda_checkpoint_available, \
                     trusted_tenant_scope = EXCLUDED.trusted_tenant_scope, \
                     availability_zone = EXCLUDED.availability_zone, \
                     node_role = EXCLUDED.node_role, \
                     host_zram = EXCLUDED.host_zram, \
                     mesh_advertise_addr = EXCLUDED.mesh_advertise_addr, \
                     attestation_public_key = EXCLUDED.attestation_public_key, \
                     surplus_telemetry = EXCLUDED.surplus_telemetry, \
                     insert_order = EXCLUDED.insert_order",
            )
            .await
            .map_err(backend_err)?;
        tx.execute(
            &stmt,
            &[
                &node.id,
                &heartbeat,
                &capacity_cpu,
                &capacity_memory,
                &physical_cpu,
                &physical_memory,
                &host_mem_pct,
                &host_cpu_pct,
                &preempting,
                &pool,
                &active_ingress,
                &cached_artifacts,
                &release_id,
                &agent_version,
                &supported_compat,
                &lifecycle_state,
                &node.drain_reason,
                &drain_deadline,
                &reattach_capable,
                &peer_advertise_addr,
                &isolation_classes,
                &capabilities,
                &capacity_cpu_millicores,
                &capacity_gpus,
                &node.gpu_model,
                &gpu_vram_mib,
                &node.cuda_driver_version,
                &node.gpu_arch,
                &cuda_checkpoint_available,
                &node.trusted_tenant_scope,
                &availability_zone,
                &node_role,
                &host_zram,
                &mesh_advertise_addr,
                &attestation_public_key,
                &surplus_telemetry,
                &insert_order,
            ],
        )
        .await
        .map_err(backend_err)?;
    }
    Ok(())
}

async fn apply_exec_request_delta(
    tx: &Transaction<'_>,
    deletes: &[&str],
    upserts: &[(usize, &PersistedExecRequest)],
) -> Result<(), StoreError> {
    for &operation_id in deletes {
        tx.execute(
            "DELETE FROM mabox_exec_requests WHERE operation_id = $1",
            &[&operation_id],
        )
        .await
        .map_err(backend_err)?;
    }
    for &(order, request) in upserts {
        let insert_order = usize_to_i64(order, "exec_request.insert_order")?;
        let stmt = tx
            .prepare_cached(
                "INSERT INTO mabox_exec_requests (\
                     operation_id, tenant_id, sandbox_id, request, insert_order\
                 ) VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT (operation_id) DO UPDATE SET \
                     tenant_id = EXCLUDED.tenant_id, \
                     sandbox_id = EXCLUDED.sandbox_id, \
                     request = EXCLUDED.request, \
                     insert_order = EXCLUDED.insert_order",
            )
            .await
            .map_err(backend_err)?;
        tx.execute(
            &stmt,
            &[
                &request.operation_id,
                &request.tenant,
                &request.sandbox,
                &Json(&request.request),
                &insert_order,
            ],
        )
        .await
        .map_err(backend_err)?;
    }
    Ok(())
}

async fn apply_exec_result_delta(
    tx: &Transaction<'_>,
    deletes: &[&str],
    upserts: &[(usize, &PersistedExecResult)],
) -> Result<(), StoreError> {
    for &operation_id in deletes {
        tx.execute(
            "DELETE FROM mabox_exec_results WHERE operation_id = $1",
            &[&operation_id],
        )
        .await
        .map_err(backend_err)?;
    }
    for &(order, result) in upserts {
        let request_id = u64_to_i64(result.request_id, "exec_result.request_id")?;
        let insert_order = usize_to_i64(order, "exec_result.insert_order")?;
        let stdout = result.stdout.as_slice();
        let stderr = result.stderr.as_slice();
        let attestation = result.attestation.as_ref().map(Json);
        let stmt = tx
            .prepare_cached(
                "INSERT INTO mabox_exec_results (\
                     operation_id, request_id, stdout, stderr, \
                     exit_code, error, attestation, insert_order\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                 ON CONFLICT (operation_id) DO UPDATE SET \
                     request_id = EXCLUDED.request_id, \
                     stdout = EXCLUDED.stdout, \
                     stderr = EXCLUDED.stderr, \
                     exit_code = EXCLUDED.exit_code, \
                     error = EXCLUDED.error, \
                     attestation = EXCLUDED.attestation, \
                     insert_order = EXCLUDED.insert_order",
            )
            .await
            .map_err(backend_err)?;
        tx.execute(
            &stmt,
            &[
                &result.operation_id,
                &request_id,
                &stdout,
                &stderr,
                &result.exit_code,
                &result.error,
                &attestation,
                &insert_order,
            ],
        )
        .await
        .map_err(backend_err)?;
    }
    Ok(())
}

async fn apply_audit_delta(
    tx: &Transaction<'_>,
    deletes: &[&str],
    upserts: &[(usize, &AuditEvent)],
) -> Result<(), StoreError> {
    for &event_id in deletes {
        tx.execute(
            "DELETE FROM mabox_audit_events WHERE event_id = $1",
            &[&event_id],
        )
        .await
        .map_err(backend_err)?;
    }
    for &(order, event) in upserts {
        let at_unix_ms = u64_to_i64(event.at_unix_ms, "audit_event.at_unix_ms")?;
        let insert_order = usize_to_i64(order, "audit_event.insert_order")?;
        let stmt = tx
            .prepare_cached(
                "INSERT INTO mabox_audit_events (\
                     event_id, at_unix_ms, tenant_id, sandbox_id, \
                     action, actor, operation_id, details, insert_order\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
                 ON CONFLICT (event_id) DO UPDATE SET \
                     at_unix_ms = EXCLUDED.at_unix_ms, \
                     tenant_id = EXCLUDED.tenant_id, \
                     sandbox_id = EXCLUDED.sandbox_id, \
                     action = EXCLUDED.action, \
                     actor = EXCLUDED.actor, \
                     operation_id = EXCLUDED.operation_id, \
                     details = EXCLUDED.details, \
                     insert_order = EXCLUDED.insert_order",
            )
            .await
            .map_err(backend_err)?;
        tx.execute(
            &stmt,
            &[
                &event.event_id,
                &at_unix_ms,
                &event.tenant,
                &event.sandbox,
                &event.action,
                &event.actor,
                &event.operation_id,
                &event.details,
                &insert_order,
            ],
        )
        .await
        .map_err(backend_err)?;
    }
    Ok(())
}

pub(crate) fn decode_sandbox(row: &Row, offset: usize) -> Result<PersistedSandbox, StoreError> {
    let tenant: String = row.try_get(offset).map_err(backend_err)?;
    let sandbox: String = row.try_get(offset + 1).map_err(backend_err)?;
    let spec: Json<PersistedSpec> = row.try_get(offset + 2).map_err(backend_err)?;
    let desired_raw: String = row.try_get(offset + 3).map_err(backend_err)?;
    let observed_raw: String = row.try_get(offset + 4).map_err(backend_err)?;
    let runtime_generation = i64_to_u64(
        row.try_get::<_, i64>(offset + 5).map_err(backend_err)?,
        "runtime_generation",
    )?;
    let fence_token = i64_to_u64(
        row.try_get::<_, i64>(offset + 6).map_err(backend_err)?,
        "fence_token",
    )?;
    let assigned_node: Option<String> = row.try_get(offset + 7).map_err(backend_err)?;
    let checkpoint: Option<Json<CheckpointRef>> = row.try_get(offset + 8).map_err(backend_err)?;
    let expires_at_unix_ms = row
        .try_get::<_, Option<i64>>(offset + 9)
        .map_err(backend_err)?
        .map(|value| i64_to_u64(value, "lease_expires_at_unix_ms"))
        .transpose()?;
    let hard_deadline_unix_ms = row
        .try_get::<_, Option<i64>>(offset + 10)
        .map_err(backend_err)?
        .map(|value| i64_to_u64(value, "lease_hard_deadline_unix_ms"))
        .transpose()?;
    let renewal_window_ms = i64_to_u64(
        row.try_get::<_, i64>(offset + 11).map_err(backend_err)?,
        "lease_renewal_window_ms",
    )?;
    let revision = i64_to_u64(
        row.try_get::<_, i64>(offset + 12).map_err(backend_err)?,
        "revision",
    )?;
    let policy: Json<SandboxPolicy> = row.try_get(offset + 13).map_err(backend_err)?;
    let last_activity_unix_ms = i64_to_u64(
        row.try_get::<_, i64>(offset + 14).map_err(backend_err)?,
        "last_activity_unix_ms",
    )?;
    let pending_assignment: bool = row.try_get(offset + 15).map_err(backend_err)?;

    Ok(PersistedSandbox {
        tenant,
        sandbox,
        spec: spec.0,
        desired: str_to_desired_state(&desired_raw)?,
        observed: str_to_sandbox_state(&observed_raw)?,
        runtime_generation,
        fence_token,
        assigned_node,
        checkpoint: checkpoint.map(|value| value.0),
        lease: LeaseRecord {
            expires_at_unix_ms,
            hard_deadline_unix_ms,
            renewal_window_ms,
        },
        revision,
        policy: policy.0,
        last_activity_unix_ms,
        pending_assignment,
        restore_outcome: None,
    })
}

pub(crate) fn decode_operation(row: &Row, offset: usize) -> Result<PersistedOperation, StoreError> {
    let id: String = row.try_get(offset).map_err(backend_err)?;
    let kind_raw: String = row.try_get(offset + 1).map_err(backend_err)?;
    let tenant: String = row.try_get(offset + 2).map_err(backend_err)?;
    let sandbox: String = row.try_get(offset + 3).map_err(backend_err)?;
    let phase_raw: String = row.try_get(offset + 4).map_err(backend_err)?;
    let generation = i64_to_u64(
        row.try_get::<_, i64>(offset + 5).map_err(backend_err)?,
        "operation.generation",
    )?;
    let fence_token = i64_to_u64(
        row.try_get::<_, i64>(offset + 6).map_err(backend_err)?,
        "operation.fence_token",
    )?;
    let command: Option<Json<NodeCommandKind>> = row.try_get(offset + 7).map_err(backend_err)?;
    let error: Option<String> = row.try_get(offset + 8).map_err(backend_err)?;

    Ok(PersistedOperation {
        id,
        kind: str_to_operation_kind(&kind_raw)?,
        tenant,
        sandbox,
        phase: str_to_operation_phase(&phase_raw)?,
        generation,
        fence_token,
        command: command.map(|value| value.0),
        error,
        terminal_at_unix_ms: None,
        node_id: None,
    })
}

fn decode_idempotency(row: &Row) -> Result<PersistedIdempotency, StoreError> {
    Ok(PersistedIdempotency {
        tenant: row.try_get(0).map_err(backend_err)?,
        key: row.try_get(1).map_err(backend_err)?,
        operation_id: row.try_get(2).map_err(backend_err)?,
    })
}

#[allow(clippy::too_many_lines)]
fn decode_node(row: &Row) -> Result<PersistedNode, StoreError> {
    let host_mem_pct_raw: i16 = row.try_get(6).map_err(backend_err)?;
    let host_memory_used_pct = u8::try_from(host_mem_pct_raw.clamp(0, 100)).unwrap_or(0);
    let host_cpu_pct_raw: i16 = row.try_get(7).map_err(backend_err)?;
    let host_cpu_used_pct = u8::try_from(host_cpu_pct_raw.clamp(0, 100)).unwrap_or(0);
    Ok(PersistedNode {
        id: row.try_get(0).map_err(backend_err)?,
        last_heartbeat_unix_ms: i64_to_u64(
            row.try_get::<_, i64>(1).map_err(backend_err)?,
            "node.last_heartbeat_unix_ms",
        )?,
        capacity_cpu: i64_to_u32(
            row.try_get::<_, i64>(2).map_err(backend_err)?,
            "node.capacity_cpu",
        )?,
        capacity_memory_mib: i64_to_u64(
            row.try_get::<_, i64>(3).map_err(backend_err)?,
            "node.capacity_memory_mib",
        )?,
        physical_cpu: i64_to_u32(
            row.try_get::<_, i64>(4).map_err(backend_err)?,
            "node.physical_cpu",
        )?,
        physical_memory_mib: i64_to_u64(
            row.try_get::<_, i64>(5).map_err(backend_err)?,
            "node.physical_memory_mib",
        )?,
        host_memory_used_pct,
        host_cpu_used_pct,
        preempting: row.try_get(8).map_err(backend_err)?,
        pool: row.try_get(9).map_err(backend_err)?,
        active_ingress_sandboxes: row
            .try_get::<_, Json<Vec<String>>>(10)
            .map_err(backend_err)?
            .0,
        cached_artifacts: row
            .try_get::<_, Json<Vec<String>>>(11)
            .map_err(backend_err)?
            .0,
        release_id: row.try_get(12).map_err(backend_err)?,
        agent_version: row.try_get(13).map_err(backend_err)?,
        supported_compat_classes: row
            .try_get::<_, Json<Vec<String>>>(14)
            .map_err(backend_err)?
            .0,
        lifecycle_state: crate::NodeLifecycleState::parse(
            row.try_get::<_, String>(15).map_err(backend_err)?.as_str(),
        )
        .unwrap_or(crate::NodeLifecycleState::Active),
        drain_reason: row.try_get(16).map_err(backend_err)?,
        drain_deadline_unix_ms: row
            .try_get::<_, Option<i64>>(17)
            .map_err(backend_err)?
            .map(|v| i64_to_u64(v, "node.drain_deadline_unix_ms"))
            .transpose()?,
        reattach_capable: row.try_get(18).map_err(backend_err)?,
        peer_advertise_addr: crate::normalize_peer_advertise_addr(
            row.try_get::<_, String>(19).ok(),
        ),
        mesh_advertise_addr: crate::normalize_mesh_advertise_addr(
            row.try_get::<_, String>(33).ok(),
        ),
        isolation_classes: row
            .try_get::<_, Json<Vec<crate::IsolationClass>>>(20)
            .map_err(backend_err)?
            .0,
        capabilities: row
            .try_get::<_, Json<Vec<crate::RuntimeCapability>>>(21)
            .map_err(backend_err)?
            .0,
        capacity_cpu_millicores: i64_to_u64(
            row.try_get::<_, i64>(22).map_err(backend_err)?,
            "node.capacity_cpu_millicores",
        )?,
        capacity_gpus: u32::try_from(row.try_get::<_, i32>(23).map_err(backend_err)?.max(0))
            .unwrap_or(0),
        gpu_model: row.try_get(24).map_err(backend_err)?,
        gpu_vram_mib: u32::try_from(row.try_get::<_, i32>(25).map_err(backend_err)?.max(0))
            .unwrap_or(0),
        cuda_driver_version: row.try_get(26).map_err(backend_err)?,
        gpu_arch: row.try_get(27).map_err(backend_err)?,
        cuda_checkpoint_available: row.try_get(28).map_err(backend_err)?,
        trusted_tenant_scope: row.try_get(29).map_err(backend_err)?,
        availability_zone: crate::normalize_availability_zone(
            row.try_get::<_, Option<String>>(30).ok().flatten(),
        ),
        role: row
            .try_get::<_, String>(31)
            .ok()
            .and_then(|raw| crate::NodeRole::parse(&raw).ok())
            .unwrap_or(crate::NodeRole::Compute),
        host_zram: row
            .try_get::<_, Option<Json<crate::HostZramStatus>>>(32)
            .ok()
            .flatten()
            .map(|v| v.0),
        surplus_telemetry: row
            .try_get::<_, Option<Json<crate::HostSurplusTelemetry>>>(35)
            .ok()
            .flatten()
            .map(|v| v.0),
        rdma_topology_domain: None,
        attestation_public_key: row
            .try_get::<_, Option<Json<crate::AttestationPublicKey>>>(34)
            .ok()
            .flatten()
            .map(|v| v.0),
        unexpected_restart_count: 0,
        last_unexpected_restart_unix_ms: None,
    })
}

pub(crate) fn decode_exec_request(
    row: &Row,
    offset: usize,
) -> Result<PersistedExecRequest, StoreError> {
    let request: Json<ExecRequest> = row.try_get(offset + 3).map_err(backend_err)?;
    Ok(PersistedExecRequest {
        operation_id: row.try_get(offset).map_err(backend_err)?,
        tenant: row.try_get(offset + 1).map_err(backend_err)?,
        sandbox: row.try_get(offset + 2).map_err(backend_err)?,
        request: request.0,
    })
}

pub(crate) fn decode_exec_result(
    row: &Row,
    offset: usize,
) -> Result<PersistedExecResult, StoreError> {
    Ok(PersistedExecResult {
        operation_id: row.try_get(offset).map_err(backend_err)?,
        request_id: i64_to_u64(
            row.try_get::<_, i64>(offset + 1).map_err(backend_err)?,
            "exec_result.request_id",
        )?,
        stdout: row.try_get(offset + 2).map_err(backend_err)?,
        stderr: row.try_get(offset + 3).map_err(backend_err)?,
        exit_code: row.try_get(offset + 4).map_err(backend_err)?,
        error: row.try_get(offset + 5).map_err(backend_err)?,
        attestation: row
            .try_get::<_, Option<Json<crate::SignedExecutionAttestation>>>(offset + 6)
            .ok()
            .flatten()
            .map(|v| v.0),
    })
}

fn decode_audit_event(row: &Row) -> Result<AuditEvent, StoreError> {
    Ok(AuditEvent {
        event_id: row.try_get(0).map_err(backend_err)?,
        at_unix_ms: i64_to_u64(
            row.try_get::<_, i64>(1).map_err(backend_err)?,
            "audit_event.at_unix_ms",
        )?,
        tenant: row.try_get(2).map_err(backend_err)?,
        sandbox: row.try_get(3).map_err(backend_err)?,
        action: row.try_get(4).map_err(backend_err)?,
        actor: row.try_get(5).map_err(backend_err)?,
        operation_id: row.try_get(6).map_err(backend_err)?,
        details: row.try_get(7).map_err(backend_err)?,
    })
}

pub(crate) fn effective_version(version: u32) -> u32 {
    if version == 0 { STATE_VERSION } else { version }
}

pub(crate) fn autopause_due_at(sandbox: &PersistedSandbox) -> Option<i64> {
    if !sandbox.policy.autopause.enabled {
        return None;
    }
    sandbox
        .last_activity_unix_ms
        .checked_add(sandbox.policy.autopause.idle_ttl_ms)
        .and_then(|due| i64::try_from(due).ok())
}

#[allow(clippy::needless_pass_by_value)]
pub(crate) fn backend_err(error: tokio_postgres::Error) -> StoreError {
    if let Some(db_error) = error.as_db_error() {
        let mut message = format!(
            "PostgreSQL {} ({}): {}",
            db_error.severity(),
            db_error.code().code(),
            db_error.message()
        );
        if let Some(detail) = db_error.detail() {
            message.push_str(": ");
            message.push_str(detail);
        }
        return StoreError::Backend(message);
    }
    StoreError::Backend(error.to_string())
}

pub(crate) fn u64_to_i64(value: u64, field: &str) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::Backend(format!("{field} exceeds PostgreSQL BIGINT")))
}

pub(crate) fn i64_to_u64(value: i64, field: &str) -> Result<u64, StoreError> {
    u64::try_from(value)
        .map_err(|_| StoreError::Backend(format!("negative PostgreSQL BIGINT for {field}")))
}

pub(crate) fn u32_to_i32(value: u32, field: &str) -> Result<i32, StoreError> {
    i32::try_from(value)
        .map_err(|_| StoreError::Backend(format!("{field} exceeds PostgreSQL INTEGER")))
}

fn i32_to_u32(value: i32, field: &str) -> Result<u32, StoreError> {
    u32::try_from(value)
        .map_err(|_| StoreError::Backend(format!("negative PostgreSQL INTEGER for {field}")))
}

fn i64_to_u32(value: i64, field: &str) -> Result<u32, StoreError> {
    u32::try_from(value)
        .map_err(|_| StoreError::Backend(format!("PostgreSQL value out of u32 range for {field}")))
}

fn usize_to_i64(value: usize, field: &str) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::Backend(format!("{field} exceeds PostgreSQL BIGINT")))
}

pub(crate) const fn desired_state_to_str(value: DesiredState) -> &'static str {
    match value {
        DesiredState::Running => "Running",
        DesiredState::Paused => "Paused",
        DesiredState::Stopped => "Stopped",
    }
}

fn str_to_desired_state(value: &str) -> Result<DesiredState, StoreError> {
    match value {
        "Running" => Ok(DesiredState::Running),
        "Paused" => Ok(DesiredState::Paused),
        "Stopped" => Ok(DesiredState::Stopped),
        other => Err(StoreError::Backend(format!(
            "unknown persisted desired state {other}"
        ))),
    }
}

pub(crate) const fn sandbox_state_to_str(value: SandboxStateWire) -> &'static str {
    match value {
        SandboxStateWire::Creating => "Creating",
        SandboxStateWire::Dormant => "Dormant",
        SandboxStateWire::Running => "Running",
        SandboxStateWire::Paused => "Paused",
        SandboxStateWire::Stopping => "Stopping",
        SandboxStateWire::Stopped => "Stopped",
        SandboxStateWire::Failed => "Failed",
    }
}

fn str_to_sandbox_state(value: &str) -> Result<SandboxStateWire, StoreError> {
    match value {
        "Creating" => Ok(SandboxStateWire::Creating),
        "Dormant" => Ok(SandboxStateWire::Dormant),
        "Running" => Ok(SandboxStateWire::Running),
        "Paused" => Ok(SandboxStateWire::Paused),
        "Stopping" => Ok(SandboxStateWire::Stopping),
        "Stopped" => Ok(SandboxStateWire::Stopped),
        "Failed" => Ok(SandboxStateWire::Failed),
        other => Err(StoreError::Backend(format!(
            "unknown persisted sandbox state {other}"
        ))),
    }
}

pub(crate) const fn operation_kind_to_str(value: OperationKind) -> &'static str {
    match value {
        OperationKind::Create => "Create",
        OperationKind::Start => "Start",
        OperationKind::Pause => "Pause",
        OperationKind::Resume => "Resume",
        OperationKind::Snapshot => "Snapshot",
        OperationKind::LiveDiskSnapshot => "LiveDiskSnapshot",
        OperationKind::Restore => "Restore",
        OperationKind::Fork => "Fork",
        OperationKind::Destroy => "Destroy",
        OperationKind::RenewLease => "RenewLease",
        OperationKind::Exec => "Exec",
    }
}

fn str_to_operation_kind(value: &str) -> Result<OperationKind, StoreError> {
    match value {
        "Create" => Ok(OperationKind::Create),
        "Start" => Ok(OperationKind::Start),
        "Pause" => Ok(OperationKind::Pause),
        "Resume" => Ok(OperationKind::Resume),
        "Snapshot" => Ok(OperationKind::Snapshot),
        "LiveDiskSnapshot" => Ok(OperationKind::LiveDiskSnapshot),
        "Restore" => Ok(OperationKind::Restore),
        "Fork" => Ok(OperationKind::Fork),
        "Destroy" => Ok(OperationKind::Destroy),
        "RenewLease" => Ok(OperationKind::RenewLease),
        "Exec" => Ok(OperationKind::Exec),
        other => Err(StoreError::Backend(format!(
            "unknown persisted operation kind {other}"
        ))),
    }
}

pub(crate) const fn operation_phase_to_str(value: OperationPhase) -> &'static str {
    match value {
        OperationPhase::Pending => "Pending",
        OperationPhase::Running => "Running",
        OperationPhase::Succeeded => "Succeeded",
        OperationPhase::Failed => "Failed",
    }
}

fn str_to_operation_phase(value: &str) -> Result<OperationPhase, StoreError> {
    match value {
        "Pending" => Ok(OperationPhase::Pending),
        "Running" => Ok(OperationPhase::Running),
        "Succeeded" => Ok(OperationPhase::Succeeded),
        "Failed" => Ok(OperationPhase::Failed),
        other => Err(StoreError::Backend(format!(
            "unknown persisted operation phase {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AutopausePolicy, ControlPlane, CreateRequest, IdempotencyKey, MemoryStore};
    use mabox_core::{SandboxId, SandboxSpec};
    use serde_json::json;

    fn sample_spec() -> SandboxSpec {
        SandboxSpec {
            image_ref: "/rootfs.ext4".into(),
            vcpu_count: 2,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(5),
        }
    }

    fn key(tenant: &str, sandbox: &str) -> SandboxKey {
        SandboxKey::new(tenant, SandboxId::new(sandbox).expect("sandbox id")).expect("key")
    }

    #[test]
    fn normalized_store_redacts_dsn_and_clones_cleanly() {
        let store = NormalizedPostgresStore::with_max_connections(
            "postgres://user:secret@localhost:5432/mabox",
            24,
        );
        let debug = format!("{store:?}");
        assert!(debug.contains("NormalizedPostgresStore"));
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("secret"));
        let cloned = store.clone();
        assert_eq!(cloned.dsn(), store.dsn());
        assert_eq!(cloned.max_connections(), 24);

        let invalid = NormalizedPostgresStore::with_max_connections("invalid-dsn", 1);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio rt");
        assert!(rt.block_on(invalid.node_capacities_async()).is_err());
        assert!(rt.block_on(invalid.list_nodes_async()).is_err());
        assert!(rt.block_on(invalid.get_node_async("node-1")).is_err());
        assert!(
            rt.block_on(
                invalid.list_healthy_cache_nodes_async("default", None, None, 1_000, 30_000)
            )
            .is_err()
        );
    }

    #[test]
    fn enum_and_integer_conversions_round_trip_and_reject_invalid_values() {
        for state in [
            DesiredState::Running,
            DesiredState::Paused,
            DesiredState::Stopped,
        ] {
            assert_eq!(
                str_to_desired_state(desired_state_to_str(state)).expect("desired"),
                state
            );
        }
        assert!(str_to_desired_state("Unknown").is_err());

        for state in [
            SandboxStateWire::Creating,
            SandboxStateWire::Dormant,
            SandboxStateWire::Running,
            SandboxStateWire::Paused,
            SandboxStateWire::Stopping,
            SandboxStateWire::Stopped,
            SandboxStateWire::Failed,
        ] {
            assert_eq!(
                str_to_sandbox_state(sandbox_state_to_str(state)).expect("observed"),
                state
            );
        }
        assert!(str_to_sandbox_state("Unknown").is_err());

        for kind in [
            OperationKind::Create,
            OperationKind::Start,
            OperationKind::Pause,
            OperationKind::Resume,
            OperationKind::Snapshot,
            OperationKind::Restore,
            OperationKind::Fork,
            OperationKind::Destroy,
            OperationKind::RenewLease,
            OperationKind::Exec,
        ] {
            assert_eq!(
                str_to_operation_kind(operation_kind_to_str(kind)).expect("kind"),
                kind
            );
        }
        assert!(str_to_operation_kind("Unknown").is_err());

        for phase in [
            OperationPhase::Pending,
            OperationPhase::Running,
            OperationPhase::Succeeded,
            OperationPhase::Failed,
        ] {
            assert_eq!(
                str_to_operation_phase(operation_phase_to_str(phase)).expect("phase"),
                phase
            );
        }
        assert!(str_to_operation_phase("Unknown").is_err());

        assert_eq!(u64_to_i64(42, "x").expect("ok"), 42);
        assert!(u64_to_i64(u64::MAX, "x").is_err());
        assert_eq!(i64_to_u64(42, "x").expect("ok"), 42);
        assert!(i64_to_u64(-1, "x").is_err());
        assert_eq!(u32_to_i32(7, "x").expect("ok"), 7);
        assert!(u32_to_i32(u32::MAX, "x").is_err());
        assert_eq!(i32_to_u32(7, "x").expect("ok"), 7);
        assert!(i32_to_u32(-1, "x").is_err());
        assert_eq!(i64_to_u32(7, "x").expect("ok"), 7);
        assert!(i64_to_u32(-1, "x").is_err());
        assert!(i64_to_u32(i64::from(u32::MAX) + 1, "x").is_err());
    }

    #[test]
    fn autopause_due_at_handles_disabled_normal_and_overflow() {
        let mut sandbox = PersistedSandbox::new(
            &key("t1", "sb-1"),
            &sample_spec(),
            1_000,
            SandboxPolicy::default(),
        );
        assert_eq!(autopause_due_at(&sandbox), None);

        sandbox.policy.autopause = AutopausePolicy {
            enabled: true,
            idle_ttl_ms: 5_000,
            grace_period_ms: 1_000,
        };
        assert_eq!(autopause_due_at(&sandbox), Some(6_000));

        sandbox.last_activity_unix_ms = u64::MAX - 10;
        assert_eq!(autopause_due_at(&sandbox), None);
    }

    #[test]
    fn compute_state_delta_emits_only_changed_rows_and_handles_deletes_and_reorders() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        for idx in 0..10 {
            plane
                .create(CreateRequest {
                    key: key("t1", &format!("sb-{idx}")),
                    spec: sample_spec(),
                    idempotency_key: IdempotencyKey::new(format!("create-{idx}")).expect("idem"),
                    now_unix_ms: 1_000 + idx,
                })
                .expect("create");
        }
        let before = plane.state().expect("before");

        let noop = compute_state_delta(&before, &before);
        assert_eq!(noop.upsert_sandboxes.len(), 0);
        assert_eq!(noop.delete_sandboxes.len(), 0);
        assert_eq!(noop.upsert_operations.len(), 0);
        assert_eq!(noop.upsert_idempotency.len(), 0);
        assert_eq!(noop.upsert_audit_events.len(), 0);

        plane
            .renew_lease(&key("t1", "sb-4"), 1, 5_000, 2_000)
            .expect("renew");
        let after_renew = plane.state().expect("after renew");
        let renew_delta = compute_state_delta(&before, &after_renew);
        assert_eq!(renew_delta.upsert_sandboxes.len(), 1);
        assert_eq!(renew_delta.upsert_sandboxes[0].0, 4);
        assert_eq!(renew_delta.upsert_sandboxes[0].1.sandbox, "sb-4");
        assert_eq!(renew_delta.delete_sandboxes.len(), 0);
        assert_eq!(renew_delta.upsert_operations.len(), 0);
        assert_eq!(renew_delta.upsert_idempotency.len(), 0);
        assert_eq!(renew_delta.upsert_audit_events.len(), 0);

        plane
            .create(CreateRequest {
                key: key("t1", "sb-10"),
                spec: sample_spec(),
                idempotency_key: IdempotencyKey::new("create-10").expect("idem"),
                now_unix_ms: 3_000,
            })
            .expect("create 10");
        let after_create = plane.state().expect("after create");
        let create_delta = compute_state_delta(&after_renew, &after_create);
        assert_eq!(create_delta.upsert_sandboxes.len(), 1);
        assert_eq!(create_delta.upsert_sandboxes[0].1.sandbox, "sb-10");
        assert_eq!(create_delta.upsert_operations.len(), 1);
        assert_eq!(create_delta.upsert_idempotency.len(), 1);
        assert_eq!(create_delta.upsert_audit_events.len(), 1);

        let mut mutated = after_create.clone();
        mutated.sandboxes.remove(0);
        mutated.audit_events.remove(0);
        mutated.audit_events[0].details = json!({"mutated": true});
        let general_delta = compute_state_delta(&after_create, &mutated);
        assert_eq!(general_delta.delete_sandboxes, vec![("t1", "sb-0")]);
        assert_eq!(
            general_delta.upsert_sandboxes.len(),
            mutated.sandboxes.len()
        );
        assert_eq!(general_delta.delete_audit_events.len(), 1);
        assert_eq!(
            general_delta.upsert_audit_events.len(),
            mutated.audit_events.len()
        );
    }
}
