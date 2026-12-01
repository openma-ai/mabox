//! Normalized relational `PostgreSQL` metadata store (ADR-009).
//!
//! Splits control-plane state into dedicated relational tables (`mabox_control_meta`,
//! `mabox_sandboxes`, `mabox_operations`, `mabox_idempotency_keys`, `mabox_nodes`,
//! `mabox_exec_requests`, `mabox_exec_results`, and `mabox_audit_events`) so
//! mutations write only changed rows inside one optimistic transaction and hot
//! read paths (`get`, `autopause_due`, `pending_node_commands`, `pending_node_execs`,
//! `get_operation`, `audit_events`, `check_ready`) execute targeted indexed SQL.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use postgres::types::Json;
use postgres::{Client, IsolationLevel, Row, Transaction};

use crate::{
    AuditEvent, CheckpointRef, ControlState, ControlStore, DesiredState, ExecRequest, LeaseRecord,
    NodeCommandKind, NodeId, OperationKind, OperationPhase, PersistedExecRequest,
    PersistedExecResult, PersistedIdempotency, PersistedNode, PersistedOperation, PersistedSandbox,
    PersistedSpec, PostgresStore, STATE_VERSION, SandboxKey, SandboxPolicy, SandboxStateWire,
    StoreError,
};

const SCHEMA_SQL: &str = "\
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
    spec JSONB NOT NULL,\
    desired TEXT NOT NULL,\
    observed TEXT NOT NULL,\
    runtime_generation BIGINT NOT NULL,\
    fence_token BIGINT NOT NULL,\
    assigned_node TEXT,\
    checkpoint JSONB,\
    lease_expires_at_unix_ms BIGINT,\
    lease_hard_deadline_unix_ms BIGINT,\
    lease_renewal_window_ms BIGINT NOT NULL,\
    revision BIGINT NOT NULL,\
    autopause_enabled BOOLEAN NOT NULL,\
    autopause_idle_ttl_ms BIGINT NOT NULL,\
    autopause_grace_period_ms BIGINT NOT NULL,\
    autopause_due_at_unix_ms BIGINT,\
    policy JSONB NOT NULL,\
    last_activity_unix_ms BIGINT NOT NULL,\
    insert_order BIGINT NOT NULL,\
    PRIMARY KEY (tenant_id, sandbox_id),\
    UNIQUE (sandbox_id)\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_sandboxes_assigned_node \
    ON mabox_sandboxes (assigned_node) \
    WHERE assigned_node IS NOT NULL;\
CREATE INDEX IF NOT EXISTS idx_mabox_sandboxes_autopause_due \
    ON mabox_sandboxes (autopause_due_at_unix_ms) \
    WHERE autopause_enabled = TRUE AND observed = 'Running' AND autopause_due_at_unix_ms IS NOT NULL;\
CREATE INDEX IF NOT EXISTS idx_mabox_sandboxes_lease_deadline \
    ON mabox_sandboxes (lease_hard_deadline_unix_ms) \
    WHERE lease_hard_deadline_unix_ms IS NOT NULL;\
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
    insert_order BIGINT NOT NULL\
);\
CREATE TABLE IF NOT EXISTS mabox_exec_requests (\
    operation_id TEXT PRIMARY KEY,\
    tenant_id TEXT NOT NULL,\
    sandbox_id TEXT NOT NULL,\
    request JSONB NOT NULL,\
    insert_order BIGINT NOT NULL\
);\
CREATE TABLE IF NOT EXISTS mabox_exec_results (\
    operation_id TEXT PRIMARY KEY,\
    request_id BIGINT NOT NULL,\
    stdout BYTEA NOT NULL,\
    stderr BYTEA NOT NULL,\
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
    details JSONB NOT NULL,\
    insert_order BIGINT NOT NULL\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_audit_events_sandbox_time \
    ON mabox_audit_events (tenant_id, sandbox_id, at_unix_ms);";

const OPERATION_COL_COUNT: usize = 9;
const SANDBOX_COL_COUNT: usize = 15;

const SELECT_SANDBOX_COLS: &str = "\
    tenant_id, sandbox_id, spec, desired, observed, runtime_generation, \
    fence_token, assigned_node, checkpoint, lease_expires_at_unix_ms, \
    lease_hard_deadline_unix_ms, lease_renewal_window_ms, revision, \
    policy, last_activity_unix_ms";

const SELECT_OPERATION_COLS: &str = "\
    operation_id, kind, tenant_id, sandbox_id, phase, \
    generation, fence_token, command, error";

/// Normalized relational `PostgreSQL` control-plane store.
///
/// Implements the exact [`ControlStore`] semantics of [`PostgresStore`] while
/// persisting sandboxes, operations, idempotency keys, nodes, exec records,
/// and audit events in indexed relational tables. Mutations write only changed
/// rows under an optimistic `mabox_control_meta` revision check, and hot read
/// paths run targeted SQL queries without deserializing full state.
pub struct NormalizedPostgresStore {
    dsn: String,
    state: Mutex<ConnectionState>,
    schema_ready: AtomicBool,
}

#[derive(Default)]
struct ConnectionState {
    client: Option<Client>,
    cache: Option<CachedSnapshot>,
}

struct CachedSnapshot {
    revision: u64,
    next_sequence: u64,
    xmin: String,
    state: ControlState,
}

impl CachedSnapshot {
    fn matches(&self, revision: u64, next_sequence: u64, xmin: &str) -> bool {
        self.revision == revision && self.next_sequence == next_sequence && self.xmin == xmin
    }
}

impl Clone for NormalizedPostgresStore {
    fn clone(&self) -> Self {
        Self::new(self.dsn.clone())
    }
}

impl fmt::Debug for NormalizedPostgresStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NormalizedPostgresStore")
            .field("dsn", &"[REDACTED]")
            .finish()
    }
}

impl NormalizedPostgresStore {
    /// Creates a normalized relational store from a `PostgreSQL` connection string.
    #[must_use]
    pub fn new(dsn: impl Into<String>) -> Self {
        Self {
            dsn: dsn.into(),
            state: Mutex::new(ConnectionState::default()),
            schema_ready: AtomicBool::new(false),
        }
    }

    /// Returns the configured connection string.
    #[must_use]
    pub fn dsn(&self) -> &str {
        &self.dsn
    }

    fn ensure_schema(client: &mut Client) -> Result<(), StoreError> {
        let mut transaction = client.transaction().map_err(backend_err)?;
        // Serialize concurrent cold-start DDL across replicas so parallel
        // `CREATE TABLE IF NOT EXISTS` calls never race on PostgreSQL's
        // `pg_type_typname_nsp_index` catalog constraint.
        transaction
            .execute(
                "SELECT pg_advisory_xact_lock(hashtext('mabox_control_normalized_schema_v1'))",
                &[],
            )
            .map_err(backend_err)?;
        transaction.batch_execute(SCHEMA_SQL).map_err(backend_err)?;
        transaction.commit().map_err(backend_err)
    }

    fn with_connection<T>(
        &self,
        retry_on_closed: bool,
        operation: impl Fn(&mut Client, &mut Option<CachedSnapshot>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                guard.client = None;
                guard.cache = None;
                self.schema_ready.store(false, Ordering::Release);
                guard
            }
        };

        let mut attempt = 0_u8;
        loop {
            if guard.client.as_ref().is_some_and(Client::is_closed) {
                guard.client = None;
                guard.cache = None;
                self.schema_ready.store(false, Ordering::Release);
            }
            if guard.client.is_none() {
                let client = PostgresStore::connect_dsn(&self.dsn)?;
                guard.client = Some(client);
            }
            let ConnectionState { client, cache } = &mut *guard;
            let Some(client_ref) = client.as_mut() else {
                unreachable!("PostgreSQL client was just initialized");
            };
            if !self.schema_ready.load(Ordering::Acquire) {
                if let Err(error) = Self::ensure_schema(client_ref) {
                    if client_ref.is_closed() {
                        *client = None;
                        *cache = None;
                    }
                    return Err(error);
                }
                self.schema_ready.store(true, Ordering::Release);
            }
            match operation(client_ref, cache) {
                Ok(value) => return Ok(value),
                Err(error) => {
                    let closed = client_ref.is_closed();
                    if closed {
                        *client = None;
                        *cache = None;
                        self.schema_ready.store(false, Ordering::Release);
                        if retry_on_closed && attempt == 0 {
                            attempt += 1;
                            continue;
                        }
                    }
                    return Err(error);
                }
            }
        }
    }

    fn with_client<T>(
        &self,
        retry_on_closed: bool,
        operation: impl Fn(&mut Client) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        self.with_connection(retry_on_closed, |client, _cache| operation(client))
    }
}

impl ControlStore for NormalizedPostgresStore {
    fn load(&self) -> Result<ControlState, StoreError> {
        self.with_connection(true, |client, cache| {
            let meta = client
                .query_opt(
                    "SELECT revision, next_sequence, xmin::text \
                     FROM mabox_control_meta WHERE id = 1",
                    &[],
                )
                .map_err(backend_err)?;
            let Some(meta) = meta else {
                *cache = None;
                return Ok(ControlState::default());
            };
            let revision = i64_to_u64(
                meta.try_get::<_, i64>(0).map_err(backend_err)?,
                "store_revision",
            )?;
            let next_sequence = i64_to_u64(
                meta.try_get::<_, i64>(1).map_err(backend_err)?,
                "next_sequence",
            )?;
            let xmin: String = meta.try_get(2).map_err(backend_err)?;
            if let Some(cached) = cache.as_ref()
                && cached.matches(revision, next_sequence, &xmin)
            {
                return Ok(cached.state.clone());
            }

            let mut transaction = client
                .build_transaction()
                .isolation_level(IsolationLevel::RepeatableRead)
                .read_only(true)
                .start()
                .map_err(backend_err)?;
            let (state, loaded_xmin) = load_state_in_transaction(&mut transaction)?;
            transaction.commit().map_err(backend_err)?;
            *cache = loaded_xmin.map(|xmin| CachedSnapshot {
                revision: state.store_revision,
                next_sequence: state.next_sequence,
                xmin,
                state: state.clone(),
            });
            Ok(state)
        })
    }

    fn save(&mut self, state: &ControlState) -> Result<(), StoreError> {
        self.with_connection(false, |client, cache| {
            let mut transaction = client.transaction().map_err(backend_err)?;
            let version = u32_to_i32(effective_version(state.version), "version")?;
            let new_revision = u64_to_i64(state.store_revision, "store_revision")?;
            let next_sequence = u64_to_i64(state.next_sequence, "next_sequence")?;

            let existing_meta = transaction
                .query_opt(
                    "SELECT revision FROM mabox_control_meta WHERE id = 1 FOR UPDATE",
                    &[],
                )
                .map_err(backend_err)?;

            let (before, new_xmin) = if let Some(row) = existing_meta {
                let current_revision = i64_to_u64(
                    row.try_get::<_, i64>(0).map_err(backend_err)?,
                    "store_revision",
                )?;
                let expected = state.store_revision.saturating_sub(1);
                if current_revision != expected {
                    *cache = None;
                    return Err(StoreError::Conflict);
                }
                let (loaded, _) = load_state_in_transaction(&mut transaction)?;
                let updated_row = transaction
                    .query_one(
                        "UPDATE mabox_control_meta \
                         SET version = $1, revision = $2, next_sequence = $3, updated_at = NOW() \
                         WHERE id = 1 \
                         RETURNING xmin::text",
                        &[&version, &new_revision, &next_sequence],
                    )
                    .map_err(backend_err)?;
                let xmin: String = updated_row.try_get(0).map_err(backend_err)?;
                (loaded, xmin)
            } else {
                let inserted_row = transaction
                    .query_opt(
                        "INSERT INTO mabox_control_meta (id, version, revision, next_sequence) \
                         VALUES (1, $1, $2, $3) \
                         ON CONFLICT (id) DO NOTHING \
                         RETURNING xmin::text",
                        &[&version, &new_revision, &next_sequence],
                    )
                    .map_err(backend_err)?;
                let Some(inserted_row) = inserted_row else {
                    *cache = None;
                    return Err(StoreError::Conflict);
                };
                let xmin: String = inserted_row.try_get(0).map_err(backend_err)?;
                (ControlState::default(), xmin)
            };

            let delta = compute_state_delta(&before, state);
            apply_state_delta(&mut transaction, &delta)?;
            transaction.commit().map_err(backend_err)?;
            let mut cached_state = state.clone();
            cached_state.version = effective_version(cached_state.version);
            *cache = Some(CachedSnapshot {
                revision: cached_state.store_revision,
                next_sequence: cached_state.next_sequence,
                xmin: new_xmin,
                state: cached_state,
            });
            Ok(())
        })
    }

    fn commit(&mut self, before: &ControlState, after: &ControlState) -> Result<(), StoreError> {
        let delta = compute_state_delta(before, after);
        self.with_connection(false, |client, cache| {
            let mut transaction = client.transaction().map_err(backend_err)?;
            let version = u32_to_i32(effective_version(after.version), "version")?;
            let expected_revision = u64_to_i64(before.store_revision, "before.store_revision")?;
            let new_revision = u64_to_i64(after.store_revision, "after.store_revision")?;
            let next_sequence = u64_to_i64(after.next_sequence, "next_sequence")?;

            let updated_row = transaction
                .query_opt(
                    "UPDATE mabox_control_meta \
                     SET version = $1, revision = $2, next_sequence = $3, updated_at = NOW() \
                     WHERE id = 1 AND revision = $4 \
                     RETURNING xmin::text",
                    &[&version, &new_revision, &next_sequence, &expected_revision],
                )
                .map_err(backend_err)?;

            let new_xmin = if let Some(row) = updated_row {
                row.try_get::<_, String>(0).map_err(backend_err)?
            } else if before.store_revision == 0 {
                let inserted_row = transaction
                    .query_opt(
                        "INSERT INTO mabox_control_meta (id, version, revision, next_sequence) \
                         VALUES (1, $1, $2, $3) \
                         ON CONFLICT (id) DO NOTHING \
                         RETURNING xmin::text",
                        &[&version, &new_revision, &next_sequence],
                    )
                    .map_err(backend_err)?;
                let Some(row) = inserted_row else {
                    *cache = None;
                    return Err(StoreError::Conflict);
                };
                row.try_get::<_, String>(0).map_err(backend_err)?
            } else {
                *cache = None;
                return Err(StoreError::Conflict);
            };

            apply_state_delta(&mut transaction, &delta)?;
            transaction.commit().map_err(backend_err)?;
            let mut cached_state = after.clone();
            cached_state.version = effective_version(cached_state.version);
            *cache = Some(CachedSnapshot {
                revision: cached_state.store_revision,
                next_sequence: cached_state.next_sequence,
                xmin: new_xmin,
                state: cached_state,
            });
            Ok(())
        })
    }

    fn get_sandbox(&self, key: &SandboxKey) -> Result<Option<PersistedSandbox>, StoreError> {
        let tenant = key.tenant.as_str();
        let sandbox = key.sandbox.as_str();
        self.with_client(true, |client| {
            let query = format!(
                "SELECT {SELECT_SANDBOX_COLS} \
                 FROM mabox_sandboxes \
                 WHERE tenant_id = $1 AND sandbox_id = $2"
            );
            let row = client
                .query_opt(&query, &[&tenant, &sandbox])
                .map_err(backend_err)?;
            row.as_ref().map(|row| decode_sandbox(row, 0)).transpose()
        })
    }

    fn autopause_due(&self, now_unix_ms: u64) -> Result<Vec<PersistedSandbox>, StoreError> {
        let Ok(now_i64) = i64::try_from(now_unix_ms) else {
            // Timestamps above i64::MAX (~year 292M AD) fall back to the exact
            // u64 Rust filter so pathological boundary callers stay exact.
            return Ok(self
                .load()?
                .normalized()
                .sandboxes
                .into_iter()
                .filter(|sandbox| {
                    sandbox.policy.autopause.enabled
                        && sandbox.observed == SandboxStateWire::Running
                        && now_unix_ms
                            >= sandbox
                                .last_activity_unix_ms
                                .saturating_add(sandbox.policy.autopause.idle_ttl_ms)
                        && !sandbox.lease.is_hard_expired_at(now_unix_ms)
                })
                .collect());
        };
        self.with_client(true, |client| {
            let query = format!(
                "SELECT {SELECT_SANDBOX_COLS} \
                 FROM mabox_sandboxes \
                 WHERE autopause_enabled = TRUE \
                   AND observed = 'Running' \
                   AND autopause_due_at_unix_ms IS NOT NULL \
                   AND autopause_due_at_unix_ms <= $1 \
                   AND (lease_hard_deadline_unix_ms IS NULL OR lease_hard_deadline_unix_ms > $1) \
                 ORDER BY insert_order ASC"
            );
            let rows = client.query(&query, &[&now_i64]).map_err(backend_err)?;
            rows.iter().map(|row| decode_sandbox(row, 0)).collect()
        })
    }

    fn audit_events(&self) -> Result<Vec<AuditEvent>, StoreError> {
        self.with_client(true, |client| {
            let rows = client
                .query(
                    "SELECT event_id, at_unix_ms, tenant_id, sandbox_id, \
                            action, actor, operation_id, details \
                     FROM mabox_audit_events \
                     ORDER BY insert_order ASC",
                    &[],
                )
                .map_err(backend_err)?;
            rows.iter().map(decode_audit_event).collect()
        })
    }

    fn pending_node_commands(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox)>, StoreError> {
        let node_id = node.0.as_str();
        self.with_client(true, |client| {
            let rows = client
                .query(
                    "SELECT \
                         o.operation_id, o.kind, o.tenant_id, o.sandbox_id, o.phase, \
                         o.generation, o.fence_token, o.command, o.error, \
                         s.tenant_id, s.sandbox_id, s.spec, s.desired, s.observed, \
                         s.runtime_generation, s.fence_token, s.assigned_node, s.checkpoint, \
                         s.lease_expires_at_unix_ms, s.lease_hard_deadline_unix_ms, \
                         s.lease_renewal_window_ms, s.revision, s.policy, s.last_activity_unix_ms \
                     FROM mabox_operations o \
                     INNER JOIN mabox_sandboxes s \
                         ON s.tenant_id = o.tenant_id AND s.sandbox_id = o.sandbox_id \
                     WHERE o.phase = 'Running' \
                       AND o.command IS NOT NULL \
                       AND s.assigned_node = $1 \
                     ORDER BY o.insert_order ASC",
                    &[&node_id],
                )
                .map_err(backend_err)?;
            rows.iter()
                .map(|row| {
                    let operation = decode_operation(row, 0)?;
                    let sandbox = decode_sandbox(row, OPERATION_COL_COUNT)?;
                    Ok((operation, sandbox))
                })
                .collect()
        })
    }

    fn pending_node_execs(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox, PersistedExecRequest)>, StoreError> {
        let node_id = node.0.as_str();
        self.with_client(true, |client| {
            let rows = client
                .query(
                    "SELECT \
                         o.operation_id, o.kind, o.tenant_id, o.sandbox_id, o.phase, \
                         o.generation, o.fence_token, o.command, o.error, \
                         s.tenant_id, s.sandbox_id, s.spec, s.desired, s.observed, \
                         s.runtime_generation, s.fence_token, s.assigned_node, s.checkpoint, \
                         s.lease_expires_at_unix_ms, s.lease_hard_deadline_unix_ms, \
                         s.lease_renewal_window_ms, s.revision, s.policy, s.last_activity_unix_ms, \
                         r.operation_id, r.tenant_id, r.sandbox_id, r.request \
                     FROM mabox_operations o \
                     INNER JOIN mabox_sandboxes s \
                         ON s.tenant_id = o.tenant_id AND s.sandbox_id = o.sandbox_id \
                     INNER JOIN mabox_exec_requests r \
                         ON r.operation_id = o.operation_id \
                     WHERE o.kind = 'Exec' \
                       AND o.phase = 'Running' \
                       AND s.assigned_node = $1 \
                     ORDER BY o.insert_order ASC",
                    &[&node_id],
                )
                .map_err(backend_err)?;
            rows.iter()
                .map(|row| {
                    let operation = decode_operation(row, 0)?;
                    let sandbox = decode_sandbox(row, OPERATION_COL_COUNT)?;
                    let request =
                        decode_exec_request(row, OPERATION_COL_COUNT + SANDBOX_COL_COUNT)?;
                    Ok((operation, sandbox, request))
                })
                .collect()
        })
    }

    fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<(PersistedOperation, Option<PersistedExecResult>)>, StoreError> {
        self.with_client(true, |client| {
            let row = client
                .query_opt(
                    "SELECT \
                         o.operation_id, o.kind, o.tenant_id, o.sandbox_id, o.phase, \
                         o.generation, o.fence_token, o.command, o.error, \
                         r.operation_id, r.request_id, r.stdout, r.stderr, r.exit_code, r.error \
                     FROM mabox_operations o \
                     LEFT JOIN mabox_exec_results r \
                         ON r.operation_id = o.operation_id \
                     WHERE o.operation_id = $1",
                    &[&operation_id],
                )
                .map_err(backend_err)?;
            let Some(row) = row else {
                return Ok(None);
            };
            let operation = decode_operation(&row, 0)?;
            let result_op_id: Option<String> =
                row.try_get(OPERATION_COL_COUNT).map_err(backend_err)?;
            let result = if result_op_id.is_some() {
                Some(decode_exec_result(&row, OPERATION_COL_COUNT)?)
            } else {
                None
            };
            Ok(Some((operation, result)))
        })
    }

    fn check_ready(&self) -> Result<(), StoreError> {
        self.with_client(true, |client| {
            client.simple_query("SELECT 1").map_err(backend_err)?;
            Ok(())
        })
    }
}

fn load_state_in_transaction(
    transaction: &mut Transaction<'_>,
) -> Result<(ControlState, Option<String>), StoreError> {
    let meta = transaction
        .query_opt(
            "SELECT version, revision, next_sequence, xmin::text \
             FROM mabox_control_meta WHERE id = 1",
            &[],
        )
        .map_err(backend_err)?;
    let Some(meta) = meta else {
        return Ok((ControlState::default(), None));
    };
    let version = i32_to_u32(meta.try_get::<_, i32>(0).map_err(backend_err)?, "version")?;
    let store_revision = i64_to_u64(
        meta.try_get::<_, i64>(1).map_err(backend_err)?,
        "store_revision",
    )?;
    let next_sequence = i64_to_u64(
        meta.try_get::<_, i64>(2).map_err(backend_err)?,
        "next_sequence",
    )?;
    let xmin: String = meta.try_get(3).map_err(backend_err)?;

    let sandboxes = query_all(
        transaction,
        &format!("SELECT {SELECT_SANDBOX_COLS} FROM mabox_sandboxes ORDER BY insert_order ASC"),
        |row| decode_sandbox(row, 0),
    )?;
    let operations = query_all(
        transaction,
        &format!("SELECT {SELECT_OPERATION_COLS} FROM mabox_operations ORDER BY insert_order ASC"),
        |row| decode_operation(row, 0),
    )?;
    let idempotency = query_all(
        transaction,
        "SELECT tenant_id, idempotency_key, operation_id \
         FROM mabox_idempotency_keys ORDER BY insert_order ASC",
        decode_idempotency,
    )?;
    let nodes = query_all(
        transaction,
        "SELECT node_id, last_heartbeat_unix_ms, capacity_cpu, capacity_memory_mib \
         FROM mabox_nodes ORDER BY insert_order ASC",
        decode_node,
    )?;
    let exec_requests = query_all(
        transaction,
        "SELECT operation_id, tenant_id, sandbox_id, request \
         FROM mabox_exec_requests ORDER BY insert_order ASC",
        |row| decode_exec_request(row, 0),
    )?;
    let exec_results = query_all(
        transaction,
        "SELECT operation_id, request_id, stdout, stderr, exit_code, error \
         FROM mabox_exec_results ORDER BY insert_order ASC",
        |row| decode_exec_result(row, 0),
    )?;
    let audit_events = query_all(
        transaction,
        "SELECT event_id, at_unix_ms, tenant_id, sandbox_id, \
                action, actor, operation_id, details \
         FROM mabox_audit_events ORDER BY insert_order ASC",
        decode_audit_event,
    )?;

    Ok((
        ControlState {
            version,
            store_revision,
            sandboxes,
            operations,
            idempotency,
            nodes,
            exec_requests,
            exec_results,
            audit_events,
            next_sequence,
        },
        Some(xmin),
    ))
}

fn query_all<T>(
    transaction: &mut Transaction<'_>,
    sql: &str,
    decode: impl Fn(&Row) -> Result<T, StoreError>,
) -> Result<Vec<T>, StoreError> {
    transaction
        .query(sql, &[])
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

fn apply_state_delta(
    transaction: &mut Transaction<'_>,
    delta: &StateDelta<'_>,
) -> Result<(), StoreError> {
    apply_sandbox_delta(
        transaction,
        &delta.delete_sandboxes,
        &delta.upsert_sandboxes,
    )?;
    apply_operation_delta(
        transaction,
        &delta.delete_operations,
        &delta.upsert_operations,
    )?;
    apply_idempotency_delta(
        transaction,
        &delta.delete_idempotency,
        &delta.upsert_idempotency,
    )?;
    apply_node_delta(transaction, &delta.delete_nodes, &delta.upsert_nodes)?;
    apply_exec_request_delta(
        transaction,
        &delta.delete_exec_requests,
        &delta.upsert_exec_requests,
    )?;
    apply_exec_result_delta(
        transaction,
        &delta.delete_exec_results,
        &delta.upsert_exec_results,
    )?;
    apply_audit_delta(
        transaction,
        &delta.delete_audit_events,
        &delta.upsert_audit_events,
    )?;
    Ok(())
}

fn apply_sandbox_delta(
    transaction: &mut Transaction<'_>,
    deletes: &[(&str, &str)],
    upserts: &[(usize, &PersistedSandbox)],
) -> Result<(), StoreError> {
    for &(tenant, sandbox) in deletes {
        transaction
            .execute(
                "DELETE FROM mabox_sandboxes WHERE tenant_id = $1 AND sandbox_id = $2",
                &[&tenant, &sandbox],
            )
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
        let autopause_due_at = autopause_due_at(sandbox);
        let last_activity = u64_to_i64(sandbox.last_activity_unix_ms, "last_activity_unix_ms")?;
        let insert_order = usize_to_i64(order, "sandbox.insert_order")?;

        transaction
            .execute(
                "INSERT INTO mabox_sandboxes (\
                     tenant_id, sandbox_id, spec, desired, observed, runtime_generation, \
                     fence_token, assigned_node, checkpoint, lease_expires_at_unix_ms, \
                     lease_hard_deadline_unix_ms, lease_renewal_window_ms, revision, \
                     autopause_enabled, autopause_idle_ttl_ms, autopause_grace_period_ms, \
                     autopause_due_at_unix_ms, policy, last_activity_unix_ms, insert_order\
                 ) VALUES (\
                     $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, \
                     $11, $12, $13, $14, $15, $16, $17, $18, $19, $20\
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
                     insert_order = EXCLUDED.insert_order",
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
                    &autopause_due_at,
                    &Json(&sandbox.policy),
                    &last_activity,
                    &insert_order,
                ],
            )
            .map_err(backend_err)?;
    }
    Ok(())
}

fn apply_operation_delta(
    transaction: &mut Transaction<'_>,
    deletes: &[&str],
    upserts: &[(usize, &PersistedOperation)],
) -> Result<(), StoreError> {
    for &operation_id in deletes {
        transaction
            .execute(
                "DELETE FROM mabox_operations WHERE operation_id = $1",
                &[&operation_id],
            )
            .map_err(backend_err)?;
    }
    for &(order, operation) in upserts {
        let kind = operation_kind_to_str(operation.kind);
        let phase = operation_phase_to_str(operation.phase);
        let generation = u64_to_i64(operation.generation, "operation.generation")?;
        let fence_token = u64_to_i64(operation.fence_token, "operation.fence_token")?;
        let command = operation.command.as_ref().map(Json);
        let insert_order = usize_to_i64(order, "operation.insert_order")?;
        transaction
            .execute(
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
            .map_err(backend_err)?;
    }
    Ok(())
}

fn apply_idempotency_delta(
    transaction: &mut Transaction<'_>,
    deletes: &[(&str, &str)],
    upserts: &[(usize, &PersistedIdempotency)],
) -> Result<(), StoreError> {
    for &(tenant, key) in deletes {
        transaction
            .execute(
                "DELETE FROM mabox_idempotency_keys \
                 WHERE tenant_id = $1 AND idempotency_key = $2",
                &[&tenant, &key],
            )
            .map_err(backend_err)?;
    }
    for &(order, entry) in upserts {
        let insert_order = usize_to_i64(order, "idempotency.insert_order")?;
        transaction
            .execute(
                "INSERT INTO mabox_idempotency_keys (\
                     tenant_id, idempotency_key, operation_id, insert_order\
                 ) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (tenant_id, idempotency_key) DO UPDATE SET \
                     operation_id = EXCLUDED.operation_id, \
                     insert_order = EXCLUDED.insert_order",
                &[
                    &entry.tenant,
                    &entry.key,
                    &entry.operation_id,
                    &insert_order,
                ],
            )
            .map_err(backend_err)?;
    }
    Ok(())
}

fn apply_node_delta(
    transaction: &mut Transaction<'_>,
    deletes: &[&str],
    upserts: &[(usize, &PersistedNode)],
) -> Result<(), StoreError> {
    for &node_id in deletes {
        transaction
            .execute("DELETE FROM mabox_nodes WHERE node_id = $1", &[&node_id])
            .map_err(backend_err)?;
    }
    for &(order, node) in upserts {
        let heartbeat = u64_to_i64(node.last_heartbeat_unix_ms, "node.last_heartbeat_unix_ms")?;
        let capacity_cpu = i64::from(node.capacity_cpu);
        let capacity_memory = u64_to_i64(node.capacity_memory_mib, "node.capacity_memory_mib")?;
        let insert_order = usize_to_i64(order, "node.insert_order")?;
        transaction
            .execute(
                "INSERT INTO mabox_nodes (\
                     node_id, last_heartbeat_unix_ms, capacity_cpu, \
                     capacity_memory_mib, insert_order\
                 ) VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT (node_id) DO UPDATE SET \
                     last_heartbeat_unix_ms = EXCLUDED.last_heartbeat_unix_ms, \
                     capacity_cpu = EXCLUDED.capacity_cpu, \
                     capacity_memory_mib = EXCLUDED.capacity_memory_mib, \
                     insert_order = EXCLUDED.insert_order",
                &[
                    &node.id,
                    &heartbeat,
                    &capacity_cpu,
                    &capacity_memory,
                    &insert_order,
                ],
            )
            .map_err(backend_err)?;
    }
    Ok(())
}

fn apply_exec_request_delta(
    transaction: &mut Transaction<'_>,
    deletes: &[&str],
    upserts: &[(usize, &PersistedExecRequest)],
) -> Result<(), StoreError> {
    for &operation_id in deletes {
        transaction
            .execute(
                "DELETE FROM mabox_exec_requests WHERE operation_id = $1",
                &[&operation_id],
            )
            .map_err(backend_err)?;
    }
    for &(order, request) in upserts {
        let insert_order = usize_to_i64(order, "exec_request.insert_order")?;
        transaction
            .execute(
                "INSERT INTO mabox_exec_requests (\
                     operation_id, tenant_id, sandbox_id, request, insert_order\
                 ) VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT (operation_id) DO UPDATE SET \
                     tenant_id = EXCLUDED.tenant_id, \
                     sandbox_id = EXCLUDED.sandbox_id, \
                     request = EXCLUDED.request, \
                     insert_order = EXCLUDED.insert_order",
                &[
                    &request.operation_id,
                    &request.tenant,
                    &request.sandbox,
                    &Json(&request.request),
                    &insert_order,
                ],
            )
            .map_err(backend_err)?;
    }
    Ok(())
}

fn apply_exec_result_delta(
    transaction: &mut Transaction<'_>,
    deletes: &[&str],
    upserts: &[(usize, &PersistedExecResult)],
) -> Result<(), StoreError> {
    for &operation_id in deletes {
        transaction
            .execute(
                "DELETE FROM mabox_exec_results WHERE operation_id = $1",
                &[&operation_id],
            )
            .map_err(backend_err)?;
    }
    for &(order, result) in upserts {
        let request_id = u64_to_i64(result.request_id, "exec_result.request_id")?;
        let insert_order = usize_to_i64(order, "exec_result.insert_order")?;
        let stdout = result.stdout.as_slice();
        let stderr = result.stderr.as_slice();
        transaction
            .execute(
                "INSERT INTO mabox_exec_results (\
                     operation_id, request_id, stdout, stderr, \
                     exit_code, error, insert_order\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (operation_id) DO UPDATE SET \
                     request_id = EXCLUDED.request_id, \
                     stdout = EXCLUDED.stdout, \
                     stderr = EXCLUDED.stderr, \
                     exit_code = EXCLUDED.exit_code, \
                     error = EXCLUDED.error, \
                     insert_order = EXCLUDED.insert_order",
                &[
                    &result.operation_id,
                    &request_id,
                    &stdout,
                    &stderr,
                    &result.exit_code,
                    &result.error,
                    &insert_order,
                ],
            )
            .map_err(backend_err)?;
    }
    Ok(())
}

fn apply_audit_delta(
    transaction: &mut Transaction<'_>,
    deletes: &[&str],
    upserts: &[(usize, &AuditEvent)],
) -> Result<(), StoreError> {
    for &event_id in deletes {
        transaction
            .execute(
                "DELETE FROM mabox_audit_events WHERE event_id = $1",
                &[&event_id],
            )
            .map_err(backend_err)?;
    }
    for &(order, event) in upserts {
        let at_unix_ms = u64_to_i64(event.at_unix_ms, "audit_event.at_unix_ms")?;
        let insert_order = usize_to_i64(order, "audit_event.insert_order")?;
        transaction
            .execute(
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
            .map_err(backend_err)?;
    }
    Ok(())
}

fn decode_sandbox(row: &Row, offset: usize) -> Result<PersistedSandbox, StoreError> {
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
    })
}

fn decode_operation(row: &Row, offset: usize) -> Result<PersistedOperation, StoreError> {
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
    })
}

fn decode_idempotency(row: &Row) -> Result<PersistedIdempotency, StoreError> {
    Ok(PersistedIdempotency {
        tenant: row.try_get(0).map_err(backend_err)?,
        key: row.try_get(1).map_err(backend_err)?,
        operation_id: row.try_get(2).map_err(backend_err)?,
    })
}

fn decode_node(row: &Row) -> Result<PersistedNode, StoreError> {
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
    })
}

fn decode_exec_request(row: &Row, offset: usize) -> Result<PersistedExecRequest, StoreError> {
    let request: Json<ExecRequest> = row.try_get(offset + 3).map_err(backend_err)?;
    Ok(PersistedExecRequest {
        operation_id: row.try_get(offset).map_err(backend_err)?,
        tenant: row.try_get(offset + 1).map_err(backend_err)?,
        sandbox: row.try_get(offset + 2).map_err(backend_err)?,
        request: request.0,
    })
}

fn decode_exec_result(row: &Row, offset: usize) -> Result<PersistedExecResult, StoreError> {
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

fn effective_version(version: u32) -> u32 {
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
fn backend_err(error: postgres::Error) -> StoreError {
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

fn u64_to_i64(value: u64, field: &str) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::Backend(format!("{field} exceeds PostgreSQL BIGINT")))
}

fn i64_to_u64(value: i64, field: &str) -> Result<u64, StoreError> {
    u64::try_from(value)
        .map_err(|_| StoreError::Backend(format!("negative PostgreSQL BIGINT for {field}")))
}

fn u32_to_i32(value: u32, field: &str) -> Result<i32, StoreError> {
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

const fn desired_state_to_str(value: DesiredState) -> &'static str {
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

const fn sandbox_state_to_str(value: SandboxStateWire) -> &'static str {
    match value {
        SandboxStateWire::Creating => "Creating",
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

const fn operation_kind_to_str(value: OperationKind) -> &'static str {
    match value {
        OperationKind::Create => "Create",
        OperationKind::Start => "Start",
        OperationKind::Pause => "Pause",
        OperationKind::Resume => "Resume",
        OperationKind::Snapshot => "Snapshot",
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

const fn operation_phase_to_str(value: OperationPhase) -> &'static str {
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
            renewal_window: std::time::Duration::from_secs(5),
        }
    }

    fn key(tenant: &str, sandbox: &str) -> SandboxKey {
        SandboxKey::new(tenant, SandboxId::new(sandbox).expect("sandbox id")).expect("key")
    }

    #[test]
    fn normalized_store_redacts_dsn_and_clones_cleanly() {
        let store = NormalizedPostgresStore::new("postgres://user:secret@localhost:5432/mabox");
        let debug = format!("{store:?}");
        assert!(debug.contains("NormalizedPostgresStore"));
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("secret"));
        let cloned = store.clone();
        assert_eq!(cloned.dsn(), store.dsn());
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

        // Identical state produces an empty delta.
        let noop = compute_state_delta(&before, &before);
        assert_eq!(noop.upsert_sandboxes.len(), 0);
        assert_eq!(noop.delete_sandboxes.len(), 0);
        assert_eq!(noop.upsert_operations.len(), 0);
        assert_eq!(noop.upsert_idempotency.len(), 0);
        assert_eq!(noop.upsert_audit_events.len(), 0);

        // Single lease renewal updates only 1 sandbox row out of 10.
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

        // Creating one more sandbox appends only 1 row per relevant table.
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

        // General fallback: deleting a sandbox and mutating/deleting an audit event.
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
