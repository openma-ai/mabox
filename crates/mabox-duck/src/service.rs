//! Core `DuckService` orchestrating pure [`DuckSessionFsm`] transitions,
//! single-flight wake coalescing, WORM write-barrier commits, multi-tenant
//! authorization (`INV-SEC8`), `MaboxControlClient`, and `DuckQueryExecutor`.
//!
//! Strict async concurrency discipline:
//! - Every `Mutex` guard is acquired inside tiny synchronous helper methods and
//!   **dropped strictly before every `.await` suspension point**.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::config::{DEFAULT_BRANCH, MaboxDuckConfig, validate_identifier};
use crate::executor::{
    DuckQueryExecutor, ExecutorError, QueryExecutionResult, SqlIntent, classify_and_guard_sql,
    sha256_hex,
};
use crate::flight_sql::{ColumnarFlightResponse, LakeProtocolInfo, to_columnar_flight_response};
use crate::fsm::{
    DuckSessionEffect, DuckSessionError, DuckSessionEvent, DuckSessionFsm, DuckSessionState,
    LakeOperation, LeaseState, SessionPhase, evaluate_tenant_access,
};
use crate::gc::{DEFAULT_ORPHAN_GC_GRACE_MS, OrphanGcReport, OrphanParquetCompactor};
use crate::mabox_api::MaboxControlClient;
use crate::mount_plan::{
    SandboxMountPlan, build_sandbox_mount_plan, canonical_branch_data_prefix, canonical_lake_prefix,
};
use crate::pg_catalog::PgDuckLakeCatalogClient;
use crate::store::{
    BranchRecord, LakeRecord, QueryAuditRecord, SnapshotRecord, SqliteDuckStore, StoreError,
};

/// Authenticated caller identity extracted by the HTTP server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallerIdentity {
    pub tenant: String,
    pub is_admin: bool,
}

impl CallerIdentity {
    #[must_use]
    pub fn tenant_user(tenant: impl Into<String>) -> Self {
        Self {
            tenant: tenant.into(),
            is_admin: false,
        }
    }

    #[must_use]
    pub fn admin(tenant: impl Into<String>) -> Self {
        Self {
            tenant: tenant.into(),
            is_admin: true,
        }
    }
}

/// Request payload for `POST /v1/lakes`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateLakeRequest {
    pub config: MaboxDuckConfig,
}

/// Request payload for `POST /v1/lakes/{id}/query`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QueryLakeRequest {
    pub sql: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub read_only: bool,
}

/// Response returned by `POST /v1/lakes/{id}/query`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QueryLakeResponse {
    pub lake_id: String,
    pub tenant: String,
    pub branch: String,
    pub session_epoch: u64,
    pub snapshot: u64,
    pub intent: SqlIntent,
    pub result: QueryExecutionResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_snapshot: Option<SnapshotRecord>,
}

/// Request payload for `POST /v1/lakes/{id}/branches`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateBranchRequest {
    pub branch: String,
    #[serde(default)]
    pub from_branch: Option<String>,
}

/// Request payload for `POST /v1/lakes/{id}/sessions/pause`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PauseSessionRequest {
    #[serde(default)]
    pub branch: Option<String>,
}

/// Request payload for `POST /v1/lakes/{id}/gc`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RunOrphanGcRequest {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub gc_grace_ms: Option<u64>,
}

/// Detailed view returned by `GET /v1/lakes/{id}`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LakeDetailResponse {
    pub lake: LakeRecord,
    pub branches: Vec<BranchRecord>,
    pub sessions: BTreeMap<String, DuckSessionState>,
}

/// Health and metrics view returned by `GET /healthz`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub engine_backend: String,
    pub active_sessions: usize,
}

/// Errors returned by [`DuckService`] with clean HTTP status mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceError {
    BadRequest(String),
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    Upstream(String),
    Internal(String),
}

impl ServiceError {
    /// Returns the corresponding HTTP status code.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::BadRequest(_) => 400,
            Self::Forbidden(_) => 403,
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::Upstream(_) => 502,
            Self::Internal(_) => 500,
        }
    }
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(m)
            | Self::Forbidden(m)
            | Self::NotFound(m)
            | Self::Conflict(m)
            | Self::Upstream(m)
            | Self::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ServiceError {}

impl From<StoreError> for ServiceError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::AlreadyExists(m) => Self::Conflict(m),
            StoreError::NotFound(m) => Self::NotFound(m),
            StoreError::Database(m) => Self::Internal(m),
        }
    }
}

impl From<ExecutorError> for ServiceError {
    fn from(err: ExecutorError) -> Self {
        match err {
            ExecutorError::SecurityViolation(m) | ExecutorError::ReadOnlyViolation(m) => {
                Self::Forbidden(m)
            }
            ExecutorError::EmptySql => Self::BadRequest(err.to_string()),
            ExecutorError::ExecutionFailed(m) => Self::Upstream(m),
        }
    }
}

impl From<DuckSessionError> for ServiceError {
    fn from(err: DuckSessionError) -> Self {
        match err {
            DuckSessionError::CannotPauseWithActiveWork
            | DuckSessionError::ActiveWriteInProgress
            | DuckSessionError::ConcurrencyLimitExceeded
            | DuckSessionError::WakeWaiterLimitExceeded
            | DuckSessionError::StaleEpoch { .. }
            | DuckSessionError::ParquetNotDurable => Self::Conflict(err.to_string()),
            _ => Self::BadRequest(err.to_string()),
        }
    }
}

type SessionKey = (String, String, String);

struct SessionSlot {
    fsm: DuckSessionState,
    wake_notify: Arc<Notify>,
    last_wake_error: Option<String>,
}

impl SessionSlot {
    fn new(initial_snapshot: u64) -> Self {
        let mut fsm = DuckSessionState::default();
        if initial_snapshot > 0 {
            fsm.catalog_snapshot = initial_snapshot;
            fsm.committed_parquet_durable = true;
        }
        Self {
            fsm,
            wake_notify: Arc::new(Notify::new()),
            last_wake_error: None,
        }
    }
}

enum WakeAdmission {
    Immediate { epoch: u64 },
    Leader { notify: Arc<Notify> },
    Follower { notify: Arc<Notify> },
}

/// Top-level `mabox-duck` service.
pub struct DuckService {
    store: Arc<SqliteDuckStore>,
    control: Arc<dyn MaboxControlClient>,
    executor: Arc<dyn DuckQueryExecutor>,
    compactor: Option<Arc<OrphanParquetCompactor>>,
    pg_catalog: Option<Arc<PgDuckLakeCatalogClient>>,
    sessions: Mutex<BTreeMap<SessionKey, SessionSlot>>,
}

fn unix_now_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

fn deterministic_sandbox_id(tenant: &str, lake_id: &str, branch: &str) -> String {
    let digest = sha256_hex(format!("{tenant}/{lake_id}/{branch}").as_bytes());
    format!("duck-{}-{}", lake_id, &digest[..10])
}

impl DuckService {
    /// Creates a new [`DuckService`] wiring store, `mabox-control` client, and executor.
    #[must_use]
    pub fn new(
        store: Arc<SqliteDuckStore>,
        control: Arc<dyn MaboxControlClient>,
        executor: Arc<dyn DuckQueryExecutor>,
    ) -> Self {
        Self {
            store,
            control,
            executor,
            compactor: None,
            pg_catalog: None,
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Attaches a trusted out-of-band [`OrphanParquetCompactor`] for `POST /v1/lakes/{id}/gc`.
    #[must_use]
    pub fn with_compactor(mut self, compactor: Arc<OrphanParquetCompactor>) -> Self {
        self.compactor = Some(compactor);
        self
    }

    /// Attaches a `#90` HA PostgreSQL `DuckLake` catalog coordinator.
    #[must_use]
    pub fn with_pg_catalog(mut self, pg_catalog: Arc<PgDuckLakeCatalogClient>) -> Self {
        self.pg_catalog = Some(pg_catalog);
        self
    }

    /// Returns server health and active session count.
    #[must_use]
    pub fn health(&self) -> HealthResponse {
        let active = self.sessions.lock().map_or(0, |map| {
            map.values()
                .filter(|slot| slot.fsm.session_phase == SessionPhase::Running)
                .count()
        });
        HealthResponse {
            status: "ok".to_owned(),
            engine_backend: self.executor.backend_name().to_owned(),
            active_sessions: active,
        }
    }

    /// Registers a new tenant lake and validates its WORM `MountSpec` upfront.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError`] on invalid config, tenant name, or duplicate lake.
    pub fn create_lake(
        &self,
        caller: &CallerIdentity,
        req: CreateLakeRequest,
    ) -> Result<LakeDetailResponse, ServiceError> {
        validate_identifier("tenant", &caller.tenant)
            .map_err(|e| ServiceError::BadRequest(e.to_string()))?;
        req.config
            .validate()
            .map_err(|e| ServiceError::BadRequest(e.to_string()))?;

        // Fail closed upfront if mount spec violates WORM/zero-secret invariants.
        let plan = build_sandbox_mount_plan(&caller.tenant, &req.config, DEFAULT_BRANCH, false)
            .map_err(ServiceError::BadRequest)?;

        let lake_id = req.config.lake.name.clone();
        let sandbox_id = deterministic_sandbox_id(&caller.tenant, &lake_id, DEFAULT_BRANCH);
        let record = LakeRecord {
            lake_id: lake_id.clone(),
            tenant: caller.tenant.clone(),
            config: req.config,
            created_at_ms: unix_now_ms(),
        };
        let main_branch = self
            .store
            .create_lake(&record, &plan.data_prefix, &sandbox_id)?;
        Ok(LakeDetailResponse {
            lake: record,
            branches: vec![main_branch],
            sessions: BTreeMap::from([(DEFAULT_BRANCH.to_owned(), DuckSessionState::default())]),
        })
    }

    /// Lists all lakes owned by the caller's tenant.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError`] on store failure or invalid tenant.
    pub fn list_lakes(&self, caller: &CallerIdentity) -> Result<Vec<LakeRecord>, ServiceError> {
        validate_identifier("tenant", &caller.tenant)
            .map_err(|e| ServiceError::BadRequest(e.to_string()))?;
        Ok(self.store.list_lakes(&caller.tenant)?)
    }

    fn load_authorized_lake(
        &self,
        caller: &CallerIdentity,
        lake_id: &str,
        op: LakeOperation,
    ) -> Result<LakeRecord, ServiceError> {
        if let Some(owned) = self.store.get_lake(&caller.tenant, lake_id)? {
            evaluate_tenant_access(&caller.tenant, caller.is_admin, &owned.tenant, op)
                .map_err(|e| ServiceError::Forbidden(e.to_owned()))?;
            return Ok(owned);
        }
        if let Some(other) = self.store.find_lake_by_id(lake_id)? {
            evaluate_tenant_access(&caller.tenant, caller.is_admin, &other.tenant, op)
                .map_err(|e| ServiceError::Forbidden(e.to_owned()))?;
            return Ok(other);
        }
        Err(ServiceError::NotFound(format!(
            "lake `{lake_id}` not found"
        )))
    }

    /// Inspects a lake, its branches, and current pure FSM session states.
    ///
    /// # Errors
    ///
    /// Returns `Forbidden` on cross-tenant access or `NotFound` if missing.
    pub fn get_lake_detail(
        &self,
        caller: &CallerIdentity,
        lake_id: &str,
    ) -> Result<LakeDetailResponse, ServiceError> {
        let lake = self.load_authorized_lake(caller, lake_id, LakeOperation::Inspect)?;
        let branches = self.store.list_branches(&lake.tenant, &lake.lake_id)?;
        let sessions = self.snapshot_lake_sessions(&lake.tenant, &lake.lake_id, &branches)?;
        Ok(LakeDetailResponse {
            lake,
            branches,
            sessions,
        })
    }

    /// Exports the verified WORM `MountSpec` and hardened `DuckDB` init SQL.
    ///
    /// # Errors
    ///
    /// Returns `Forbidden` on cross-tenant access or `NotFound` on missing lake/branch.
    pub fn get_mount_plan(
        &self,
        caller: &CallerIdentity,
        lake_id: &str,
        branch: Option<&str>,
        read_only: bool,
    ) -> Result<SandboxMountPlan, ServiceError> {
        let lake = self.load_authorized_lake(caller, lake_id, LakeOperation::Inspect)?;
        let target_branch = branch.unwrap_or(DEFAULT_BRANCH);
        let _branch_rec = self
            .store
            .get_branch(&lake.tenant, &lake.lake_id, target_branch)?
            .ok_or_else(|| {
                ServiceError::NotFound(format!(
                    "branch `{target_branch}` not found on lake `{lake_id}`"
                ))
            })?;
        build_sandbox_mount_plan(&lake.tenant, &lake.config, target_branch, read_only)
            .map_err(ServiceError::BadRequest)
    }

    /// Creates an O(1) logical analytical branch sharing immutable parent Parquet files.
    ///
    /// # Errors
    ///
    /// Returns `Forbidden` on cross-tenant access, `NotFound` if parent missing, or `Conflict` if branch exists.
    pub async fn create_branch(
        &self,
        caller: &CallerIdentity,
        lake_id: &str,
        req: CreateBranchRequest,
    ) -> Result<BranchRecord, ServiceError> {
        validate_identifier("branch", &req.branch)
            .map_err(|e| ServiceError::BadRequest(e.to_string()))?;
        let lake = self.load_authorized_lake(caller, lake_id, LakeOperation::CreateBranch)?;
        let parent_name = req.from_branch.as_deref().unwrap_or(DEFAULT_BRANCH);
        let parent = self
            .store
            .get_branch(&lake.tenant, &lake.lake_id, parent_name)?
            .ok_or_else(|| {
                ServiceError::NotFound(format!(
                    "parent branch `{parent_name}` not found on lake `{lake_id}`"
                ))
            })?;

        let write_prefix = canonical_branch_data_prefix(&lake.tenant, &lake.config, &req.branch);
        let sandbox_id = deterministic_sandbox_id(&lake.tenant, &lake.lake_id, &req.branch);
        let new_branch = BranchRecord {
            lake_id: lake.lake_id.clone(),
            tenant: lake.tenant.clone(),
            branch: req.branch.clone(),
            parent_branch: Some(parent.branch.clone()),
            parent_snapshot: parent.head_snapshot,
            head_snapshot: parent.head_snapshot,
            write_prefix,
            sandbox_id,
            created_at_ms: unix_now_ms(),
        };
        self.store.create_branch(&new_branch)?;
        self.control
            .fork_sandbox(
                &lake.tenant,
                &parent.sandbox_id,
                &new_branch.sandbox_id,
                new_branch.created_at_ms,
            )
            .await
            .map_err(|e| ServiceError::Upstream(e.to_string()))?;
        if let Some(pg) = &self.pg_catalog {
            pg.fork_branch_catalog(
                &lake.tenant,
                &lake.lake_id,
                &parent.branch,
                &new_branch.branch,
                parent.head_snapshot,
                &new_branch.write_prefix,
                new_branch.created_at_ms,
            )
            .await
            .map_err(|e| ServiceError::Upstream(e.to_string()))?;
        }
        self.executor
            .clone_branch_state(
                &lake.tenant,
                &lake.lake_id,
                &parent.branch,
                &new_branch.branch,
            )
            .await?;
        Ok(new_branch)
    }

    /// Lists branches on a lake.
    ///
    /// # Errors
    ///
    /// Returns `Forbidden` or `NotFound`.
    pub fn list_branches(
        &self,
        caller: &CallerIdentity,
        lake_id: &str,
    ) -> Result<Vec<BranchRecord>, ServiceError> {
        let lake = self.load_authorized_lake(caller, lake_id, LakeOperation::Inspect)?;
        Ok(self.store.list_branches(&lake.tenant, &lake.lake_id)?)
    }

    /// Executes a SQL query through:
    /// 1. Tenant non-interference check (`INV-SEC8`) & fail-closed SQL guard
    /// 2. Pure [`DuckSessionFsm`] single-flight coalesced wake (`INV-S19`, `INV-L6`)
    /// 3. For writes: `BeginWriteTx` -> WORM `WriteThrough` durability -> `VfsWriteThroughAcked` -> `CatalogCommitAcked`
    /// 4. Guaranteed `FinishQuery` cleanup & audit receipt persistence.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError`] on auth denial, SQL escape attempt, wake failure, or execution failure.
    pub async fn query_lake(
        &self,
        caller: &CallerIdentity,
        lake_id: &str,
        req: QueryLakeRequest,
    ) -> Result<QueryLakeResponse, ServiceError> {
        let intent = classify_and_guard_sql(&req.sql)?;
        if req.read_only && intent == SqlIntent::WriteMutation {
            return Err(ServiceError::Forbidden(
                "read-only query session rejected mutating SQL statement".to_owned(),
            ));
        }
        let op = match intent {
            SqlIntent::ReadOnly => LakeOperation::QueryRead,
            SqlIntent::WriteMutation => LakeOperation::QueryWrite,
        };
        let lake = self.load_authorized_lake(caller, lake_id, op)?;
        let branch_name = req.branch.as_deref().unwrap_or(DEFAULT_BRANCH);
        let branch_rec = self
            .store
            .get_branch(&lake.tenant, &lake.lake_id, branch_name)?
            .ok_or_else(|| {
                ServiceError::NotFound(format!(
                    "branch `{branch_name}` not found on lake `{lake_id}`"
                ))
            })?;

        let plan = build_sandbox_mount_plan(&lake.tenant, &lake.config, branch_name, req.read_only)
            .map_err(ServiceError::BadRequest)?;
        let key: SessionKey = (
            lake.tenant.clone(),
            lake.lake_id.clone(),
            branch_rec.branch.clone(),
        );

        let session_epoch = self
            .admit_and_wake_session(&key, &branch_rec, &lake.config, &plan)
            .await?;

        let sql_hash = sha256_hex(req.sql.as_bytes());
        let outcome = self
            .execute_admitted_query(
                &key,
                &branch_rec,
                &plan,
                &req.sql,
                &sql_hash,
                intent,
                session_epoch,
            )
            .await;

        // Always release the active query slot cleanly so future idle pause is never wedged.
        let _ = self.apply_fsm_event(
            &key,
            branch_rec.head_snapshot,
            DuckSessionEvent::FinishQuery,
        );

        match outcome {
            Ok((result, snapshot, committed_snapshot)) => {
                let _ = self.store.record_query_audit(&QueryAuditRecord {
                    lake_id: lake.lake_id.clone(),
                    tenant: lake.tenant.clone(),
                    branch: branch_rec.branch.clone(),
                    sql_sha256: sql_hash,
                    is_write: intent == SqlIntent::WriteMutation,
                    rows_returned: u64::try_from(result.rows.len()).unwrap_or(u64::MAX),
                    rows_affected: result.rows_affected,
                    engine_backend: result.engine_backend.clone(),
                    status: "ok".to_owned(),
                    executed_at_ms: unix_now_ms(),
                });
                Ok(QueryLakeResponse {
                    lake_id: lake.lake_id,
                    tenant: lake.tenant,
                    branch: branch_rec.branch,
                    session_epoch,
                    snapshot,
                    intent,
                    result,
                    committed_snapshot,
                })
            }
            Err(err) => {
                let _ = self.store.record_query_audit(&QueryAuditRecord {
                    lake_id: lake.lake_id,
                    tenant: lake.tenant,
                    branch: branch_rec.branch,
                    sql_sha256: sql_hash,
                    is_write: intent == SqlIntent::WriteMutation,
                    rows_returned: 0,
                    rows_affected: 0,
                    engine_backend: self.executor.backend_name().to_owned(),
                    status: format!("error: {err}"),
                    executed_at_ms: unix_now_ms(),
                });
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn execute_admitted_query(
        &self,
        key: &SessionKey,
        branch_rec: &BranchRecord,
        plan: &SandboxMountPlan,
        sql: &str,
        sql_hash: &str,
        intent: SqlIntent,
        session_epoch: u64,
    ) -> Result<(QueryExecutionResult, u64, Option<SnapshotRecord>), ServiceError> {
        match intent {
            SqlIntent::ReadOnly => {
                let current_snap = self.current_snapshot(key, branch_rec.head_snapshot)?;
                let res = self
                    .executor
                    .execute_sql(&branch_rec.sandbox_id, plan, sql, intent, current_snap)
                    .await?;
                Ok((res, current_snap, None))
            }
            SqlIntent::WriteMutation => {
                // Ensure session lease is fresh before opening WORM write barrier.
                self.ensure_fresh_lease(key, branch_rec.head_snapshot)?;
                let (state_after_begin, _) = self.apply_fsm_event(
                    key,
                    branch_rec.head_snapshot,
                    DuckSessionEvent::BeginWriteTx,
                )?;
                let next_snapshot = state_after_begin.catalog_snapshot.saturating_add(1);

                let exec_res = self
                    .executor
                    .execute_sql(&branch_rec.sandbox_id, plan, sql, intent, next_snapshot)
                    .await;
                let result = match exec_res {
                    Ok(res) => res,
                    Err(err) => {
                        let _ = self.apply_fsm_event(
                            key,
                            branch_rec.head_snapshot,
                            DuckSessionEvent::VfsWriteThroughFailed {
                                epoch: session_epoch,
                            },
                        );
                        return Err(ServiceError::from(err));
                    }
                };

                // Confirm VFS WriteThrough remote durability strictly BEFORE catalog commit (INV-S19).
                let Some(parquet_path) = result.written_parquet_path.clone() else {
                    let _ = self.apply_fsm_event(
                        key,
                        branch_rec.head_snapshot,
                        DuckSessionEvent::AbortUncommittedTx,
                    );
                    return Err(ServiceError::Internal(
                        "INV-S19 blocked: write executor produced no durable WORM Parquet artifact"
                            .to_owned(),
                    ));
                };
                let parquet_sha256 = result
                    .written_parquet_sha256
                    .clone()
                    .unwrap_or_else(|| sha256_hex(parquet_path.as_bytes()));

                if let Err(err) = self.apply_fsm_event(
                    key,
                    branch_rec.head_snapshot,
                    DuckSessionEvent::VfsWriteThroughAcked {
                        epoch: session_epoch,
                    },
                ) {
                    let _ = self.apply_fsm_event(
                        key,
                        branch_rec.head_snapshot,
                        DuckSessionEvent::AbortUncommittedTx,
                    );
                    return Err(err);
                }

                // Persist catalog snapshot receipt in optional #90 HA PG & SQLite store
                // strictly before advancing FSM to CatalogCommitted (`INV-S19`).
                let snap_record = SnapshotRecord {
                    lake_id: branch_rec.lake_id.clone(),
                    tenant: branch_rec.tenant.clone(),
                    branch: branch_rec.branch.clone(),
                    snapshot: next_snapshot,
                    session_epoch,
                    parquet_path,
                    parquet_sha256,
                    sql_sha256: sql_hash.to_owned(),
                    committed_at_ms: unix_now_ms(),
                };
                if let Some(pg) = &self.pg_catalog
                    && let Err(err) = pg
                        .record_snapshot_file(
                            &snap_record.tenant,
                            &snap_record.lake_id,
                            &snap_record.branch,
                            snap_record.snapshot,
                            &snap_record.parquet_path,
                            &snap_record.parquet_sha256,
                            snap_record.session_epoch,
                            snap_record.committed_at_ms,
                        )
                        .await
                {
                    let _ = self.apply_fsm_event(
                        key,
                        branch_rec.head_snapshot,
                        DuckSessionEvent::AbortUncommittedTx,
                    );
                    return Err(ServiceError::Upstream(err.to_string()));
                }
                if let Err(err) = self.store.record_snapshot_commit(&snap_record) {
                    let _ = self.apply_fsm_event(
                        key,
                        branch_rec.head_snapshot,
                        DuckSessionEvent::AbortUncommittedTx,
                    );
                    return Err(ServiceError::from(err));
                }

                let (committed_state, _) = self.apply_fsm_event(
                    key,
                    branch_rec.head_snapshot,
                    DuckSessionEvent::CatalogCommitAcked {
                        epoch: session_epoch,
                    },
                )?;
                Ok((result, committed_state.catalog_snapshot, Some(snap_record)))
            }
        }
    }

    /// Explicitly pauses an idle tenant lake/branch sandbox to `$0` RAM (`INV-S19`).
    ///
    /// # Errors
    ///
    /// Returns `Conflict` if any query or write barrier is still active.
    pub async fn pause_session(
        &self,
        caller: &CallerIdentity,
        lake_id: &str,
        req: PauseSessionRequest,
    ) -> Result<DuckSessionState, ServiceError> {
        let lake = self.load_authorized_lake(caller, lake_id, LakeOperation::PauseSession)?;
        let branch_name = req.branch.as_deref().unwrap_or(DEFAULT_BRANCH);
        let branch_rec = self
            .store
            .get_branch(&lake.tenant, &lake.lake_id, branch_name)?
            .ok_or_else(|| {
                ServiceError::NotFound(format!(
                    "branch `{branch_name}` not found on lake `{lake_id}`"
                ))
            })?;
        let key: SessionKey = (
            lake.tenant.clone(),
            lake.lake_id.clone(),
            branch_rec.branch.clone(),
        );

        let current = self.session_state(&key, branch_rec.head_snapshot)?;
        if current.session_phase == SessionPhase::Paused {
            return Ok(current);
        }

        let (paused_state, effects) = self.apply_fsm_event(
            &key,
            branch_rec.head_snapshot,
            DuckSessionEvent::RequestIdlePause,
        )?;
        if effects.contains(&DuckSessionEffect::TriggerSandboxPause) {
            let cp_id = format!("duck-cp-{}-e{}", branch_rec.branch, current.session_epoch);
            self.control
                .pause_sandbox(&lake.tenant, &branch_rec.sandbox_id, &cp_id)
                .await
                .map_err(|e| ServiceError::Upstream(e.to_string()))?;
        }
        Ok(paused_state)
    }

    /// Executes a SQL query and packs results into Arrow-aligned dense columnar vectors.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError`] on auth denial, SQL guard rejection, or execution failure.
    pub async fn query_columnar(
        &self,
        caller: &CallerIdentity,
        lake_id: &str,
        req: QueryLakeRequest,
    ) -> Result<ColumnarFlightResponse, ServiceError> {
        let resp = self.query_lake(caller, lake_id, req).await?;
        Ok(to_columnar_flight_response(resp))
    }

    /// Returns protocol & `#95` PG connection-parking descriptors for `lake_id`.
    ///
    /// # Errors
    ///
    /// Returns `Forbidden` on cross-tenant access or `NotFound` if lake is missing.
    pub fn protocol_info(
        &self,
        caller: &CallerIdentity,
        lake_id: &str,
        pg_wire_listen: Option<String>,
    ) -> Result<LakeProtocolInfo, ServiceError> {
        let lake = self.load_authorized_lake(caller, lake_id, LakeOperation::Inspect)?;
        let plan = build_sandbox_mount_plan(&lake.tenant, &lake.config, DEFAULT_BRANCH, true)
            .map_err(ServiceError::BadRequest)?;
        Ok(LakeProtocolInfo {
            lake_id: lake.lake_id.clone(),
            tenant: lake.tenant,
            http_query_path: format!("/v1/lakes/{}/query", lake.lake_id),
            flight_columnar_path: format!("/v1/lakes/{}/flight/query", lake.lake_id),
            pg_wire_listen,
            pg_connection_parking: plan.connection_parking,
            pg_database_format: format!("{}[@<branch>]", lake.lake_id),
        })
    }

    /// Runs a trusted out-of-band grace-window orphan Parquet GC sweep (`INV-S20`)
    /// against `lake_id` using the current wall clock.
    ///
    /// # Errors
    ///
    /// Returns `Forbidden` on cross-tenant access, `Conflict` if no compactor is configured,
    /// or `Upstream` if authoritative live-set fetch or storage listing/deletion fails.
    pub async fn run_orphan_gc(
        &self,
        caller: &CallerIdentity,
        lake_id: &str,
        req: RunOrphanGcRequest,
    ) -> Result<OrphanGcReport, ServiceError> {
        self.run_orphan_gc_at(caller, lake_id, req, unix_now_ms())
            .await
    }

    /// Runs a trusted out-of-band grace-window orphan Parquet GC sweep at an explicit
    /// `now_unix_ms` clock timestamp (fail-closed if authoritative PG catalog fails).
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError`] on authorization, catalog, or storage failure.
    pub async fn run_orphan_gc_at(
        &self,
        caller: &CallerIdentity,
        lake_id: &str,
        req: RunOrphanGcRequest,
        now_unix_ms: u64,
    ) -> Result<OrphanGcReport, ServiceError> {
        let lake = self.load_authorized_lake(caller, lake_id, LakeOperation::RunOrphanGc)?;
        let Some(compactor) = &self.compactor else {
            return Err(ServiceError::Conflict(
                "orphan Parquet compactor is not configured on this server".to_owned(),
            ));
        };
        let mut authoritative_live = self
            .store
            .list_all_live_parquet_paths(&lake.tenant, &lake.lake_id)?;
        if let Some(pg) = &self.pg_catalog {
            let pg_live = pg
                .list_authoritative_live_files(&lake.tenant, &lake.lake_id)
                .await
                .map_err(|e| {
                    ServiceError::Upstream(format!(
                        "INV-S20 fail-closed PG catalog live-set fetch failed: {e}"
                    ))
                })?;
            authoritative_live.extend(pg_live);
        }
        let prefix = canonical_lake_prefix(&lake.tenant, &lake.config);
        let grace_ms = req.gc_grace_ms.unwrap_or(DEFAULT_ORPHAN_GC_GRACE_MS);
        compactor
            .sweep_orphans(
                &prefix,
                &authoritative_live,
                now_unix_ms,
                grace_ms,
                req.dry_run,
            )
            .await
            .map_err(|e| ServiceError::Upstream(e.to_string()))
    }

    async fn admit_and_wake_session(
        &self,
        key: &SessionKey,
        branch_rec: &BranchRecord,
        cfg: &MaboxDuckConfig,
        plan: &SandboxMountPlan,
    ) -> Result<u64, ServiceError> {
        let admission = self.begin_query_admission(key, branch_rec.head_snapshot)?;
        match admission {
            WakeAdmission::Immediate { epoch } => Ok(epoch),
            WakeAdmission::Leader { notify } => {
                match self
                    .control
                    .ensure_sandbox_running(&branch_rec.sandbox_id, cfg, plan)
                    .await
                {
                    Ok(_) => {
                        let epoch = self.finish_wake_success(key, branch_rec.head_snapshot)?;
                        notify.notify_waiters();
                        Ok(epoch)
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        self.finish_wake_failure(key, branch_rec.head_snapshot, msg.clone())?;
                        notify.notify_waiters();
                        Err(ServiceError::Upstream(msg))
                    }
                }
            }
            WakeAdmission::Follower { notify } => {
                notify.notified().await;
                self.read_wake_outcome(key, branch_rec.head_snapshot)
            }
        }
    }

    fn begin_query_admission(
        &self,
        key: &SessionKey,
        initial_snapshot: u64,
    ) -> Result<WakeAdmission, ServiceError> {
        let mut map = self
            .sessions
            .lock()
            .map_err(|_| ServiceError::Internal("session map lock poisoned".to_owned()))?;
        let slot = map
            .entry(key.clone())
            .or_insert_with(|| SessionSlot::new(initial_snapshot));
        let (next, effects) = DuckSessionFsm::step(&slot.fsm, DuckSessionEvent::SubmitQuery)?;
        slot.fsm = next;
        for eff in effects {
            match eff {
                DuckSessionEffect::DispatchImmediateQuery { session_epoch } => {
                    return Ok(WakeAdmission::Immediate {
                        epoch: session_epoch,
                    });
                }
                DuckSessionEffect::TriggerSingleFlightWake => {
                    slot.last_wake_error = None;
                    slot.wake_notify = Arc::new(Notify::new());
                    return Ok(WakeAdmission::Leader {
                        notify: Arc::clone(&slot.wake_notify),
                    });
                }
                DuckSessionEffect::CoalesceWaiter => {
                    return Ok(WakeAdmission::Follower {
                        notify: Arc::clone(&slot.wake_notify),
                    });
                }
                _ => {}
            }
        }
        Err(ServiceError::Internal(
            "SubmitQuery produced no dispatch/wake effect".to_owned(),
        ))
    }

    fn finish_wake_success(
        &self,
        key: &SessionKey,
        initial_snapshot: u64,
    ) -> Result<u64, ServiceError> {
        let mut map = self
            .sessions
            .lock()
            .map_err(|_| ServiceError::Internal("session map lock poisoned".to_owned()))?;
        let slot = map
            .entry(key.clone())
            .or_insert_with(|| SessionSlot::new(initial_snapshot));
        let (next, _) = DuckSessionFsm::step(&slot.fsm, DuckSessionEvent::WakeSucceeded)?;
        let epoch = next.session_epoch;
        slot.fsm = next;
        slot.last_wake_error = None;
        Ok(epoch)
    }

    fn finish_wake_failure(
        &self,
        key: &SessionKey,
        initial_snapshot: u64,
        reason: String,
    ) -> Result<(), ServiceError> {
        let mut map = self
            .sessions
            .lock()
            .map_err(|_| ServiceError::Internal("session map lock poisoned".to_owned()))?;
        let slot = map
            .entry(key.clone())
            .or_insert_with(|| SessionSlot::new(initial_snapshot));
        let (next, _) = DuckSessionFsm::step(&slot.fsm, DuckSessionEvent::WakeFailed)?;
        slot.fsm = next;
        slot.last_wake_error = Some(reason);
        Ok(())
    }

    fn read_wake_outcome(
        &self,
        key: &SessionKey,
        initial_snapshot: u64,
    ) -> Result<u64, ServiceError> {
        let mut map = self
            .sessions
            .lock()
            .map_err(|_| ServiceError::Internal("session map lock poisoned".to_owned()))?;
        let slot = map
            .entry(key.clone())
            .or_insert_with(|| SessionSlot::new(initial_snapshot));
        if slot.fsm.session_phase == SessionPhase::Running {
            Ok(slot.fsm.session_epoch)
        } else {
            Err(ServiceError::Upstream(
                slot.last_wake_error.clone().unwrap_or_else(|| {
                    "sandbox wake failed before session became running".to_owned()
                }),
            ))
        }
    }

    fn ensure_fresh_lease(
        &self,
        key: &SessionKey,
        initial_snapshot: u64,
    ) -> Result<(), ServiceError> {
        let mut map = self
            .sessions
            .lock()
            .map_err(|_| ServiceError::Internal("session map lock poisoned".to_owned()))?;
        let slot = map
            .entry(key.clone())
            .or_insert_with(|| SessionSlot::new(initial_snapshot));
        if slot.fsm.lease_state == LeaseState::Expired {
            let (next, _) = DuckSessionFsm::step(&slot.fsm, DuckSessionEvent::RenewLease)?;
            slot.fsm = next;
        }
        Ok(())
    }

    fn apply_fsm_event(
        &self,
        key: &SessionKey,
        initial_snapshot: u64,
        event: DuckSessionEvent,
    ) -> Result<(DuckSessionState, Vec<DuckSessionEffect>), ServiceError> {
        let mut map = self
            .sessions
            .lock()
            .map_err(|_| ServiceError::Internal("session map lock poisoned".to_owned()))?;
        let slot = map
            .entry(key.clone())
            .or_insert_with(|| SessionSlot::new(initial_snapshot));
        let (next, effects) = DuckSessionFsm::step(&slot.fsm, event)?;
        slot.fsm = next.clone();
        Ok((next, effects))
    }

    fn current_snapshot(
        &self,
        key: &SessionKey,
        initial_snapshot: u64,
    ) -> Result<u64, ServiceError> {
        Ok(self.session_state(key, initial_snapshot)?.catalog_snapshot)
    }

    fn session_state(
        &self,
        key: &SessionKey,
        initial_snapshot: u64,
    ) -> Result<DuckSessionState, ServiceError> {
        let map = self
            .sessions
            .lock()
            .map_err(|_| ServiceError::Internal("session map lock poisoned".to_owned()))?;
        Ok(map
            .get(key)
            .map_or_else(|| SessionSlot::new(initial_snapshot).fsm, |s| s.fsm.clone()))
    }

    fn snapshot_lake_sessions(
        &self,
        tenant: &str,
        lake_id: &str,
        branches: &[BranchRecord],
    ) -> Result<BTreeMap<String, DuckSessionState>, ServiceError> {
        let map = self
            .sessions
            .lock()
            .map_err(|_| ServiceError::Internal("session map lock poisoned".to_owned()))?;
        let mut out = BTreeMap::new();
        for br in branches {
            let key = (tenant.to_owned(), lake_id.to_owned(), br.branch.clone());
            let state = map
                .get(&key)
                .map_or_else(|| SessionSlot::new(br.head_snapshot).fsm, |s| s.fsm.clone());
            out.insert(br.branch.clone(), state);
        }
        Ok(out)
    }
}
