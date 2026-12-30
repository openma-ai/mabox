//! Durable metadata stores (`SqliteDuckStore` + stateless multi-replica HA
//! `PgDuckStore`) for `mabox-duck-server` (RFC-0005 §9 & Phase 3 `#174`).
//!
//! Stores strictly tenant-scoped lakes, O(1) logical branches, `DuckLake` write-barrier
//! snapshot receipts, and query audit logs. Completely independent of `mabox-control`'s
//! database schema (`RFC-0005 §3` non-invasive red line #1).

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use tokio_postgres::NoTls;

use crate::config::{DEFAULT_BRANCH, MaboxDuckConfig};
use crate::mabox_api::BoxFuture;

/// Durable lake record owned by a single tenant.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LakeRecord {
    pub lake_id: String,
    pub tenant: String,
    pub config: MaboxDuckConfig,
    pub created_at_ms: u64,
}

/// Durable O(1) logical data branch attached to a lake.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BranchRecord {
    pub lake_id: String,
    pub tenant: String,
    pub branch: String,
    pub parent_branch: Option<String>,
    pub parent_snapshot: u64,
    pub head_snapshot: u64,
    pub write_prefix: String,
    pub sandbox_id: String,
    pub created_at_ms: u64,
}

/// Durable `DuckLake` snapshot receipt proving Parquet WORM durability preceded commit.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub lake_id: String,
    pub tenant: String,
    pub branch: String,
    pub snapshot: u64,
    pub session_epoch: u64,
    pub parquet_path: String,
    pub parquet_sha256: String,
    pub sql_sha256: String,
    pub committed_at_ms: u64,
}

/// Query audit record (stores SHA-256 of SQL only — never leaks raw literal secrets).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QueryAuditRecord {
    pub lake_id: String,
    pub tenant: String,
    pub branch: String,
    pub sql_sha256: String,
    pub is_write: bool,
    pub rows_returned: u64,
    pub rows_affected: u64,
    pub engine_backend: String,
    pub status: String,
    pub executed_at_ms: u64,
}

/// Persistence error from [`SqliteDuckStore`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreError {
    AlreadyExists(String),
    NotFound(String),
    Database(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists(msg) => write!(f, "already exists: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::Database(msg) => write!(f, "duck store error: {msg}"),
        }
    }
}

impl std::error::Error for StoreError {}

const SCHEMA_SQL: &str = r"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS duck_lakes (
    tenant         TEXT NOT NULL,
    lake_id        TEXT NOT NULL,
    config_json    TEXT NOT NULL,
    created_at_ms  INTEGER NOT NULL,
    PRIMARY KEY (tenant, lake_id)
);

CREATE TABLE IF NOT EXISTS duck_branches (
    tenant          TEXT NOT NULL,
    lake_id         TEXT NOT NULL,
    branch          TEXT NOT NULL,
    parent_branch   TEXT,
    parent_snapshot INTEGER NOT NULL,
    head_snapshot   INTEGER NOT NULL,
    write_prefix    TEXT NOT NULL,
    sandbox_id      TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    PRIMARY KEY (tenant, lake_id, branch),
    FOREIGN KEY (tenant, lake_id) REFERENCES duck_lakes (tenant, lake_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS duck_snapshots (
    tenant           TEXT NOT NULL,
    lake_id          TEXT NOT NULL,
    branch           TEXT NOT NULL,
    snapshot         INTEGER NOT NULL,
    session_epoch    INTEGER NOT NULL,
    parquet_path     TEXT NOT NULL,
    parquet_sha256   TEXT NOT NULL,
    sql_sha256       TEXT NOT NULL,
    committed_at_ms  INTEGER NOT NULL,
    PRIMARY KEY (tenant, lake_id, branch, snapshot)
);

CREATE TABLE IF NOT EXISTS duck_query_audit (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant          TEXT NOT NULL,
    lake_id         TEXT NOT NULL,
    branch          TEXT NOT NULL,
    sql_sha256      TEXT NOT NULL,
    is_write        INTEGER NOT NULL,
    rows_returned   INTEGER NOT NULL,
    rows_affected   INTEGER NOT NULL,
    engine_backend  TEXT NOT NULL,
    status          TEXT NOT NULL,
    executed_at_ms  INTEGER NOT NULL
);
";

/// Thread-safe SQLite metadata store for `mabox-duck-server`.
pub struct SqliteDuckStore {
    conn: Mutex<Connection>,
}

impl SqliteDuckStore {
    /// Opens or creates a SQLite store at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if SQLite open or schema migration fails.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| StoreError::Database(format!("create store dir: {e}")))?;
        }
        let conn = Connection::open(path).map_err(|e| StoreError::Database(e.to_string()))?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Creates an ephemeral in-memory SQLite store for tests.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if SQLite initialization fails.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory().map_err(|e| StoreError::Database(e.to_string()))?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Registers a new lake and its initial `main` branch atomically.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] if `(tenant, lake_id)` exists.
    pub fn create_lake(
        &self,
        lake: &LakeRecord,
        main_write_prefix: &str,
        main_sandbox_id: &str,
    ) -> Result<BranchRecord, StoreError> {
        let cfg_json =
            serde_json::to_string(&lake.config).map_err(|e| StoreError::Database(e.to_string()))?;
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Database("store lock poisoned".to_owned()))?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.to_string()))?;

        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM duck_lakes WHERE tenant = ?1 AND lake_id = ?2",
                params![lake.tenant, lake.lake_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        if exists.is_some() {
            return Err(StoreError::AlreadyExists(format!(
                "lake `{}` already exists for tenant `{}`",
                lake.lake_id, lake.tenant
            )));
        }

        let created_i64 = i64::try_from(lake.created_at_ms).unwrap_or(i64::MAX);
        tx.execute(
            "INSERT INTO duck_lakes (tenant, lake_id, config_json, created_at_ms) VALUES (?1, ?2, ?3, ?4)",
            params![lake.tenant, lake.lake_id, cfg_json, created_i64],
        )
        .map_err(|e| StoreError::Database(e.to_string()))?;

        let main_branch = BranchRecord {
            lake_id: lake.lake_id.clone(),
            tenant: lake.tenant.clone(),
            branch: DEFAULT_BRANCH.to_owned(),
            parent_branch: None,
            parent_snapshot: 0,
            head_snapshot: 0,
            write_prefix: main_write_prefix.to_owned(),
            sandbox_id: main_sandbox_id.to_owned(),
            created_at_ms: lake.created_at_ms,
        };
        tx.execute(
            "INSERT INTO duck_branches (tenant, lake_id, branch, parent_branch, parent_snapshot, head_snapshot, write_prefix, sandbox_id, created_at_ms)
             VALUES (?1, ?2, ?3, NULL, 0, 0, ?4, ?5, ?6)",
            params![
                main_branch.tenant,
                main_branch.lake_id,
                main_branch.branch,
                main_branch.write_prefix,
                main_branch.sandbox_id,
                created_i64
            ],
        )
        .map_err(|e| StoreError::Database(e.to_string()))?;
        tx.commit()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(main_branch)
    }

    /// Lists all lakes owned by `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] on SQLite failure.
    pub fn list_lakes(&self, tenant: &str) -> Result<Vec<LakeRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Database("store lock poisoned".to_owned()))?;
        let mut stmt = conn
            .prepare(
                "SELECT lake_id, tenant, config_json, created_at_ms
                 FROM duck_lakes WHERE tenant = ?1 ORDER BY lake_id ASC",
            )
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![tenant], |row| {
                let lake_id: String = row.get(0)?;
                let owner: String = row.get(1)?;
                let cfg_raw: String = row.get(2)?;
                let created_i64: i64 = row.get(3)?;
                Ok((lake_id, owner, cfg_raw, created_i64))
            })
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            let (lake_id, owner, cfg_raw, created_i64) =
                item.map_err(|e| StoreError::Database(e.to_string()))?;
            let config: MaboxDuckConfig =
                serde_json::from_str(&cfg_raw).map_err(|e| StoreError::Database(e.to_string()))?;
            out.push(LakeRecord {
                lake_id,
                tenant: owner,
                config,
                created_at_ms: u64::try_from(created_i64).unwrap_or(0),
            });
        }
        Ok(out)
    }

    /// Looks up a lake by `lake_id` across all tenants so caller authorization
    /// can explicitly distinguish cross-tenant denial (`403`) vs missing (`404`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] on SQLite failure.
    pub fn find_lake_by_id(&self, lake_id: &str) -> Result<Option<LakeRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Database("store lock poisoned".to_owned()))?;
        let row = conn
            .query_row(
                "SELECT lake_id, tenant, config_json, created_at_ms
                 FROM duck_lakes WHERE lake_id = ?1 LIMIT 1",
                params![lake_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        match row {
            None => Ok(None),
            Some((id, owner, cfg_raw, created_i64)) => {
                let config: MaboxDuckConfig = serde_json::from_str(&cfg_raw)
                    .map_err(|e| StoreError::Database(e.to_string()))?;
                Ok(Some(LakeRecord {
                    lake_id: id,
                    tenant: owner,
                    config,
                    created_at_ms: u64::try_from(created_i64).unwrap_or(0),
                }))
            }
        }
    }

    /// Looks up a lake strictly scoped by `(tenant, lake_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] on SQLite failure.
    pub fn get_lake(&self, tenant: &str, lake_id: &str) -> Result<Option<LakeRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Database("store lock poisoned".to_owned()))?;
        let row = conn
            .query_row(
                "SELECT lake_id, tenant, config_json, created_at_ms
                 FROM duck_lakes WHERE tenant = ?1 AND lake_id = ?2",
                params![tenant, lake_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        match row {
            None => Ok(None),
            Some((id, owner, cfg_raw, created_i64)) => {
                let config: MaboxDuckConfig = serde_json::from_str(&cfg_raw)
                    .map_err(|e| StoreError::Database(e.to_string()))?;
                Ok(Some(LakeRecord {
                    lake_id: id,
                    tenant: owner,
                    config,
                    created_at_ms: u64::try_from(created_i64).unwrap_or(0),
                }))
            }
        }
    }

    /// Creates a new logical branch forked from `parent_branch`'s snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] if the branch name already exists.
    pub fn create_branch(&self, branch: &BranchRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Database("store lock poisoned".to_owned()))?;
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM duck_branches WHERE tenant = ?1 AND lake_id = ?2 AND branch = ?3",
                params![branch.tenant, branch.lake_id, branch.branch],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        if exists.is_some() {
            return Err(StoreError::AlreadyExists(format!(
                "branch `{}` already exists on lake `{}`",
                branch.branch, branch.lake_id
            )));
        }
        conn.execute(
            "INSERT INTO duck_branches (tenant, lake_id, branch, parent_branch, parent_snapshot, head_snapshot, write_prefix, sandbox_id, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                branch.tenant,
                branch.lake_id,
                branch.branch,
                branch.parent_branch,
                i64::try_from(branch.parent_snapshot).unwrap_or(i64::MAX),
                i64::try_from(branch.head_snapshot).unwrap_or(i64::MAX),
                branch.write_prefix,
                branch.sandbox_id,
                i64::try_from(branch.created_at_ms).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(())
    }

    /// Lists all branches for `(tenant, lake_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] on SQLite failure.
    pub fn list_branches(
        &self,
        tenant: &str,
        lake_id: &str,
    ) -> Result<Vec<BranchRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Database("store lock poisoned".to_owned()))?;
        let mut stmt = conn
            .prepare(
                "SELECT lake_id, tenant, branch, parent_branch, parent_snapshot, head_snapshot, write_prefix, sandbox_id, created_at_ms
                 FROM duck_branches WHERE tenant = ?1 AND lake_id = ?2 ORDER BY branch ASC",
            )
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![tenant, lake_id], |r| {
                Ok(BranchRecord {
                    lake_id: r.get(0)?,
                    tenant: r.get(1)?,
                    branch: r.get(2)?,
                    parent_branch: r.get(3)?,
                    parent_snapshot: u64::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                    head_snapshot: u64::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                    write_prefix: r.get(6)?,
                    sandbox_id: r.get(7)?,
                    created_at_ms: u64::try_from(r.get::<_, i64>(8)?).unwrap_or(0),
                })
            })
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| StoreError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    /// Fetches a specific branch `(tenant, lake_id, branch)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] on SQLite failure.
    pub fn get_branch(
        &self,
        tenant: &str,
        lake_id: &str,
        branch: &str,
    ) -> Result<Option<BranchRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Database("store lock poisoned".to_owned()))?;
        conn.query_row(
            "SELECT lake_id, tenant, branch, parent_branch, parent_snapshot, head_snapshot, write_prefix, sandbox_id, created_at_ms
             FROM duck_branches WHERE tenant = ?1 AND lake_id = ?2 AND branch = ?3",
            params![tenant, lake_id, branch],
            |r| {
                Ok(BranchRecord {
                    lake_id: r.get(0)?,
                    tenant: r.get(1)?,
                    branch: r.get(2)?,
                    parent_branch: r.get(3)?,
                    parent_snapshot: u64::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                    head_snapshot: u64::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                    write_prefix: r.get(6)?,
                    sandbox_id: r.get(7)?,
                    created_at_ms: u64::try_from(r.get::<_, i64>(8)?).unwrap_or(0),
                })
            },
        )
        .optional()
        .map_err(|e| StoreError::Database(e.to_string()))
    }

    /// Atomically persists a verified `DuckLake` snapshot commit and advances `head_snapshot`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] on transaction or constraint failure.
    pub fn record_snapshot_commit(&self, snap: &SnapshotRecord) -> Result<(), StoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Database("store lock poisoned".to_owned()))?;
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let snap_i64 = i64::try_from(snap.snapshot).unwrap_or(i64::MAX);
        let epoch_i64 = i64::try_from(snap.session_epoch).unwrap_or(i64::MAX);
        let ts_i64 = i64::try_from(snap.committed_at_ms).unwrap_or(i64::MAX);
        tx.execute(
            "INSERT INTO duck_snapshots (tenant, lake_id, branch, snapshot, session_epoch, parquet_path, parquet_sha256, sql_sha256, committed_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                snap.tenant,
                snap.lake_id,
                snap.branch,
                snap_i64,
                epoch_i64,
                snap.parquet_path,
                snap.parquet_sha256,
                snap.sql_sha256,
                ts_i64
            ],
        )
        .map_err(|e| StoreError::Database(e.to_string()))?;
        tx.execute(
            "UPDATE duck_branches SET head_snapshot = ?1
             WHERE tenant = ?2 AND lake_id = ?3 AND branch = ?4",
            params![snap_i64, snap.tenant, snap.lake_id, snap.branch],
        )
        .map_err(|e| StoreError::Database(e.to_string()))?;
        tx.commit()
            .map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(())
    }

    /// Lists committed snapshots for `(tenant, lake_id, branch)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] on SQLite failure.
    pub fn list_snapshots(
        &self,
        tenant: &str,
        lake_id: &str,
        branch: &str,
    ) -> Result<Vec<SnapshotRecord>, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Database("store lock poisoned".to_owned()))?;
        let mut stmt = conn
            .prepare(
                "SELECT lake_id, tenant, branch, snapshot, session_epoch, parquet_path, parquet_sha256, sql_sha256, committed_at_ms
                 FROM duck_snapshots WHERE tenant = ?1 AND lake_id = ?2 AND branch = ?3 ORDER BY snapshot ASC",
            )
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![tenant, lake_id, branch], |r| {
                Ok(SnapshotRecord {
                    lake_id: r.get(0)?,
                    tenant: r.get(1)?,
                    branch: r.get(2)?,
                    snapshot: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                    session_epoch: u64::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                    parquet_path: r.get(5)?,
                    parquet_sha256: r.get(6)?,
                    sql_sha256: r.get(7)?,
                    committed_at_ms: u64::try_from(r.get::<_, i64>(8)?).unwrap_or(0),
                })
            })
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| StoreError::Database(e.to_string()))?);
        }
        Ok(out)
    }

    /// Returns the union of all committed Parquet artifact paths across EVERY
    /// branch and snapshot of `(tenant, lake_id)` for orphan GC (`INV-S25`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] on SQLite failure.
    pub fn list_all_live_parquet_paths(
        &self,
        tenant: &str,
        lake_id: &str,
    ) -> Result<BTreeSet<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Database("store lock poisoned".to_owned()))?;
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT parquet_path
                 FROM duck_snapshots WHERE tenant = ?1 AND lake_id = ?2",
            )
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![tenant, lake_id], |r| r.get::<_, String>(0))
            .map_err(|e| StoreError::Database(e.to_string()))?;
        let mut live = BTreeSet::new();
        for item in rows {
            live.insert(item.map_err(|e| StoreError::Database(e.to_string()))?);
        }
        Ok(live)
    }

    /// Appends a query audit record.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] on SQLite failure.
    pub fn record_query_audit(&self, rec: &QueryAuditRecord) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Database("store lock poisoned".to_owned()))?;
        conn.execute(
            "INSERT INTO duck_query_audit (tenant, lake_id, branch, sql_sha256, is_write, rows_returned, rows_affected, engine_backend, status, executed_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                rec.tenant,
                rec.lake_id,
                rec.branch,
                rec.sql_sha256,
                i32::from(rec.is_write),
                i64::try_from(rec.rows_returned).unwrap_or(i64::MAX),
                i64::try_from(rec.rows_affected).unwrap_or(i64::MAX),
                rec.engine_backend,
                rec.status,
                i64::try_from(rec.executed_at_ms).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(())
    }

    /// Returns total count of recorded audit queries for a tenant.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] on SQLite failure.
    pub fn count_tenant_queries(&self, tenant: &str) -> Result<u64, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Database("store lock poisoned".to_owned()))?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM duck_query_audit WHERE tenant = ?1",
                params![tenant],
                |r| r.get(0),
            )
            .map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }
}

/// Async metadata store abstraction shared by local [`SqliteDuckStore`] and
/// stateless multi-replica HA [`PgDuckStore`] (RFC-0005 Phase 3, `#174`).
pub trait DuckStore: Send + Sync {
    /// Human-readable backend label exposed via `/healthz` (`"sqlite"` or `"postgres"`).
    fn store_backend_name(&self) -> &'static str;

    /// Atomically creates a lake and its initial `main` branch.
    fn create_lake_async<'a>(
        &'a self,
        lake: &'a LakeRecord,
        main_write_prefix: &'a str,
        main_sandbox_id: &'a str,
    ) -> BoxFuture<'a, Result<BranchRecord, StoreError>>;

    /// Lists all lakes owned by `tenant`.
    fn list_lakes_async<'a>(
        &'a self,
        tenant: &'a str,
    ) -> BoxFuture<'a, Result<Vec<LakeRecord>, StoreError>>;

    /// Finds a lake by `lake_id` across tenants for explicit `403` vs `404` authorization.
    fn find_lake_by_id_async<'a>(
        &'a self,
        lake_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<LakeRecord>, StoreError>>;

    /// Fetches a lake strictly scoped by `(tenant, lake_id)`.
    fn get_lake_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<LakeRecord>, StoreError>>;

    /// Registers a new O(1) logical branch.
    fn create_branch_async<'a>(
        &'a self,
        branch: &'a BranchRecord,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Lists all branches for `(tenant, lake_id)`.
    fn list_branches_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<BranchRecord>, StoreError>>;

    /// Fetches one branch `(tenant, lake_id, branch)`.
    fn get_branch_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
        branch: &'a str,
    ) -> BoxFuture<'a, Result<Option<BranchRecord>, StoreError>>;

    /// Atomically records a verified snapshot commit and advances `head_snapshot`.
    fn record_snapshot_commit_async<'a>(
        &'a self,
        snap: &'a SnapshotRecord,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Lists committed snapshots for `(tenant, lake_id, branch)`.
    fn list_snapshots_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
        branch: &'a str,
    ) -> BoxFuture<'a, Result<Vec<SnapshotRecord>, StoreError>>;

    /// Returns the authoritative union of live Parquet artifact paths for `(tenant, lake_id)`.
    fn list_all_live_parquet_paths_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
    ) -> BoxFuture<'a, Result<BTreeSet<String>, StoreError>>;

    /// Appends a query audit record.
    fn record_query_audit_async<'a>(
        &'a self,
        rec: &'a QueryAuditRecord,
    ) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Counts recorded audit queries for `tenant`.
    fn count_tenant_queries_async<'a>(
        &'a self,
        tenant: &'a str,
    ) -> BoxFuture<'a, Result<u64, StoreError>>;
}

impl DuckStore for SqliteDuckStore {
    fn store_backend_name(&self) -> &'static str {
        "sqlite"
    }

    fn create_lake_async<'a>(
        &'a self,
        lake: &'a LakeRecord,
        main_write_prefix: &'a str,
        main_sandbox_id: &'a str,
    ) -> BoxFuture<'a, Result<BranchRecord, StoreError>> {
        let res = self.create_lake(lake, main_write_prefix, main_sandbox_id);
        Box::pin(async move { res })
    }

    fn list_lakes_async<'a>(
        &'a self,
        tenant: &'a str,
    ) -> BoxFuture<'a, Result<Vec<LakeRecord>, StoreError>> {
        let res = self.list_lakes(tenant);
        Box::pin(async move { res })
    }

    fn find_lake_by_id_async<'a>(
        &'a self,
        lake_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<LakeRecord>, StoreError>> {
        let res = self.find_lake_by_id(lake_id);
        Box::pin(async move { res })
    }

    fn get_lake_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<LakeRecord>, StoreError>> {
        let res = self.get_lake(tenant, lake_id);
        Box::pin(async move { res })
    }

    fn create_branch_async<'a>(
        &'a self,
        branch: &'a BranchRecord,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = self.create_branch(branch);
        Box::pin(async move { res })
    }

    fn list_branches_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<BranchRecord>, StoreError>> {
        let res = self.list_branches(tenant, lake_id);
        Box::pin(async move { res })
    }

    fn get_branch_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
        branch: &'a str,
    ) -> BoxFuture<'a, Result<Option<BranchRecord>, StoreError>> {
        let res = self.get_branch(tenant, lake_id, branch);
        Box::pin(async move { res })
    }

    fn record_snapshot_commit_async<'a>(
        &'a self,
        snap: &'a SnapshotRecord,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = self.record_snapshot_commit(snap);
        Box::pin(async move { res })
    }

    fn list_snapshots_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
        branch: &'a str,
    ) -> BoxFuture<'a, Result<Vec<SnapshotRecord>, StoreError>> {
        let res = self.list_snapshots(tenant, lake_id, branch);
        Box::pin(async move { res })
    }

    fn list_all_live_parquet_paths_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
    ) -> BoxFuture<'a, Result<BTreeSet<String>, StoreError>> {
        let res = self.list_all_live_parquet_paths(tenant, lake_id);
        Box::pin(async move { res })
    }

    fn record_query_audit_async<'a>(
        &'a self,
        rec: &'a QueryAuditRecord,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        let res = self.record_query_audit(rec);
        Box::pin(async move { res })
    }

    fn count_tenant_queries_async<'a>(
        &'a self,
        tenant: &'a str,
    ) -> BoxFuture<'a, Result<u64, StoreError>> {
        let res = self.count_tenant_queries(tenant);
        Box::pin(async move { res })
    }
}

const PG_SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS duck_lakes (
    tenant         TEXT NOT NULL,
    lake_id        TEXT NOT NULL,
    config_json    TEXT NOT NULL,
    created_at_ms  BIGINT NOT NULL,
    PRIMARY KEY (tenant, lake_id)
);

CREATE TABLE IF NOT EXISTS duck_branches (
    tenant          TEXT NOT NULL,
    lake_id         TEXT NOT NULL,
    branch          TEXT NOT NULL,
    parent_branch   TEXT,
    parent_snapshot BIGINT NOT NULL,
    head_snapshot   BIGINT NOT NULL,
    write_prefix    TEXT NOT NULL,
    sandbox_id      TEXT NOT NULL,
    created_at_ms   BIGINT NOT NULL,
    PRIMARY KEY (tenant, lake_id, branch),
    FOREIGN KEY (tenant, lake_id) REFERENCES duck_lakes (tenant, lake_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS duck_snapshots (
    tenant           TEXT NOT NULL,
    lake_id          TEXT NOT NULL,
    branch           TEXT NOT NULL,
    snapshot         BIGINT NOT NULL,
    session_epoch    BIGINT NOT NULL,
    parquet_path     TEXT NOT NULL,
    parquet_sha256   TEXT NOT NULL,
    sql_sha256       TEXT NOT NULL,
    committed_at_ms  BIGINT NOT NULL,
    PRIMARY KEY (tenant, lake_id, branch, snapshot)
);

CREATE TABLE IF NOT EXISTS duck_query_audit (
    id              BIGSERIAL PRIMARY KEY,
    tenant          TEXT NOT NULL,
    lake_id         TEXT NOT NULL,
    branch          TEXT NOT NULL,
    sql_sha256      TEXT NOT NULL,
    is_write        BOOLEAN NOT NULL,
    rows_returned   BIGINT NOT NULL,
    rows_affected   BIGINT NOT NULL,
    engine_backend  TEXT NOT NULL,
    status          TEXT NOT NULL,
    executed_at_ms  BIGINT NOT NULL
);
";

/// Stateless multi-replica HA PostgreSQL metadata store for `mabox-duck-server`
/// (RFC-0005 Phase 3, `#174`, `INV-S49`).
///
/// Allows arbitrary N stateless `mabox-duck-server` replicas behind a load balancer
/// to share one authoritative ACID PostgreSQL state store without local SQLite lock
/// contention or cross-replica metadata drift.
pub struct PgDuckStore {
    conn_str: String,
    schema_ready: AtomicBool,
}

impl PgDuckStore {
    /// Creates a new [`PgDuckStore`] backed by `conn_str`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if `conn_str` is empty.
    pub fn new(conn_str: impl Into<String>) -> Result<Self, StoreError> {
        let trimmed = conn_str.into().trim().to_owned();
        if trimmed.is_empty() {
            return Err(StoreError::Database(
                "PgDuckStore connection string must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            conn_str: trimmed,
            schema_ready: AtomicBool::new(false),
        })
    }

    /// Returns the PostgreSQL schema DDL used for stateless HA bootstrap.
    #[must_use]
    pub const fn schema_sql() -> &'static str {
        PG_SCHEMA_SQL
    }

    async fn connect(&self) -> Result<tokio_postgres::Client, StoreError> {
        let (client, connection) = tokio_postgres::connect(&self.conn_str, NoTls)
            .await
            .map_err(|e| StoreError::Database(format!("postgres connect failed: {e}")))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        if !self.schema_ready.load(Ordering::Acquire) {
            client
                .batch_execute(PG_SCHEMA_SQL)
                .await
                .map_err(|e| StoreError::Database(format!("postgres schema init failed: {e}")))?;
            self.schema_ready.store(true, Ordering::Release);
        }
        Ok(client)
    }

    fn decode_lake_row(row: &tokio_postgres::Row) -> Result<LakeRecord, StoreError> {
        let lake_id: String = row.get(0);
        let tenant: String = row.get(1);
        let cfg_raw: String = row.get(2);
        let created_i64: i64 = row.get(3);
        let config: MaboxDuckConfig =
            serde_json::from_str(&cfg_raw).map_err(|e| StoreError::Database(e.to_string()))?;
        Ok(LakeRecord {
            lake_id,
            tenant,
            config,
            created_at_ms: u64::try_from(created_i64).unwrap_or(0),
        })
    }

    fn decode_branch_row(row: &tokio_postgres::Row) -> BranchRecord {
        BranchRecord {
            lake_id: row.get(0),
            tenant: row.get(1),
            branch: row.get(2),
            parent_branch: row.get(3),
            parent_snapshot: u64::try_from(row.get::<_, i64>(4)).unwrap_or(0),
            head_snapshot: u64::try_from(row.get::<_, i64>(5)).unwrap_or(0),
            write_prefix: row.get(6),
            sandbox_id: row.get(7),
            created_at_ms: u64::try_from(row.get::<_, i64>(8)).unwrap_or(0),
        }
    }
}

impl DuckStore for PgDuckStore {
    fn store_backend_name(&self) -> &'static str {
        "postgres"
    }

    fn create_lake_async<'a>(
        &'a self,
        lake: &'a LakeRecord,
        main_write_prefix: &'a str,
        main_sandbox_id: &'a str,
    ) -> BoxFuture<'a, Result<BranchRecord, StoreError>> {
        Box::pin(async move {
            let cfg_json = serde_json::to_string(&lake.config)
                .map_err(|e| StoreError::Database(e.to_string()))?;
            let mut client = self.connect().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            let existing = tx
                .query_opt(
                    "SELECT 1 FROM duck_lakes WHERE tenant = $1 AND lake_id = $2",
                    &[&lake.tenant, &lake.lake_id],
                )
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            if existing.is_some() {
                return Err(StoreError::AlreadyExists(format!(
                    "lake `{}` already exists for tenant `{}`",
                    lake.lake_id, lake.tenant
                )));
            }
            let created_i64 = i64::try_from(lake.created_at_ms).unwrap_or(i64::MAX);
            tx.execute(
                "INSERT INTO duck_lakes (tenant, lake_id, config_json, created_at_ms) VALUES ($1, $2, $3, $4)",
                &[&lake.tenant, &lake.lake_id, &cfg_json, &created_i64],
            )
            .await
            .map_err(|e| StoreError::Database(e.to_string()))?;

            let main_branch = BranchRecord {
                lake_id: lake.lake_id.clone(),
                tenant: lake.tenant.clone(),
                branch: DEFAULT_BRANCH.to_owned(),
                parent_branch: None,
                parent_snapshot: 0,
                head_snapshot: 0,
                write_prefix: main_write_prefix.to_owned(),
                sandbox_id: main_sandbox_id.to_owned(),
                created_at_ms: lake.created_at_ms,
            };
            tx.execute(
                "INSERT INTO duck_branches (tenant, lake_id, branch, parent_branch, parent_snapshot, head_snapshot, write_prefix, sandbox_id, created_at_ms)
                 VALUES ($1, $2, $3, NULL, 0, 0, $4, $5, $6)",
                &[
                    &main_branch.tenant,
                    &main_branch.lake_id,
                    &main_branch.branch,
                    &main_branch.write_prefix,
                    &main_branch.sandbox_id,
                    &created_i64,
                ],
            )
            .await
            .map_err(|e| StoreError::Database(e.to_string()))?;
            tx.commit()
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            Ok(main_branch)
        })
    }

    fn list_lakes_async<'a>(
        &'a self,
        tenant: &'a str,
    ) -> BoxFuture<'a, Result<Vec<LakeRecord>, StoreError>> {
        Box::pin(async move {
            let client = self.connect().await?;
            let rows = client
                .query(
                    "SELECT lake_id, tenant, config_json, created_at_ms
                     FROM duck_lakes WHERE tenant = $1 ORDER BY lake_id ASC",
                    &[&tenant],
                )
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            rows.iter().map(Self::decode_lake_row).collect()
        })
    }

    fn find_lake_by_id_async<'a>(
        &'a self,
        lake_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<LakeRecord>, StoreError>> {
        Box::pin(async move {
            let client = self.connect().await?;
            let row = client
                .query_opt(
                    "SELECT lake_id, tenant, config_json, created_at_ms
                     FROM duck_lakes WHERE lake_id = $1 LIMIT 1",
                    &[&lake_id],
                )
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            row.as_ref().map(Self::decode_lake_row).transpose()
        })
    }

    fn get_lake_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<LakeRecord>, StoreError>> {
        Box::pin(async move {
            let client = self.connect().await?;
            let row = client
                .query_opt(
                    "SELECT lake_id, tenant, config_json, created_at_ms
                     FROM duck_lakes WHERE tenant = $1 AND lake_id = $2",
                    &[&tenant, &lake_id],
                )
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            row.as_ref().map(Self::decode_lake_row).transpose()
        })
    }

    fn create_branch_async<'a>(
        &'a self,
        branch: &'a BranchRecord,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let client = self.connect().await?;
            let exists = client
                .query_opt(
                    "SELECT 1 FROM duck_branches WHERE tenant = $1 AND lake_id = $2 AND branch = $3",
                    &[&branch.tenant, &branch.lake_id, &branch.branch],
                )
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            if exists.is_some() {
                return Err(StoreError::AlreadyExists(format!(
                    "branch `{}` already exists on lake `{}`",
                    branch.branch, branch.lake_id
                )));
            }
            let parent_snap = i64::try_from(branch.parent_snapshot).unwrap_or(i64::MAX);
            let head_snap = i64::try_from(branch.head_snapshot).unwrap_or(i64::MAX);
            let created_i64 = i64::try_from(branch.created_at_ms).unwrap_or(i64::MAX);
            client
                .execute(
                    "INSERT INTO duck_branches (tenant, lake_id, branch, parent_branch, parent_snapshot, head_snapshot, write_prefix, sandbox_id, created_at_ms)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                    &[
                        &branch.tenant,
                        &branch.lake_id,
                        &branch.branch,
                        &branch.parent_branch,
                        &parent_snap,
                        &head_snap,
                        &branch.write_prefix,
                        &branch.sandbox_id,
                        &created_i64,
                    ],
                )
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            Ok(())
        })
    }

    fn list_branches_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
    ) -> BoxFuture<'a, Result<Vec<BranchRecord>, StoreError>> {
        Box::pin(async move {
            let client = self.connect().await?;
            let rows = client
                .query(
                    "SELECT lake_id, tenant, branch, parent_branch, parent_snapshot, head_snapshot, write_prefix, sandbox_id, created_at_ms
                     FROM duck_branches WHERE tenant = $1 AND lake_id = $2 ORDER BY branch ASC",
                    &[&tenant, &lake_id],
                )
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            Ok(rows.iter().map(Self::decode_branch_row).collect())
        })
    }

    fn get_branch_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
        branch: &'a str,
    ) -> BoxFuture<'a, Result<Option<BranchRecord>, StoreError>> {
        Box::pin(async move {
            let client = self.connect().await?;
            let row = client
                .query_opt(
                    "SELECT lake_id, tenant, branch, parent_branch, parent_snapshot, head_snapshot, write_prefix, sandbox_id, created_at_ms
                     FROM duck_branches WHERE tenant = $1 AND lake_id = $2 AND branch = $3",
                    &[&tenant, &lake_id, &branch],
                )
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            Ok(row.as_ref().map(Self::decode_branch_row))
        })
    }

    fn record_snapshot_commit_async<'a>(
        &'a self,
        snap: &'a SnapshotRecord,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let mut client = self.connect().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            let snap_i64 = i64::try_from(snap.snapshot).unwrap_or(i64::MAX);
            let epoch_i64 = i64::try_from(snap.session_epoch).unwrap_or(i64::MAX);
            let ts_i64 = i64::try_from(snap.committed_at_ms).unwrap_or(i64::MAX);
            let inserted = tx
                .execute(
                    "INSERT INTO duck_snapshots (tenant, lake_id, branch, snapshot, session_epoch, parquet_path, parquet_sha256, sql_sha256, committed_at_ms)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                     ON CONFLICT (tenant, lake_id, branch, snapshot) DO NOTHING",
                    &[
                        &snap.tenant,
                        &snap.lake_id,
                        &snap.branch,
                        &snap_i64,
                        &epoch_i64,
                        &snap.parquet_path,
                        &snap.parquet_sha256,
                        &snap.sql_sha256,
                        &ts_i64,
                    ],
                )
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            if inserted == 0 {
                return Err(StoreError::AlreadyExists(format!(
                    "snapshot {} already committed on {}/{}/{}",
                    snap.snapshot, snap.tenant, snap.lake_id, snap.branch
                )));
            }
            tx.execute(
                "UPDATE duck_branches SET head_snapshot = GREATEST(head_snapshot, $1)
                 WHERE tenant = $2 AND lake_id = $3 AND branch = $4",
                &[&snap_i64, &snap.tenant, &snap.lake_id, &snap.branch],
            )
            .await
            .map_err(|e| StoreError::Database(e.to_string()))?;
            tx.commit()
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            Ok(())
        })
    }

    fn list_snapshots_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
        branch: &'a str,
    ) -> BoxFuture<'a, Result<Vec<SnapshotRecord>, StoreError>> {
        Box::pin(async move {
            let client = self.connect().await?;
            let rows = client
                .query(
                    "SELECT lake_id, tenant, branch, snapshot, session_epoch, parquet_path, parquet_sha256, sql_sha256, committed_at_ms
                     FROM duck_snapshots WHERE tenant = $1 AND lake_id = $2 AND branch = $3 ORDER BY snapshot ASC",
                    &[&tenant, &lake_id, &branch],
                )
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            Ok(rows
                .iter()
                .map(|r| SnapshotRecord {
                    lake_id: r.get(0),
                    tenant: r.get(1),
                    branch: r.get(2),
                    snapshot: u64::try_from(r.get::<_, i64>(3)).unwrap_or(0),
                    session_epoch: u64::try_from(r.get::<_, i64>(4)).unwrap_or(0),
                    parquet_path: r.get(5),
                    parquet_sha256: r.get(6),
                    sql_sha256: r.get(7),
                    committed_at_ms: u64::try_from(r.get::<_, i64>(8)).unwrap_or(0),
                })
                .collect())
        })
    }

    fn list_all_live_parquet_paths_async<'a>(
        &'a self,
        tenant: &'a str,
        lake_id: &'a str,
    ) -> BoxFuture<'a, Result<BTreeSet<String>, StoreError>> {
        Box::pin(async move {
            let client = self.connect().await?;
            let rows = client
                .query(
                    "SELECT DISTINCT parquet_path FROM duck_snapshots WHERE tenant = $1 AND lake_id = $2",
                    &[&tenant, &lake_id],
                )
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            Ok(rows.iter().map(|r| r.get::<_, String>(0)).collect())
        })
    }

    fn record_query_audit_async<'a>(
        &'a self,
        rec: &'a QueryAuditRecord,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let client = self.connect().await?;
            let rows_ret = i64::try_from(rec.rows_returned).unwrap_or(i64::MAX);
            let rows_aff = i64::try_from(rec.rows_affected).unwrap_or(i64::MAX);
            let ts = i64::try_from(rec.executed_at_ms).unwrap_or(i64::MAX);
            client
                .execute(
                    "INSERT INTO duck_query_audit (tenant, lake_id, branch, sql_sha256, is_write, rows_returned, rows_affected, engine_backend, status, executed_at_ms)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                    &[
                        &rec.tenant,
                        &rec.lake_id,
                        &rec.branch,
                        &rec.sql_sha256,
                        &rec.is_write,
                        &rows_ret,
                        &rows_aff,
                        &rec.engine_backend,
                        &rec.status,
                        &ts,
                    ],
                )
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            Ok(())
        })
    }

    fn count_tenant_queries_async<'a>(
        &'a self,
        tenant: &'a str,
    ) -> BoxFuture<'a, Result<u64, StoreError>> {
        Box::pin(async move {
            let client = self.connect().await?;
            let row = client
                .query_one(
                    "SELECT COUNT(*) FROM duck_query_audit WHERE tenant = $1",
                    &[&tenant],
                )
                .await
                .map_err(|e| StoreError::Database(e.to_string()))?;
            let count: i64 = row.get(0);
            Ok(u64::try_from(count).unwrap_or(0))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CatalogConfig, ComputeConfig, LakeConfig, ObjectStoreAddressingStyle};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_lake(tenant: &str, lake_id: &str) -> LakeRecord {
        LakeRecord {
            lake_id: lake_id.to_owned(),
            tenant: tenant.to_owned(),
            config: MaboxDuckConfig {
                lake: LakeConfig {
                    name: lake_id.to_owned(),
                    endpoint: "https://storage.googleapis.com".to_owned(),
                    bucket: "ha-lake".to_owned(),
                    prefix: None,
                    region: Some("us-central1".to_owned()),
                    addressing_style: ObjectStoreAddressingStyle::Auto,
                    credential_ref: None,
                    enable_shared_lance_prefix: true,
                },
                catalog: CatalogConfig::default(),
                compute: ComputeConfig::default(),
            },
            created_at_ms: 1_798_640_000_000,
        }
    }

    /// Translates PostgreSQL DDL/DML from `PgDuckStore` into SQLite-compatible SQL
    /// so `PgDuckStore`'s real `tokio-postgres` wire client executes end-to-end
    /// over loopback TCP in offline unit tests (killing 100% of `PgDuckStore` mutants).
    fn pg_sql_to_sqlite(sql: &str) -> String {
        let mut s = sql
            .replace("BIGSERIAL PRIMARY KEY", "INTEGER PRIMARY KEY AUTOINCREMENT")
            .replace("BIGINT", "INTEGER")
            .replace("BOOLEAN", "INTEGER")
            .replace("GREATEST(", "MAX(");
        for idx in (1..=10).rev() {
            s = s.replace(&format!("${idx}"), &format!("?{idx}"));
        }
        s
    }

    fn write_pg_msg(out: &mut Vec<u8>, tag: u8, payload: &[u8]) {
        out.push(tag);
        let len = u32::try_from(payload.len() + 4).unwrap_or(4);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
    }

    fn decode_param(raw: &[u8], oid: u32) -> rusqlite::types::Value {
        match oid {
            16 => {
                // BOOL (binary 1 byte or text 't'/'f')
                let b = if raw.len() == 1 {
                    raw[0] != 0 && raw[0] != b'f'
                } else {
                    raw == b"t" || raw == b"true"
                };
                rusqlite::types::Value::Integer(i64::from(b))
            }
            20 if raw.len() == 8 => {
                let v = i64::from_be_bytes([
                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                ]);
                rusqlite::types::Value::Integer(v)
            }
            23 if raw.len() == 4 => {
                let v = i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
                rusqlite::types::Value::Integer(i64::from(v))
            }
            _ => rusqlite::types::Value::Text(String::from_utf8_lossy(raw).into_owned()),
        }
    }

    fn infer_param_oids(sql: &str) -> Vec<u32> {
        if sql.contains("INSERT INTO duck_lakes") {
            vec![25, 25, 25, 20]
        } else if sql.contains("INSERT INTO duck_branches") && sql.contains("NULL, 0, 0") {
            vec![25, 25, 25, 25, 25, 20]
        } else if sql.contains("INSERT INTO duck_branches") {
            vec![25, 25, 25, 25, 20, 20, 25, 25, 20]
        } else if sql.contains("INSERT INTO duck_snapshots") {
            vec![25, 25, 25, 20, 20, 25, 25, 25, 20]
        } else if sql.contains("UPDATE duck_branches SET head_snapshot") {
            vec![20, 25, 25, 25]
        } else if sql.contains("INSERT INTO duck_query_audit") {
            vec![25, 25, 25, 25, 16, 20, 20, 25, 25, 20]
        } else {
            let max_p = (1..=10)
                .rev()
                .find(|n| sql.contains(&format!("${n}")))
                .unwrap_or(0);
            vec![25; max_p]
        }
    }

    fn infer_column_oid(name: &str) -> u32 {
        if matches!(
            name,
            "created_at_ms"
                | "parent_snapshot"
                | "head_snapshot"
                | "snapshot"
                | "session_epoch"
                | "committed_at_ms"
                | "rows_returned"
                | "rows_affected"
                | "executed_at_ms"
                | "COUNT(*)"
                | "1"
        ) {
            20 // INT8
        } else {
            25 // TEXT
        }
    }

    fn read_cstr(buf: &[u8], pos: &mut usize) -> String {
        let start = *pos;
        while *pos < buf.len() && buf[*pos] != 0 {
            *pos += 1;
        }
        let s = String::from_utf8_lossy(&buf[start..*pos]).into_owned();
        if *pos < buf.len() {
            *pos += 1;
        }
        s
    }

    #[allow(clippy::too_many_lines)]
    async fn spawn_mock_pg_wire_server() -> (
        String,
        Arc<Mutex<Connection>>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let conn = Arc::new(Mutex::new(Connection::open_in_memory().expect("sqlite")));
        let schema_inits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let db = Arc::clone(&conn);
        let schema_counter = Arc::clone(&schema_inits);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let db = Arc::clone(&db);
                let schema_counter = Arc::clone(&schema_counter);
                tokio::spawn(async move {
                    // 1. StartupMessage (or SSLRequest then StartupMessage)
                    loop {
                        let mut hdr = [0u8; 8];
                        if stream.read_exact(&mut hdr).await.is_err() {
                            return;
                        }
                        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                        let code = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                        if code == 80_877_103 {
                            let _ = stream.write_all(b"N").await;
                            continue;
                        }
                        let mut rest = vec![0u8; len.saturating_sub(8)];
                        if stream.read_exact(&mut rest).await.is_err() {
                            return;
                        }
                        break;
                    }

                    let mut init = Vec::new();
                    write_pg_msg(&mut init, b'R', &0_i32.to_be_bytes());
                    write_pg_msg(&mut init, b'S', b"client_encoding\0UTF8\0");
                    write_pg_msg(&mut init, b'S', b"server_encoding\0UTF8\0");
                    write_pg_msg(&mut init, b'Z', b"I");
                    if stream.write_all(&init).await.is_err() {
                        return;
                    }

                    let mut stmts: std::collections::HashMap<String, (String, Vec<u32>)> =
                        std::collections::HashMap::new();
                    let mut portals: std::collections::HashMap<
                        String,
                        (String, Vec<rusqlite::types::Value>, Vec<u16>),
                    > = std::collections::HashMap::new();
                    let mut in_tx = false;

                    loop {
                        let mut tag_buf = [0u8; 1];
                        if stream.read_exact(&mut tag_buf).await.is_err() {
                            return;
                        }
                        let mut len_buf = [0u8; 4];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            return;
                        }
                        let msg_len = u32::from_be_bytes(len_buf) as usize;
                        let mut body = vec![0u8; msg_len.saturating_sub(4)];
                        if stream.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let mut reply = Vec::new();
                        match tag_buf[0] {
                            b'X' => return,
                            b'Q' => {
                                let mut p = 0;
                                let sql = read_cstr(&body, &mut p);
                                let trimmed = sql.trim();
                                if trimmed.eq_ignore_ascii_case("BEGIN")
                                    || trimmed.to_ascii_uppercase().starts_with("BEGIN ")
                                {
                                    let _ = db.lock().unwrap().execute_batch("BEGIN");
                                    in_tx = true;
                                    write_pg_msg(&mut reply, b'C', b"BEGIN\0");
                                } else if trimmed.eq_ignore_ascii_case("COMMIT") {
                                    let _ = db.lock().unwrap().execute_batch("COMMIT");
                                    in_tx = false;
                                    write_pg_msg(&mut reply, b'C', b"COMMIT\0");
                                } else if trimmed.eq_ignore_ascii_case("ROLLBACK") {
                                    let _ = db.lock().unwrap().execute_batch("ROLLBACK");
                                    in_tx = false;
                                    write_pg_msg(&mut reply, b'C', b"ROLLBACK\0");
                                } else {
                                    if trimmed.contains("CREATE TABLE IF NOT EXISTS duck_lakes") {
                                        schema_counter.fetch_add(1, Ordering::SeqCst);
                                    }
                                    let translated = pg_sql_to_sqlite(trimmed);
                                    let _ = db.lock().unwrap().execute_batch(&translated);
                                    write_pg_msg(&mut reply, b'C', b"OK\0");
                                }
                                write_pg_msg(&mut reply, b'Z', if in_tx { b"T" } else { b"I" });
                            }
                            b'P' => {
                                let mut p = 0;
                                let name = read_cstr(&body, &mut p);
                                let sql = read_cstr(&body, &mut p);
                                let n_oids = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
                                p += 2;
                                let mut oids = Vec::with_capacity(n_oids);
                                for _ in 0..n_oids {
                                    oids.push(u32::from_be_bytes([
                                        body[p],
                                        body[p + 1],
                                        body[p + 2],
                                        body[p + 3],
                                    ]));
                                    p += 4;
                                }
                                stmts.insert(name, (sql, oids));
                                write_pg_msg(&mut reply, b'1', &[]);
                            }
                            b'D' => {
                                let kind = body[0];
                                let mut p = 1;
                                let name = read_cstr(&body, &mut p);
                                if kind == b'S' {
                                    let (sql, mut oids) =
                                        stmts.get(&name).cloned().unwrap_or_default();
                                    if oids.is_empty() {
                                        oids = infer_param_oids(&sql);
                                        stmts.insert(name.clone(), (sql.clone(), oids.clone()));
                                    }
                                    let mut td = Vec::new();
                                    let param_count = u16::try_from(oids.len()).unwrap_or(0);
                                    td.extend_from_slice(&param_count.to_be_bytes());
                                    for oid in &oids {
                                        td.extend_from_slice(&oid.to_be_bytes());
                                    }
                                    write_pg_msg(&mut reply, b't', &td);

                                    let translated = pg_sql_to_sqlite(&sql);
                                    let upper = translated.trim().to_ascii_uppercase();
                                    if upper.starts_with("SELECT ") {
                                        let guard = db.lock().unwrap();
                                        let stmt = guard.prepare(&translated).expect("prepare");
                                        let col_names: Vec<String> =
                                            stmt.column_names().map(ToOwned::to_owned).collect();
                                        let mut rd = Vec::new();
                                        let ncols = u16::try_from(col_names.len()).unwrap_or(0);
                                        rd.extend_from_slice(&ncols.to_be_bytes());
                                        for cname in &col_names {
                                            rd.extend_from_slice(cname.as_bytes());
                                            rd.push(0);
                                            rd.extend_from_slice(&0_u32.to_be_bytes());
                                            rd.extend_from_slice(&0_u16.to_be_bytes());
                                            let oid = infer_column_oid(cname);
                                            rd.extend_from_slice(&oid.to_be_bytes());
                                            let typlen: i16 = if oid == 20 { 8 } else { -1 };
                                            rd.extend_from_slice(&typlen.to_be_bytes());
                                            rd.extend_from_slice(&(-1_i32).to_be_bytes());
                                            rd.extend_from_slice(&0_u16.to_be_bytes());
                                        }
                                        write_pg_msg(&mut reply, b'T', &rd);
                                    } else {
                                        write_pg_msg(&mut reply, b'n', &[]);
                                    }
                                }
                            }
                            b'B' => {
                                let mut p = 0;
                                let portal = read_cstr(&body, &mut p);
                                let stmt_name = read_cstr(&body, &mut p);
                                let (sql, oids) =
                                    stmts.get(&stmt_name).cloned().unwrap_or_default();
                                let param_fmt_cnt =
                                    u16::from_be_bytes([body[p], body[p + 1]]) as usize;
                                p += 2 + param_fmt_cnt * 2;
                                let n_params = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
                                p += 2;
                                let mut params = Vec::with_capacity(n_params);
                                for idx in 0..n_params {
                                    let plen = i32::from_be_bytes([
                                        body[p],
                                        body[p + 1],
                                        body[p + 2],
                                        body[p + 3],
                                    ]);
                                    p += 4;
                                    if plen < 0 {
                                        params.push(rusqlite::types::Value::Null);
                                    } else {
                                        let ulen = usize::try_from(plen).unwrap_or(0);
                                        let raw = &body[p..p + ulen];
                                        p += ulen;
                                        let oid = oids.get(idx).copied().unwrap_or(25);
                                        params.push(decode_param(raw, oid));
                                    }
                                }
                                let res_fmt_cnt =
                                    u16::from_be_bytes([body[p], body[p + 1]]) as usize;
                                p += 2;
                                let mut rfmts = Vec::with_capacity(res_fmt_cnt);
                                for _ in 0..res_fmt_cnt {
                                    rfmts.push(u16::from_be_bytes([body[p], body[p + 1]]));
                                    p += 2;
                                }
                                portals.insert(portal, (sql, params, rfmts));
                                write_pg_msg(&mut reply, b'2', &[]);
                            }
                            b'E' => {
                                let mut p = 0;
                                let portal = read_cstr(&body, &mut p);
                                let (sql, params, rfmts) =
                                    portals.get(&portal).cloned().unwrap_or_default();
                                let translated = pg_sql_to_sqlite(&sql);
                                let upper = translated.trim().to_ascii_uppercase();
                                let guard = db.lock().unwrap();
                                if upper.starts_with("SELECT ") {
                                    let mut stmt = guard.prepare(&translated).expect("select");
                                    let ncols = stmt.column_count();
                                    let mut rows = stmt
                                        .query(rusqlite::params_from_iter(params.iter()))
                                        .expect("query");
                                    let mut row_count = 0usize;
                                    while let Some(r) = rows.next().expect("row") {
                                        row_count += 1;
                                        let mut dr = Vec::new();
                                        dr.extend_from_slice(
                                            &u16::try_from(ncols).unwrap_or(0).to_be_bytes(),
                                        );
                                        for c in 0..ncols {
                                            let fmt = if rfmts.len() == 1 {
                                                rfmts[0]
                                            } else {
                                                rfmts.get(c).copied().unwrap_or(0)
                                            };
                                            match r.get_ref(c).expect("col") {
                                                rusqlite::types::ValueRef::Integer(i) => {
                                                    if fmt == 1 {
                                                        dr.extend_from_slice(&8_i32.to_be_bytes());
                                                        dr.extend_from_slice(&i.to_be_bytes());
                                                    } else {
                                                        let s = i.to_string();
                                                        dr.extend_from_slice(
                                                            &i32::try_from(s.len())
                                                                .unwrap_or(0)
                                                                .to_be_bytes(),
                                                        );
                                                        dr.extend_from_slice(s.as_bytes());
                                                    }
                                                }
                                                rusqlite::types::ValueRef::Text(b) => {
                                                    dr.extend_from_slice(
                                                        &i32::try_from(b.len())
                                                            .unwrap_or(0)
                                                            .to_be_bytes(),
                                                    );
                                                    dr.extend_from_slice(b);
                                                }
                                                _ => {
                                                    dr.extend_from_slice(&(-1_i32).to_be_bytes());
                                                }
                                            }
                                        }
                                        write_pg_msg(&mut reply, b'D', &dr);
                                    }
                                    let tag = format!("SELECT {row_count}\0");
                                    write_pg_msg(&mut reply, b'C', tag.as_bytes());
                                } else {
                                    let changed = guard
                                        .execute(
                                            &translated,
                                            rusqlite::params_from_iter(params.iter()),
                                        )
                                        .expect("exec");
                                    let verb = upper.split_whitespace().next().unwrap_or("OK");
                                    let tag = if verb == "INSERT" {
                                        format!("INSERT 0 {changed}\0")
                                    } else {
                                        format!("{verb} {changed}\0")
                                    };
                                    write_pg_msg(&mut reply, b'C', tag.as_bytes());
                                }
                            }
                            b'S' => {
                                write_pg_msg(&mut reply, b'Z', if in_tx { b"T" } else { b"I" });
                            }
                            b'C' => {
                                write_pg_msg(&mut reply, b'3', &[]);
                            }
                            _ => {}
                        }
                        if !reply.is_empty() && stream.write_all(&reply).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (
            format!("postgres://duck@127.0.0.1:{}/mabox_duck", addr.port()),
            conn,
            schema_inits,
        )
    }

    #[test]
    fn pg_duck_store_validates_config_and_exposes_schema_ddl() {
        assert!(PgDuckStore::new("").is_err());
        assert!(PgDuckStore::new("   ").is_err());
        let pg = PgDuckStore::new("postgres://duck:duck@127.0.0.1:5432/mabox_duck")
            .expect("valid conn str");
        assert_eq!(pg.store_backend_name(), "postgres");
        let ddl = PgDuckStore::schema_sql();
        assert!(ddl.contains("CREATE TABLE IF NOT EXISTS duck_lakes"));
        assert!(ddl.contains("CREATE TABLE IF NOT EXISTS duck_branches"));
        assert!(ddl.contains("CREATE TABLE IF NOT EXISTS duck_snapshots"));
        assert!(ddl.contains("CREATE TABLE IF NOT EXISTS duck_query_audit"));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn pg_duck_store_full_async_crud_and_multi_replica_snapshot_cas_over_pg_wire() {
        let (conn_str, _db, schema_inits) = spawn_mock_pg_wire_server().await;
        // Two independent stateless PgDuckStore instances simulating Replica A & Replica B
        let store_a = PgDuckStore::new(conn_str.clone()).expect("store_a");
        let store_b = PgDuckStore::new(conn_str).expect("store_b");

        let lake = sample_lake("acme", "orders");
        let main_br = store_a
            .create_lake_async(&lake, "lake/acme/orders/ducklake/", "duck-orders-01")
            .await
            .expect("create lake");
        assert_eq!(main_br.branch, "main");
        assert_eq!(main_br.head_snapshot, 0);
        assert_eq!(main_br.created_at_ms, lake.created_at_ms);
        assert_eq!(schema_inits.load(Ordering::SeqCst), 1);

        // Duplicate create_lake fails closed with AlreadyExists!
        let dup_err = store_b
            .create_lake_async(&lake, "lake/acme/orders/ducklake/", "duck-orders-01")
            .await
            .expect_err("duplicate lake must fail");
        assert!(matches!(dup_err, StoreError::AlreadyExists(_)));
        assert_eq!(schema_inits.load(Ordering::SeqCst), 2);

        // Replica B immediately sees lake created by Replica A (and does NOT re-run schema init!)
        let lakes = store_b.list_lakes_async("acme").await.expect("list lakes");
        assert_eq!(schema_inits.load(Ordering::SeqCst), 2);
        assert_eq!(lakes.len(), 1);
        assert_eq!(lakes[0], lake);
        assert_eq!(
            store_b
                .get_lake_async("acme", "orders")
                .await
                .unwrap()
                .unwrap()
                .tenant,
            "acme"
        );
        assert!(
            store_b
                .get_lake_async("other", "orders")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store_b
                .find_lake_by_id_async("orders")
                .await
                .unwrap()
                .unwrap()
                .tenant,
            "acme"
        );
        assert!(
            store_b
                .find_lake_by_id_async("missing")
                .await
                .unwrap()
                .is_none()
        );

        // Branch creation & duplicate detection across replicas
        let dev_br = BranchRecord {
            lake_id: "orders".to_owned(),
            tenant: "acme".to_owned(),
            branch: "dev".to_owned(),
            parent_branch: Some("main".to_owned()),
            parent_snapshot: 0,
            head_snapshot: 0,
            write_prefix: "lake/acme/orders/branches/dev/".to_owned(),
            sandbox_id: "duck-orders-dev".to_owned(),
            created_at_ms: 1_798_640_000_001,
        };
        store_a
            .create_branch_async(&dev_br)
            .await
            .expect("create dev");
        assert!(matches!(
            store_b.create_branch_async(&dev_br).await.unwrap_err(),
            StoreError::AlreadyExists(_)
        ));
        let branches = store_b.list_branches_async("acme", "orders").await.unwrap();
        assert_eq!(branches.len(), 2);
        let dev_loaded = store_b
            .get_branch_async("acme", "orders", "dev")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dev_loaded, dev_br);
        assert!(
            store_b
                .get_branch_async("acme", "orders", "nope")
                .await
                .unwrap()
                .is_none()
        );

        // Snapshot commit, duplicate CAS conflict rejection, live parquet union, and audit count
        let snap1 = SnapshotRecord {
            lake_id: "orders".to_owned(),
            tenant: "acme".to_owned(),
            branch: "main".to_owned(),
            snapshot: 1,
            session_epoch: 1,
            parquet_path: "lake/acme/orders/ducklake/snap_1.parquet".to_owned(),
            parquet_sha256: "a".repeat(64),
            sql_sha256: "b".repeat(64),
            committed_at_ms: 1_798_640_000_100,
        };
        store_a
            .record_snapshot_commit_async(&snap1)
            .await
            .expect("commit snap 1");
        assert!(matches!(
            store_b
                .record_snapshot_commit_async(&snap1)
                .await
                .unwrap_err(),
            StoreError::AlreadyExists(_)
        ));
        assert_eq!(
            store_b
                .get_branch_async("acme", "orders", "main")
                .await
                .unwrap()
                .unwrap()
                .head_snapshot,
            1
        );
        let committed_list = store_b
            .list_snapshots_async("acme", "orders", "main")
            .await
            .unwrap();
        assert_eq!(committed_list, vec![snap1.clone()]);
        let live = store_b
            .list_all_live_parquet_paths_async("acme", "orders")
            .await
            .unwrap();
        assert_eq!(
            live,
            BTreeSet::from(["lake/acme/orders/ducklake/snap_1.parquet".to_owned()])
        );

        store_a
            .record_query_audit_async(&QueryAuditRecord {
                lake_id: "orders".to_owned(),
                tenant: "acme".to_owned(),
                branch: "main".to_owned(),
                sql_sha256: "c".repeat(64),
                is_write: true,
                rows_returned: 0,
                rows_affected: 2,
                engine_backend: "embedded".to_owned(),
                status: "ok".to_owned(),
                executed_at_ms: 1_798_640_000_200,
            })
            .await
            .expect("record audit");
        assert_eq!(store_b.count_tenant_queries_async("acme").await.unwrap(), 1);
        assert_eq!(
            store_b.count_tenant_queries_async("other").await.unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn sqlite_duck_store_async_trait_parity() {
        let store = SqliteDuckStore::open_in_memory().expect("sqlite mem");
        assert_eq!(store.store_backend_name(), "sqlite");
        let lake = sample_lake("acme", "sales");
        let br = store
            .create_lake_async(&lake, "lake/acme/sales/ducklake/", "duck-sales-1")
            .await
            .expect("create");
        assert_eq!(br.branch, "main");
        assert_eq!(store.list_lakes_async("acme").await.unwrap().len(), 1);
        assert!(
            store
                .get_lake_async("acme", "sales")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .find_lake_by_id_async("sales")
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            store
                .list_branches_async("acme", "sales")
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            store
                .get_branch_async("acme", "sales", "main")
                .await
                .unwrap()
                .is_some()
        );
        let snap = SnapshotRecord {
            lake_id: "sales".to_owned(),
            tenant: "acme".to_owned(),
            branch: "main".to_owned(),
            snapshot: 1,
            session_epoch: 1,
            parquet_path: "p1.parquet".to_owned(),
            parquet_sha256: "d".repeat(64),
            sql_sha256: "e".repeat(64),
            committed_at_ms: 100,
        };
        store.record_snapshot_commit_async(&snap).await.unwrap();
        assert_eq!(
            store
                .list_snapshots_async("acme", "sales", "main")
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .list_all_live_parquet_paths_async("acme", "sales")
                .await
                .unwrap()
                .len(),
            1
        );
        store
            .record_query_audit_async(&QueryAuditRecord {
                lake_id: "sales".to_owned(),
                tenant: "acme".to_owned(),
                branch: "main".to_owned(),
                sql_sha256: "f".repeat(64),
                is_write: false,
                rows_returned: 1,
                rows_affected: 0,
                engine_backend: "embedded".to_owned(),
                status: "ok".to_owned(),
                executed_at_ms: 200,
            })
            .await
            .unwrap();
        assert_eq!(store.count_tenant_queries_async("acme").await.unwrap(), 1);
    }
}
