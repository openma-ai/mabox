//! Durable SQLite metadata store for `mabox-duck-server` Phase 1 (RFC-0005 §9).
//!
//! Stores strictly tenant-scoped lakes, O(1) logical branches, `DuckLake` write-barrier
//! snapshot receipts, and query audit logs. Completely independent of `mabox-control`'s
//! database schema (`RFC-0005 §3` non-invasive red line #1).

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::config::{DEFAULT_BRANCH, MaboxDuckConfig};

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
    /// branch and snapshot of `(tenant, lake_id)` for orphan GC (`INV-S20`).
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
