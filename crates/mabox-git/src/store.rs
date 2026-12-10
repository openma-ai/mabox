//! Independent SQLite persistence store (`rusqlite`, WAL mode) + embedded
//! PostgreSQL 17 DDL ([`POSTGRES_SCHEMA_SQL`]) for `mabox-git-server`.
//!
//! Maintains complete schema independence from `mabox-control` (RFC-0003 §3 & §9.1).

use std::fmt;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::domain::{
    Attempt, AttemptStatus, CapabilityLevel, ChangeBinding, ChangeRecord, ChangeReview,
    ChangeStatus, CommitGuardPolicy, ConflictState, DecisionRecord, DecisionStatus,
    ExecutionAttestation, GitHubMirror, GitObjectIndexEntry, GitRefRecord, GitWalEntry, Grant,
    Intent, IntentClaim, MirrorSyncMode, Principal, ReviewDecision, StagedEffect, TrajectoryRecord,
    VerificationVerdict,
};

/// Production PostgreSQL 17 DDL for the independent `mabox_git` schema.
pub const POSTGRES_SCHEMA_SQL: &str = include_str!("../schema.sql");

const SQLITE_SCHEMA_SQL: &str = r"
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS github_mirrors (
    repo_id                  TEXT PRIMARY KEY,
    owner                    TEXT NOT NULL,
    repo                     TEXT NOT NULL,
    default_branch           TEXT NOT NULL DEFAULT 'main',
    sync_mode                TEXT NOT NULL,
    current_main_sha         TEXT,
    current_main_template_id TEXT,
    last_synced_at_ms        INTEGER NOT NULL,
    created_at_ms            INTEGER NOT NULL,
    UNIQUE(owner, repo)
);

CREATE TABLE IF NOT EXISTS git_refs (
    repo_id  TEXT NOT NULL,
    ref_name TEXT NOT NULL,
    oid      TEXT NOT NULL,
    version  INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (repo_id, ref_name),
    FOREIGN KEY (repo_id) REFERENCES github_mirrors(repo_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS git_wal (
    repo_id       TEXT NOT NULL,
    seq           INTEGER NOT NULL,
    pack_cas_ref  TEXT NOT NULL,
    ref_ops_json  TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (repo_id, seq),
    FOREIGN KEY (repo_id) REFERENCES github_mirrors(repo_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS git_object_index (
    repo_id        TEXT NOT NULL,
    oid            TEXT NOT NULL,
    pack_cas_ref   TEXT NOT NULL,
    entry_offset   INTEGER NOT NULL,
    entry_len      INTEGER NOT NULL,
    object_kind    TEXT NOT NULL,
    delta_base_oid TEXT,
    cohort         TEXT NOT NULL DEFAULT 'long_lived',
    PRIMARY KEY (repo_id, oid),
    FOREIGN KEY (repo_id) REFERENCES github_mirrors(repo_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_git_object_index_pack
    ON git_object_index(repo_id, pack_cas_ref);

CREATE TABLE IF NOT EXISTS grants (
    grant_id          TEXT PRIMARY KEY,
    principal_json    TEXT NOT NULL,
    ceiling           TEXT NOT NULL,
    capabilities_json TEXT NOT NULL,
    issued_at_ms      INTEGER NOT NULL,
    ttl_ms            INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS intents (
    intent_id           TEXT PRIMARY KEY,
    repo_id             TEXT NOT NULL,
    parent_intent_id    TEXT,
    external_ref        TEXT NOT NULL,
    title               TEXT NOT NULL,
    description         TEXT NOT NULL,
    verifiers_json      TEXT NOT NULL,
    repro_checkpoint_id TEXT,
    owner               TEXT NOT NULL,
    budget_max_attempts INTEGER NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    FOREIGN KEY (repo_id) REFERENCES github_mirrors(repo_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS intent_claims (
    intent_id           TEXT PRIMARY KEY,
    claimant            TEXT NOT NULL,
    grant_id            TEXT,
    claimed_at_ms       INTEGER NOT NULL,
    lease_expires_at_ms INTEGER NOT NULL,
    FOREIGN KEY (intent_id) REFERENCES intents(intent_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS attempts (
    attempt_id          TEXT PRIMARY KEY,
    intent_id           TEXT NOT NULL,
    parent_attempt_id   TEXT,
    grant_id            TEXT NOT NULL,
    harness_ref         TEXT NOT NULL,
    base_template_id    TEXT NOT NULL,
    sandbox_id          TEXT NOT NULL,
    head_commit_sha     TEXT NOT NULL,
    checkpoint_id       TEXT,
    preview_url         TEXT,
    verifier_exit_code  INTEGER,
    attestation_json    TEXT,
    staged_effects_json TEXT NOT NULL,
    projected_git_ref   TEXT,
    status              TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    FOREIGN KEY (intent_id) REFERENCES intents(intent_id) ON DELETE CASCADE,
    FOREIGN KEY (grant_id) REFERENCES grants(grant_id)
);

CREATE TABLE IF NOT EXISTS changes (
    change_id           TEXT PRIMARY KEY,
    repo_id             TEXT NOT NULL,
    parent_change_id    TEXT,
    intent_id           TEXT,
    pr_number           INTEGER,
    head_commit_sha     TEXT NOT NULL,
    base_commit_sha     TEXT NOT NULL,
    conflict_state      TEXT NOT NULL DEFAULT 'clean',
    status              TEXT NOT NULL DEFAULT 'draft',
    staged_effects_json TEXT NOT NULL DEFAULT '[]',
    updated_at_ms       INTEGER NOT NULL,
    FOREIGN KEY (repo_id) REFERENCES github_mirrors(repo_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS change_bindings (
    change_id              TEXT NOT NULL,
    commit_sha             TEXT NOT NULL,
    base_template_id       TEXT NOT NULL,
    sandbox_id             TEXT,
    harness_ref            TEXT,
    verified_checkpoint_id TEXT,
    preview_service_id     TEXT,
    preview_revision_id    TEXT,
    preview_url            TEXT,
    attestation_sig        TEXT,
    attestation_json       TEXT,
    updated_at_ms          INTEGER NOT NULL,
    PRIMARY KEY (change_id, commit_sha),
    FOREIGN KEY (change_id) REFERENCES changes(change_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS trajectories (
    trace_id              TEXT PRIMARY KEY,
    change_id             TEXT NOT NULL,
    base_template_cas     TEXT NOT NULL,
    harness_ref           TEXT NOT NULL,
    blob_cas_ref          TEXT NOT NULL,
    attempts_summary_json TEXT NOT NULL,
    human_diff_cas_ref    TEXT,
    training_opt_in       INTEGER NOT NULL DEFAULT 0,
    created_at_ms         INTEGER NOT NULL,
    FOREIGN KEY (change_id) REFERENCES changes(change_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS repo_policies (
    repo_id             TEXT PRIMARY KEY,
    tenant_id           TEXT NOT NULL DEFAULT 'default',
    export_for_training INTEGER NOT NULL DEFAULT 0,
    updated_at_ms       INTEGER NOT NULL,
    FOREIGN KEY (repo_id) REFERENCES github_mirrors(repo_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS change_verifications (
    verdict_id               TEXT PRIMARY KEY,
    change_id                TEXT NOT NULL,
    verifier_agent           TEXT NOT NULL,
    source_checkpoint_id     TEXT,
    source_git_ref           TEXT,
    verify_cmd               TEXT NOT NULL,
    exit_code                INTEGER NOT NULL,
    passed                   INTEGER NOT NULL,
    attestation_key_verified INTEGER NOT NULL DEFAULT 0,
    attestation_json         TEXT,
    output_summary           TEXT NOT NULL,
    created_at_ms            INTEGER NOT NULL,
    FOREIGN KEY (change_id) REFERENCES changes(change_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS change_reviews (
    review_id         TEXT PRIMARY KEY,
    change_id         TEXT NOT NULL,
    reviewer          TEXT NOT NULL,
    decision          TEXT NOT NULL,
    comment           TEXT NOT NULL,
    takeover_acp_diff TEXT,
    grant_id          TEXT,
    created_at_ms     INTEGER NOT NULL,
    FOREIGN KEY (change_id) REFERENCES changes(change_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS decisions (
    decision_id         TEXT PRIMARY KEY,
    repo_id             TEXT NOT NULL,
    change_id           TEXT,
    intent_id           TEXT,
    guard_id            TEXT,
    reason              TEXT NOT NULL,
    options_json        TEXT NOT NULL DEFAULT '[]',
    repro_checkpoint_id TEXT,
    status              TEXT NOT NULL,
    selected_option     TEXT,
    resolved_by         TEXT,
    resolution_note     TEXT,
    created_at_ms       INTEGER NOT NULL,
    resolved_at_ms      INTEGER,
    FOREIGN KEY (repo_id) REFERENCES github_mirrors(repo_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS commit_guards (
    repo_id                      TEXT PRIMARY KEY,
    require_verified_attestation INTEGER NOT NULL DEFAULT 0,
    require_cross_verify         INTEGER NOT NULL DEFAULT 0,
    require_human_approval       INTEGER NOT NULL DEFAULT 0,
    protected_paths_json         TEXT NOT NULL DEFAULT '[]',
    require_prod_deploy_quorum   INTEGER NOT NULL DEFAULT 0,
    updated_at_ms                INTEGER NOT NULL,
    FOREIGN KEY (repo_id) REFERENCES github_mirrors(repo_id) ON DELETE CASCADE
);
";

/// Per-repository tenant ownership and fail-closed post-training policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RepoPolicy {
    pub repo_id: String,
    pub tenant_id: String,
    pub export_for_training: bool,
    pub updated_at_ms: u64,
}

/// One ref compare-and-swap operation executed atomically in a Per-Ref CAS batch.
///
/// - `expected_oid = None`: ref must not exist (create).
/// - `new_oid = None`: delete the ref if `expected_oid` matches.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RefCasOp {
    pub ref_name: String,
    pub expected_oid: Option<String>,
    pub new_oid: Option<String>,
}

/// Store persistence error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreError {
    Sqlite(String),
    Codec(String),
    CasMismatch {
        ref_name: String,
        expected: Option<String>,
        actual: Option<String>,
    },
    NotFound(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(msg) => write!(f, "sqlite store error: {msg}"),
            Self::Codec(msg) => write!(f, "store serialization error: {msg}"),
            Self::CasMismatch {
                ref_name,
                expected,
                actual,
            } => write!(
                f,
                "per-ref CAS mismatch on {ref_name:?}: expected {expected:?}, found {actual:?}"
            ),
            Self::NotFound(what) => write!(f, "record not found: {what}"),
        }
    }
}

impl std::error::Error for StoreError {}

fn map_sqlite(err: &rusqlite::Error) -> StoreError {
    StoreError::Sqlite(err.to_string())
}

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn to_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

/// Thread-safe SQLite store for `mabox-git-server` (local single-node parity
/// with `mabox dev`, mirroring the PostgreSQL schema in `schema.sql`).
pub struct SqliteForgeStore {
    conn: Mutex<Connection>,
}

impl SqliteForgeStore {
    /// Opens an in-memory SQLite store (ideal for tests).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if initialization fails.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory().map_err(|e| map_sqlite(&e))?;
        Self::init_connection(conn)
    }

    /// Opens or creates a file-backed SQLite store in WAL mode.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if directory creation or SQLite open fails.
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| StoreError::Sqlite(format!("create_dir_all: {e}")))?;
        }
        let conn = Connection::open(path).map_err(|e| map_sqlite(&e))?;
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        let _ = conn.pragma_update(None, "busy_timeout", 5000_i64);
        Self::init_connection(conn)
    }

    fn init_connection(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(SQLITE_SCHEMA_SQL)
            .map_err(|e| map_sqlite(&e))?;
        // Forward-compatible migration for existing SQLite files created before `parent_intent_id`.
        let _ = conn.execute("ALTER TABLE intents ADD COLUMN parent_intent_id TEXT", []);
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn with_conn<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| StoreError::Sqlite("sqlite store mutex poisoned".to_owned()))?;
        f(&mut guard)
    }

    /// Inserts or updates a [`GitHubMirror`] record.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn upsert_mirror(&self, mirror: &GitHubMirror) -> Result<(), StoreError> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO github_mirrors (
                    repo_id, owner, repo, default_branch, sync_mode,
                    current_main_sha, current_main_template_id, last_synced_at_ms, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(repo_id) DO UPDATE SET
                    default_branch = excluded.default_branch,
                    sync_mode = excluded.sync_mode,
                    current_main_sha = excluded.current_main_sha,
                    current_main_template_id = excluded.current_main_template_id,
                    last_synced_at_ms = excluded.last_synced_at_ms",
                params![
                    mirror.repo_id,
                    mirror.owner,
                    mirror.repo,
                    mirror.default_branch,
                    mirror.sync_mode.as_str(),
                    mirror.current_main_sha,
                    mirror.current_main_template_id,
                    to_i64(mirror.last_synced_at_ms),
                    to_i64(mirror.created_at_ms),
                ],
            )
            .map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// Fetches a mirror by `repo_id` (e.g. `owner/repo`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn get_mirror(&self, repo_id: &str) -> Result<Option<GitHubMirror>, StoreError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT repo_id, owner, repo, default_branch, sync_mode,
                        current_main_sha, current_main_template_id, last_synced_at_ms, created_at_ms
                 FROM github_mirrors WHERE repo_id = ?1",
                params![repo_id],
                row_to_mirror,
            )
            .optional()
            .map_err(|e| map_sqlite(&e))
        })
    }

    /// Lists all registered GitHub mirrors ordered by `repo_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn list_mirrors(&self) -> Result<Vec<GitHubMirror>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT repo_id, owner, repo, default_branch, sync_mode,
                            current_main_sha, current_main_template_id, last_synced_at_ms, created_at_ms
                     FROM github_mirrors ORDER BY repo_id ASC",
                )
                .map_err(|e| map_sqlite(&e))?;
            let rows = stmt
                .query_map([], row_to_mirror)
                .map_err(|e| map_sqlite(&e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| map_sqlite(&e))?);
            }
            Ok(out)
        })
    }

    /// Atomically compares-and-swaps `git_refs(repo_id, ref_name)` and appends an
    /// immutable entry to `git_wal` inside a single SQLite transaction.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CasMismatch`] if `expected_oid` does not match the
    /// currently stored `oid`.
    pub fn cas_update_git_ref(
        &self,
        repo_id: &str,
        ref_name: &str,
        expected_oid: Option<&str>,
        new_oid: &str,
        pack_cas_ref: &str,
        now_ms: u64,
    ) -> Result<(GitRefRecord, GitWalEntry), StoreError> {
        let op = RefCasOp {
            ref_name: ref_name.to_owned(),
            expected_oid: expected_oid.map(str::to_owned),
            new_oid: Some(new_oid.to_owned()),
        };
        let (mut refs, wal) = self.cas_batch_update_git_refs(
            repo_id,
            std::slice::from_ref(&op),
            pack_cas_ref,
            now_ms,
        )?;
        let updated = refs.pop().ok_or_else(|| {
            StoreError::Sqlite("expected updated ref record from single CAS op".to_owned())
        })?;
        Ok((updated, wal))
    }

    /// Atomically applies a batch of Per-Ref CAS updates (create / update / delete)
    /// and appends a single immutable `git_wal` entry inside an `IMMEDIATE`
    /// transaction — zero `.git/packed-refs` file locking!
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CasMismatch`] (rolling back the entire batch) if any
    /// ref's `expected_oid` does not match the currently stored `oid`.
    pub fn cas_batch_update_git_refs(
        &self,
        repo_id: &str,
        ops: &[RefCasOp],
        pack_cas_ref: &str,
        now_ms: u64,
    ) -> Result<(Vec<GitRefRecord>, GitWalEntry), StoreError> {
        self.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sqlite(&e))?;

            let mut updated_refs = Vec::with_capacity(ops.len());
            let mut wal_ops = Vec::with_capacity(ops.len());

            for op in ops {
                let existing: Option<(String, i64)> = tx
                    .query_row(
                        "SELECT oid, version FROM git_refs WHERE repo_id = ?1 AND ref_name = ?2",
                        params![repo_id, op.ref_name],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(|e| map_sqlite(&e))?;

                let actual_oid = existing.as_ref().map(|(o, _)| o.as_str());
                if op.expected_oid.as_deref() != actual_oid {
                    return Err(StoreError::CasMismatch {
                        ref_name: op.ref_name.clone(),
                        expected: op.expected_oid.clone(),
                        actual: actual_oid.map(str::to_owned),
                    });
                }

                let next_version = existing.as_ref().map_or(1, |(_, v)| to_u64(*v) + 1);
                if let Some(new_oid) = &op.new_oid {
                    tx.execute(
                        "INSERT INTO git_refs (repo_id, ref_name, oid, version)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(repo_id, ref_name) DO UPDATE SET
                            oid = excluded.oid,
                            version = excluded.version",
                        params![repo_id, op.ref_name, new_oid, to_i64(next_version)],
                    )
                    .map_err(|e| map_sqlite(&e))?;
                    updated_refs.push(GitRefRecord {
                        repo_id: repo_id.to_owned(),
                        ref_name: op.ref_name.clone(),
                        oid: new_oid.clone(),
                        version: next_version,
                    });
                } else {
                    tx.execute(
                        "DELETE FROM git_refs WHERE repo_id = ?1 AND ref_name = ?2",
                        params![repo_id, op.ref_name],
                    )
                    .map_err(|e| map_sqlite(&e))?;
                }

                wal_ops.push(serde_json::json!({
                    "ref_name": op.ref_name,
                    "old_oid": op.expected_oid,
                    "new_oid": op.new_oid,
                    "version": next_version,
                }));
            }

            let next_seq: i64 = tx
                .query_row(
                    "SELECT COALESCE(MAX(seq), 0) + 1 FROM git_wal WHERE repo_id = ?1",
                    params![repo_id],
                    |r| r.get(0),
                )
                .map_err(|e| map_sqlite(&e))?;

            let ref_ops_json = serde_json::Value::Array(wal_ops).to_string();

            tx.execute(
                "INSERT INTO git_wal (repo_id, seq, pack_cas_ref, ref_ops_json, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    repo_id,
                    next_seq,
                    pack_cas_ref,
                    ref_ops_json,
                    to_i64(now_ms)
                ],
            )
            .map_err(|e| map_sqlite(&e))?;

            tx.commit().map_err(|e| map_sqlite(&e))?;

            Ok((
                updated_refs,
                GitWalEntry {
                    repo_id: repo_id.to_owned(),
                    seq: to_u64(next_seq),
                    pack_cas_ref: pack_cas_ref.to_owned(),
                    ref_ops_json,
                    created_at_ms: now_ms,
                },
            ))
        })
    }

    /// Lists all `git_refs` rows for `repo_id` ordered lexicographically by `ref_name`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn list_git_refs(&self, repo_id: &str) -> Result<Vec<GitRefRecord>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT repo_id, ref_name, oid, version
                     FROM git_refs WHERE repo_id = ?1 ORDER BY ref_name ASC",
                )
                .map_err(|e| map_sqlite(&e))?;
            let rows = stmt
                .query_map(params![repo_id], |r| {
                    Ok(GitRefRecord {
                        repo_id: r.get(0)?,
                        ref_name: r.get(1)?,
                        oid: r.get(2)?,
                        version: to_u64(r.get(3)?),
                    })
                })
                .map_err(|e| map_sqlite(&e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| map_sqlite(&e))?);
            }
            Ok(out)
        })
    }

    /// Lists all immutable `git_wal` entries for `repo_id` in ascending `seq` order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn list_git_wal(&self, repo_id: &str) -> Result<Vec<GitWalEntry>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT repo_id, seq, pack_cas_ref, ref_ops_json, created_at_ms
                     FROM git_wal WHERE repo_id = ?1 ORDER BY seq ASC",
                )
                .map_err(|e| map_sqlite(&e))?;
            let rows = stmt
                .query_map(params![repo_id], |r| {
                    Ok(GitWalEntry {
                        repo_id: r.get(0)?,
                        seq: to_u64(r.get(1)?),
                        pack_cas_ref: r.get(2)?,
                        ref_ops_json: r.get(3)?,
                        created_at_ms: to_u64(r.get(4)?),
                    })
                })
                .map_err(|e| map_sqlite(&e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| map_sqlite(&e))?);
            }
            Ok(out)
        })
    }

    /// Indexes packfile object byte offsets (`oid -> (pack_cas_ref, offset, len)`)
    /// for O(1) `Range-GET` point reads & zero-decompress pack splicing.
    ///
    /// Existing `long_lived` index entries are preserved (`INSERT OR IGNORE`
    /// unless `overwrite` is `true`, e.g. during atomic compaction cutover).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn upsert_git_object_index(
        &self,
        entries: &[GitObjectIndexEntry],
        overwrite: bool,
    ) -> Result<(), StoreError> {
        if entries.is_empty() {
            return Ok(());
        }
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction().map_err(|e| map_sqlite(&e))?;
            let sql = if overwrite {
                "INSERT INTO git_object_index
                    (repo_id, oid, pack_cas_ref, entry_offset, entry_len, object_kind, delta_base_oid, cohort)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(repo_id, oid) DO UPDATE SET
                    pack_cas_ref = excluded.pack_cas_ref,
                    entry_offset = excluded.entry_offset,
                    entry_len = excluded.entry_len,
                    object_kind = excluded.object_kind,
                    delta_base_oid = excluded.delta_base_oid,
                    cohort = excluded.cohort"
            } else {
                "INSERT OR IGNORE INTO git_object_index
                    (repo_id, oid, pack_cas_ref, entry_offset, entry_len, object_kind, delta_base_oid, cohort)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
            };
            {
                let mut stmt = tx.prepare(sql).map_err(|e| map_sqlite(&e))?;
                for e in entries {
                    stmt.execute(params![
                        e.repo_id,
                        e.oid,
                        e.pack_cas_ref,
                        to_i64(e.entry_offset),
                        to_i64(e.entry_len),
                        e.object_kind,
                        e.delta_base_oid,
                        e.cohort,
                    ])
                    .map_err(|err| map_sqlite(&err))?;
                }
            }
            tx.commit().map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// O(1) lookup of an indexed Git object's pack location & byte range.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn get_git_object_index(
        &self,
        repo_id: &str,
        oid: &str,
    ) -> Result<Option<GitObjectIndexEntry>, StoreError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT repo_id, oid, pack_cas_ref, entry_offset, entry_len, object_kind, delta_base_oid, cohort
                 FROM git_object_index WHERE repo_id = ?1 AND oid = ?2",
                params![repo_id, oid],
                |r| {
                    Ok(GitObjectIndexEntry {
                        repo_id: r.get(0)?,
                        oid: r.get(1)?,
                        pack_cas_ref: r.get(2)?,
                        entry_offset: to_u64(r.get(3)?),
                        entry_len: to_u64(r.get(4)?),
                        object_kind: r.get(5)?,
                        delta_base_oid: r.get(6)?,
                        cohort: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|e| map_sqlite(&e))
        })
    }

    /// Returns whether `repo_id` has any indexed Git objects in `git_object_index`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn has_any_indexed_git_objects(&self, repo_id: &str) -> Result<bool, StoreError> {
        self.with_conn(|conn| {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM git_object_index WHERE repo_id = ?1 LIMIT 1",
                    params![repo_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| map_sqlite(&e))?;
            Ok(exists.is_some())
        })
    }

    /// Lists all indexed Git objects for `repo_id` (used by compaction / GC).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn list_git_object_index(
        &self,
        repo_id: &str,
    ) -> Result<Vec<GitObjectIndexEntry>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT repo_id, oid, pack_cas_ref, entry_offset, entry_len, object_kind, delta_base_oid, cohort
                     FROM git_object_index WHERE repo_id = ?1 ORDER BY pack_cas_ref ASC, entry_offset ASC",
                )
                .map_err(|e| map_sqlite(&e))?;
            let rows = stmt
                .query_map(params![repo_id], |r| {
                    Ok(GitObjectIndexEntry {
                        repo_id: r.get(0)?,
                        oid: r.get(1)?,
                        pack_cas_ref: r.get(2)?,
                        entry_offset: to_u64(r.get(3)?),
                        entry_len: to_u64(r.get(4)?),
                        object_kind: r.get(5)?,
                        delta_base_oid: r.get(6)?,
                        cohort: r.get(7)?,
                    })
                })
                .map_err(|e| map_sqlite(&e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| map_sqlite(&e))?);
            }
            Ok(out)
        })
    }

    /// Removes dead object index rows belonging to superseded/reclaimed packs
    /// after atomic compaction cutover.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn delete_git_object_index_for_packs(
        &self,
        repo_id: &str,
        pack_cas_refs: &[String],
    ) -> Result<usize, StoreError> {
        if pack_cas_refs.is_empty() {
            return Ok(0);
        }
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction().map_err(|e| map_sqlite(&e))?;
            let mut removed = 0_usize;
            {
                let mut stmt = tx
                    .prepare(
                        "DELETE FROM git_object_index WHERE repo_id = ?1 AND pack_cas_ref = ?2",
                    )
                    .map_err(|e| map_sqlite(&e))?;
                for pack in pack_cas_refs {
                    removed += stmt
                        .execute(params![repo_id, pack])
                        .map_err(|e| map_sqlite(&e))?;
                }
            }
            tx.commit().map_err(|e| map_sqlite(&e))?;
            Ok(removed)
        })
    }

    /// Ensures a repository row exists in `github_mirrors` for native cloud-hosted
    /// repos (idempotent, never overwrites existing mirror metadata).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn ensure_repo(
        &self,
        owner: &str,
        repo: &str,
        default_branch: &str,
        now_ms: u64,
    ) -> Result<GitHubMirror, StoreError> {
        let repo_id = format!("{owner}/{repo}");
        if let Some(existing) = self.get_mirror(&repo_id)? {
            return Ok(existing);
        }
        let mirror = GitHubMirror {
            repo_id,
            owner: owner.to_owned(),
            repo: repo.to_owned(),
            default_branch: default_branch.to_owned(),
            sync_mode: MirrorSyncMode::PullOnly,
            current_main_sha: None,
            current_main_template_id: None,
            last_synced_at_ms: now_ms,
            created_at_ms: now_ms,
        };
        self.upsert_mirror(&mirror)?;
        Ok(mirror)
    }

    /// Reads a single `git_refs` row.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn get_git_ref(
        &self,
        repo_id: &str,
        ref_name: &str,
    ) -> Result<Option<GitRefRecord>, StoreError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT repo_id, ref_name, oid, version
                 FROM git_refs WHERE repo_id = ?1 AND ref_name = ?2",
                params![repo_id, ref_name],
                |r| {
                    Ok(GitRefRecord {
                        repo_id: r.get(0)?,
                        ref_name: r.get(1)?,
                        oid: r.get(2)?,
                        version: to_u64(r.get(3)?),
                    })
                },
            )
            .optional()
            .map_err(|e| map_sqlite(&e))
        })
    }

    /// Persists an RFC-0004 [`Grant`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on codec or database failure.
    pub fn upsert_grant(&self, grant: &Grant) -> Result<(), StoreError> {
        let principal_json = serde_json::to_string(&grant.principal)
            .map_err(|e| StoreError::Codec(e.to_string()))?;
        let ceiling_str = serde_json::to_value(grant.ceiling)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "deny".to_owned());
        let caps_json = serde_json::to_string(&grant.capabilities)
            .map_err(|e| StoreError::Codec(e.to_string()))?;
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO grants (
                    grant_id, principal_json, ceiling, capabilities_json, issued_at_ms, ttl_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(grant_id) DO UPDATE SET
                    principal_json = excluded.principal_json,
                    ceiling = excluded.ceiling,
                    capabilities_json = excluded.capabilities_json,
                    issued_at_ms = excluded.issued_at_ms,
                    ttl_ms = excluded.ttl_ms",
                params![
                    grant.grant_id,
                    principal_json,
                    ceiling_str,
                    caps_json,
                    to_i64(grant.issued_at_ms),
                    to_i64(grant.ttl_ms),
                ],
            )
            .map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// Fetches a persisted [`Grant`] by `grant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decoding failure.
    pub fn get_grant(&self, grant_id: &str) -> Result<Option<Grant>, StoreError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT grant_id, principal_json, ceiling, capabilities_json, issued_at_ms, ttl_ms
                 FROM grants WHERE grant_id = ?1",
                params![grant_id],
                row_to_grant,
            )
            .optional()
            .map_err(|e| map_sqlite(&e))
        })
    }

    /// Persists an RFC-0004 [`Intent`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on codec or database failure.
    pub fn upsert_intent(&self, intent: &Intent) -> Result<(), StoreError> {
        let verifiers_json = serde_json::to_string(&intent.verifiers)
            .map_err(|e| StoreError::Codec(e.to_string()))?;
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO intents (
                    intent_id, repo_id, parent_intent_id, external_ref, title, description, verifiers_json,
                    repro_checkpoint_id, owner, budget_max_attempts, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(intent_id) DO UPDATE SET
                    parent_intent_id = excluded.parent_intent_id,
                    title = excluded.title,
                    description = excluded.description,
                    verifiers_json = excluded.verifiers_json,
                    repro_checkpoint_id = excluded.repro_checkpoint_id,
                    budget_max_attempts = excluded.budget_max_attempts",
                params![
                    intent.intent_id,
                    intent.repo_id,
                    intent.parent_intent_id,
                    intent.external_ref,
                    intent.title,
                    intent.description,
                    verifiers_json,
                    intent.repro_checkpoint_id,
                    intent.owner,
                    i64::from(intent.budget_max_attempts),
                    to_i64(intent.created_at_ms),
                ],
            )
            .map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// Fetches an [`Intent`] by `intent_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn get_intent(&self, intent_id: &str) -> Result<Option<Intent>, StoreError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT intent_id, repo_id, parent_intent_id, external_ref, title, description,
                        verifiers_json, repro_checkpoint_id, owner, budget_max_attempts, created_at_ms
                 FROM intents WHERE intent_id = ?1",
                params![intent_id],
                row_to_intent,
            )
            .optional()
            .map_err(|e| map_sqlite(&e))
        })
    }

    /// Lists intents optionally filtered by `repo_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn list_intents(&self, repo_id: Option<&str>) -> Result<Vec<Intent>, StoreError> {
        self.with_conn(|conn| {
            let mut out = Vec::new();
            if let Some(rid) = repo_id {
                let mut stmt = conn
                    .prepare(
                        "SELECT intent_id, repo_id, parent_intent_id, external_ref, title, description,
                                verifiers_json, repro_checkpoint_id, owner, budget_max_attempts, created_at_ms
                         FROM intents WHERE repo_id = ?1 ORDER BY created_at_ms DESC, intent_id ASC",
                    )
                    .map_err(|e| map_sqlite(&e))?;
                let rows = stmt
                    .query_map(params![rid], row_to_intent)
                    .map_err(|e| map_sqlite(&e))?;
                for row in rows {
                    out.push(row.map_err(|e| map_sqlite(&e))?);
                }
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT intent_id, repo_id, parent_intent_id, external_ref, title, description,
                                verifiers_json, repro_checkpoint_id, owner, budget_max_attempts, created_at_ms
                         FROM intents ORDER BY created_at_ms DESC, intent_id ASC",
                    )
                    .map_err(|e| map_sqlite(&e))?;
                let rows = stmt
                    .query_map([], row_to_intent)
                    .map_err(|e| map_sqlite(&e))?;
                for row in rows {
                    out.push(row.map_err(|e| map_sqlite(&e))?);
                }
            }
            Ok(out)
        })
    }

    /// Lists direct child sub-intents of `parent_intent_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn list_sub_intents(&self, parent_intent_id: &str) -> Result<Vec<Intent>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT intent_id, repo_id, parent_intent_id, external_ref, title, description,
                            verifiers_json, repro_checkpoint_id, owner, budget_max_attempts, created_at_ms
                     FROM intents WHERE parent_intent_id = ?1 ORDER BY created_at_ms ASC, intent_id ASC",
                )
                .map_err(|e| map_sqlite(&e))?;
            let rows = stmt
                .query_map(params![parent_intent_id], row_to_intent)
                .map_err(|e| map_sqlite(&e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| map_sqlite(&e))?);
            }
            Ok(out)
        })
    }

    /// Upserts an active [`IntentClaim`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn upsert_intent_claim(&self, claim: &IntentClaim) -> Result<(), StoreError> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO intent_claims (
                    intent_id, claimant, grant_id, claimed_at_ms, lease_expires_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(intent_id) DO UPDATE SET
                    claimant = excluded.claimant,
                    grant_id = excluded.grant_id,
                    claimed_at_ms = excluded.claimed_at_ms,
                    lease_expires_at_ms = excluded.lease_expires_at_ms",
                params![
                    claim.intent_id,
                    claim.claimant,
                    claim.grant_id,
                    to_i64(claim.claimed_at_ms),
                    to_i64(claim.lease_expires_at_ms),
                ],
            )
            .map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// Fetches the current [`IntentClaim`] for `intent_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn get_intent_claim(&self, intent_id: &str) -> Result<Option<IntentClaim>, StoreError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT intent_id, claimant, grant_id, claimed_at_ms, lease_expires_at_ms
                 FROM intent_claims WHERE intent_id = ?1",
                params![intent_id],
                |row| {
                    Ok(IntentClaim {
                        intent_id: row.get(0)?,
                        claimant: row.get(1)?,
                        grant_id: row.get(2)?,
                        claimed_at_ms: to_u64(row.get(3)?),
                        lease_expires_at_ms: to_u64(row.get(4)?),
                    })
                },
            )
            .optional()
            .map_err(|e| map_sqlite(&e))
        })
    }

    /// Persists an independent [`VerificationVerdict`] for a change.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on codec or database failure.
    pub fn insert_verification(&self, verdict: &VerificationVerdict) -> Result<(), StoreError> {
        let att_json = verdict
            .attestation
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| StoreError::Codec(e.to_string()))?;
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO change_verifications (
                    verdict_id, change_id, verifier_agent, source_checkpoint_id, source_git_ref,
                    verify_cmd, exit_code, passed, attestation_key_verified, attestation_json,
                    output_summary, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(verdict_id) DO UPDATE SET
                    exit_code = excluded.exit_code,
                    passed = excluded.passed,
                    attestation_key_verified = excluded.attestation_key_verified,
                    attestation_json = excluded.attestation_json,
                    output_summary = excluded.output_summary",
                params![
                    verdict.verdict_id,
                    verdict.change_id,
                    verdict.verifier_agent,
                    verdict.source_checkpoint_id,
                    verdict.source_git_ref,
                    verdict.verify_cmd,
                    i64::from(verdict.exit_code),
                    i64::from(verdict.passed),
                    i64::from(verdict.attestation_key_verified),
                    att_json,
                    verdict.output_summary,
                    to_i64(verdict.created_at_ms),
                ],
            )
            .map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// Lists all independent [`VerificationVerdict`] records for `change_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn list_verifications_for_change(
        &self,
        change_id: &str,
    ) -> Result<Vec<VerificationVerdict>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT verdict_id, change_id, verifier_agent, source_checkpoint_id, source_git_ref,
                            verify_cmd, exit_code, passed, attestation_key_verified, attestation_json,
                            output_summary, created_at_ms
                     FROM change_verifications WHERE change_id = ?1
                     ORDER BY created_at_ms ASC, verdict_id ASC",
                )
                .map_err(|e| map_sqlite(&e))?;
            let rows = stmt
                .query_map(params![change_id], row_to_verification)
                .map_err(|e| map_sqlite(&e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| map_sqlite(&e))?);
            }
            Ok(out)
        })
    }

    /// Persists a structured [`ChangeReview`] record.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn insert_review(&self, review: &ChangeReview) -> Result<(), StoreError> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO change_reviews (
                    review_id, change_id, reviewer, decision, comment,
                    takeover_acp_diff, grant_id, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(review_id) DO UPDATE SET
                    decision = excluded.decision,
                    comment = excluded.comment,
                    takeover_acp_diff = excluded.takeover_acp_diff",
                params![
                    review.review_id,
                    review.change_id,
                    review.reviewer,
                    review.decision.as_str(),
                    review.comment,
                    review.takeover_acp_diff,
                    review.grant_id,
                    to_i64(review.created_at_ms),
                ],
            )
            .map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// Lists all [`ChangeReview`] records for `change_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn list_reviews_for_change(
        &self,
        change_id: &str,
    ) -> Result<Vec<ChangeReview>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT review_id, change_id, reviewer, decision, comment,
                            takeover_acp_diff, grant_id, created_at_ms
                     FROM change_reviews WHERE change_id = ?1
                     ORDER BY created_at_ms ASC, review_id ASC",
                )
                .map_err(|e| map_sqlite(&e))?;
            let rows = stmt
                .query_map(params![change_id], row_to_review)
                .map_err(|e| map_sqlite(&e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| map_sqlite(&e))?);
            }
            Ok(out)
        })
    }

    /// Inserts or updates a [`DecisionRecord`] (`NeedsDecision`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on codec or database failure.
    pub fn upsert_decision(&self, decision: &DecisionRecord) -> Result<(), StoreError> {
        let options_json = serde_json::to_string(&decision.options)
            .map_err(|e| StoreError::Codec(e.to_string()))?;
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO decisions (
                    decision_id, repo_id, change_id, intent_id, guard_id, reason,
                    options_json, repro_checkpoint_id, status, selected_option,
                    resolved_by, resolution_note, created_at_ms, resolved_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                 ON CONFLICT(decision_id) DO UPDATE SET
                    status = excluded.status,
                    selected_option = excluded.selected_option,
                    resolved_by = excluded.resolved_by,
                    resolution_note = excluded.resolution_note,
                    resolved_at_ms = excluded.resolved_at_ms",
                params![
                    decision.decision_id,
                    decision.repo_id,
                    decision.change_id,
                    decision.intent_id,
                    decision.guard_id,
                    decision.reason,
                    options_json,
                    decision.repro_checkpoint_id,
                    decision.status.as_str(),
                    decision.selected_option,
                    decision.resolved_by,
                    decision.resolution_note,
                    to_i64(decision.created_at_ms),
                    decision.resolved_at_ms.map(to_i64),
                ],
            )
            .map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// Fetches a [`DecisionRecord`] by `decision_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn get_decision(&self, decision_id: &str) -> Result<Option<DecisionRecord>, StoreError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT decision_id, repo_id, change_id, intent_id, guard_id, reason,
                        options_json, repro_checkpoint_id, status, selected_option,
                        resolved_by, resolution_note, created_at_ms, resolved_at_ms
                 FROM decisions WHERE decision_id = ?1",
                params![decision_id],
                row_to_decision,
            )
            .optional()
            .map_err(|e| map_sqlite(&e))
        })
    }

    /// Lists [`DecisionRecord`] entries filtered optionally by `repo_id` and `status`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn list_decisions(
        &self,
        repo_id: Option<&str>,
        status: Option<DecisionStatus>,
    ) -> Result<Vec<DecisionRecord>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT decision_id, repo_id, change_id, intent_id, guard_id, reason,
                            options_json, repro_checkpoint_id, status, selected_option,
                            resolved_by, resolution_note, created_at_ms, resolved_at_ms
                     FROM decisions ORDER BY created_at_ms DESC, decision_id ASC",
                )
                .map_err(|e| map_sqlite(&e))?;
            let rows = stmt
                .query_map([], row_to_decision)
                .map_err(|e| map_sqlite(&e))?;
            let mut out = Vec::new();
            for row in rows {
                let rec = row.map_err(|e| map_sqlite(&e))?;
                if repo_id.is_some_and(|rid| rec.repo_id != rid) {
                    continue;
                }
                if status.is_some_and(|st| rec.status != st) {
                    continue;
                }
                out.push(rec);
            }
            Ok(out)
        })
    }

    /// Upserts a repository's declarative [`CommitGuardPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on codec or database failure.
    pub fn upsert_commit_guard(&self, policy: &CommitGuardPolicy) -> Result<(), StoreError> {
        let paths_json = serde_json::to_string(&policy.protected_paths)
            .map_err(|e| StoreError::Codec(e.to_string()))?;
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO commit_guards (
                    repo_id, require_verified_attestation, require_cross_verify,
                    require_human_approval, protected_paths_json, require_prod_deploy_quorum,
                    updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(repo_id) DO UPDATE SET
                    require_verified_attestation = excluded.require_verified_attestation,
                    require_cross_verify = excluded.require_cross_verify,
                    require_human_approval = excluded.require_human_approval,
                    protected_paths_json = excluded.protected_paths_json,
                    require_prod_deploy_quorum = excluded.require_prod_deploy_quorum,
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    policy.repo_id,
                    i64::from(policy.require_verified_attestation),
                    i64::from(policy.require_cross_verify),
                    i64::from(policy.require_human_approval),
                    paths_json,
                    i64::from(policy.require_prod_deploy_quorum),
                    to_i64(policy.updated_at_ms),
                ],
            )
            .map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// Fetches a repository's declarative [`CommitGuardPolicy`], if configured.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database failure.
    pub fn get_commit_guard(&self, repo_id: &str) -> Result<Option<CommitGuardPolicy>, StoreError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT repo_id, require_verified_attestation, require_cross_verify,
                        require_human_approval, protected_paths_json, require_prod_deploy_quorum,
                        updated_at_ms
                 FROM commit_guards WHERE repo_id = ?1",
                params![repo_id],
                |row| {
                    let req_att: i64 = row.get(1)?;
                    let req_cv: i64 = row.get(2)?;
                    let req_ha: i64 = row.get(3)?;
                    let paths_raw: String = row.get(4)?;
                    let req_prod: i64 = row.get(5)?;
                    Ok(CommitGuardPolicy {
                        repo_id: row.get(0)?,
                        require_verified_attestation: req_att != 0,
                        require_cross_verify: req_cv != 0,
                        require_human_approval: req_ha != 0,
                        protected_paths: serde_json::from_str(&paths_raw).unwrap_or_default(),
                        require_prod_deploy_quorum: req_prod != 0,
                        updated_at_ms: to_u64(row.get(6)?),
                    })
                },
            )
            .optional()
            .map_err(|e| map_sqlite(&e))
        })
    }

    /// Persists an RFC-0004 [`Attempt`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on codec or database failure.
    pub fn upsert_attempt(&self, attempt: &Attempt) -> Result<(), StoreError> {
        let attestation_json = attempt
            .attestation
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| StoreError::Codec(e.to_string()))?;
        let staged_effects_json = serde_json::to_string(&attempt.staged_effects)
            .map_err(|e| StoreError::Codec(e.to_string()))?;
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO attempts (
                    attempt_id, intent_id, parent_attempt_id, grant_id, harness_ref,
                    base_template_id, sandbox_id, head_commit_sha, checkpoint_id,
                    preview_url, verifier_exit_code, attestation_json, staged_effects_json,
                    projected_git_ref, status, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
                 ON CONFLICT(attempt_id) DO UPDATE SET
                    checkpoint_id = excluded.checkpoint_id,
                    preview_url = excluded.preview_url,
                    verifier_exit_code = excluded.verifier_exit_code,
                    attestation_json = excluded.attestation_json,
                    staged_effects_json = excluded.staged_effects_json,
                    projected_git_ref = excluded.projected_git_ref,
                    status = excluded.status",
                params![
                    attempt.attempt_id,
                    attempt.intent_id,
                    attempt.parent_attempt_id,
                    attempt.grant_id,
                    attempt.harness_ref,
                    attempt.base_template_id,
                    attempt.sandbox_id,
                    attempt.head_commit_sha,
                    attempt.checkpoint_id,
                    attempt.preview_url,
                    attempt.verifier_exit_code.map(i64::from),
                    attestation_json,
                    staged_effects_json,
                    attempt.projected_git_ref,
                    attempt.status.as_str(),
                    to_i64(attempt.created_at_ms),
                ],
            )
            .map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// Lists all [`Attempt`] records for an `intent_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on database or decoding error.
    pub fn list_attempts_for_intent(&self, intent_id: &str) -> Result<Vec<Attempt>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT attempt_id, intent_id, parent_attempt_id, grant_id, harness_ref,
                            base_template_id, sandbox_id, head_commit_sha, checkpoint_id,
                            preview_url, verifier_exit_code, attestation_json, staged_effects_json,
                            projected_git_ref, status, created_at_ms
                     FROM attempts WHERE intent_id = ?1 ORDER BY created_at_ms ASC, attempt_id ASC",
                )
                .map_err(|e| map_sqlite(&e))?;
            let rows = stmt
                .query_map(params![intent_id], row_to_attempt)
                .map_err(|e| map_sqlite(&e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| map_sqlite(&e))?);
            }
            Ok(out)
        })
    }

    /// Inserts or updates a [`ChangeRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on codec or database failure.
    pub fn upsert_change(&self, change: &ChangeRecord) -> Result<(), StoreError> {
        let staged_effects_json = serde_json::to_string(&change.staged_effects)
            .map_err(|e| StoreError::Codec(e.to_string()))?;
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO changes (
                    change_id, repo_id, parent_change_id, intent_id, pr_number,
                    head_commit_sha, base_commit_sha, conflict_state, status,
                    staged_effects_json, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(change_id) DO UPDATE SET
                    parent_change_id = excluded.parent_change_id,
                    intent_id = excluded.intent_id,
                    pr_number = excluded.pr_number,
                    head_commit_sha = excluded.head_commit_sha,
                    base_commit_sha = excluded.base_commit_sha,
                    conflict_state = excluded.conflict_state,
                    status = excluded.status,
                    staged_effects_json = excluded.staged_effects_json,
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    change.change_id,
                    change.repo_id,
                    change.parent_change_id,
                    change.intent_id,
                    change.pr_number.map(to_i64),
                    change.head_commit_sha,
                    change.base_commit_sha,
                    change.conflict_state.as_str(),
                    change.status.as_str(),
                    staged_effects_json,
                    to_i64(change.updated_at_ms),
                ],
            )
            .map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// Fetches a change by `change_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn get_change(&self, change_id: &str) -> Result<Option<ChangeRecord>, StoreError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT change_id, repo_id, parent_change_id, intent_id, pr_number,
                        head_commit_sha, base_commit_sha, conflict_state, status,
                        staged_effects_json, updated_at_ms
                 FROM changes WHERE change_id = ?1",
                params![change_id],
                row_to_change,
            )
            .optional()
            .map_err(|e| map_sqlite(&e))
        })
    }

    /// Looks up a change by `(repo_id, pr_number)` or by `pr_number` across repos
    /// when `repo_id` is omitted.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn find_change_by_pr(
        &self,
        repo_id: Option<&str>,
        pr_number: u64,
    ) -> Result<Option<ChangeRecord>, StoreError> {
        self.with_conn(|conn| {
            if let Some(repo) = repo_id {
                conn.query_row(
                    "SELECT change_id, repo_id, parent_change_id, intent_id, pr_number,
                            head_commit_sha, base_commit_sha, conflict_state, status,
                            staged_effects_json, updated_at_ms
                     FROM changes WHERE repo_id = ?1 AND pr_number = ?2
                     ORDER BY updated_at_ms DESC LIMIT 1",
                    params![repo, to_i64(pr_number)],
                    row_to_change,
                )
                .optional()
                .map_err(|e| map_sqlite(&e))
            } else {
                conn.query_row(
                    "SELECT change_id, repo_id, parent_change_id, intent_id, pr_number,
                            head_commit_sha, base_commit_sha, conflict_state, status,
                            staged_effects_json, updated_at_ms
                     FROM changes WHERE pr_number = ?1
                     ORDER BY updated_at_ms DESC LIMIT 1",
                    params![to_i64(pr_number)],
                    row_to_change,
                )
                .optional()
                .map_err(|e| map_sqlite(&e))
            }
        })
    }

    /// Lists changes, optionally filtered by `repo_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn list_changes(&self, repo_id: Option<&str>) -> Result<Vec<ChangeRecord>, StoreError> {
        self.with_conn(|conn| {
            let mut out = Vec::new();
            if let Some(repo) = repo_id {
                let mut stmt = conn
                    .prepare(
                        "SELECT change_id, repo_id, parent_change_id, intent_id, pr_number,
                                head_commit_sha, base_commit_sha, conflict_state, status,
                                staged_effects_json, updated_at_ms
                         FROM changes WHERE repo_id = ?1 ORDER BY updated_at_ms DESC",
                    )
                    .map_err(|e| map_sqlite(&e))?;
                let rows = stmt
                    .query_map(params![repo], row_to_change)
                    .map_err(|e| map_sqlite(&e))?;
                for row in rows {
                    out.push(row.map_err(|e| map_sqlite(&e))?);
                }
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT change_id, repo_id, parent_change_id, intent_id, pr_number,
                                head_commit_sha, base_commit_sha, conflict_state, status,
                                staged_effects_json, updated_at_ms
                         FROM changes ORDER BY updated_at_ms DESC",
                    )
                    .map_err(|e| map_sqlite(&e))?;
                let rows = stmt
                    .query_map([], row_to_change)
                    .map_err(|e| map_sqlite(&e))?;
                for row in rows {
                    out.push(row.map_err(|e| map_sqlite(&e))?);
                }
            }
            Ok(out)
        })
    }

    /// Upserts a [`ChangeBinding`] for `(change_id, commit_sha)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on codec or database failure.
    pub fn upsert_change_binding(&self, binding: &ChangeBinding) -> Result<(), StoreError> {
        let attestation_json = binding
            .attestation
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| StoreError::Codec(e.to_string()))?;
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO change_bindings (
                    change_id, commit_sha, base_template_id, sandbox_id, harness_ref,
                    verified_checkpoint_id, preview_service_id, preview_revision_id,
                    preview_url, attestation_sig, attestation_json, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(change_id, commit_sha) DO UPDATE SET
                    base_template_id = excluded.base_template_id,
                    sandbox_id = excluded.sandbox_id,
                    harness_ref = excluded.harness_ref,
                    verified_checkpoint_id = excluded.verified_checkpoint_id,
                    preview_service_id = excluded.preview_service_id,
                    preview_revision_id = excluded.preview_revision_id,
                    preview_url = excluded.preview_url,
                    attestation_sig = excluded.attestation_sig,
                    attestation_json = excluded.attestation_json,
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    binding.change_id,
                    binding.commit_sha,
                    binding.base_template_id,
                    binding.sandbox_id,
                    binding.harness_ref,
                    binding.verified_checkpoint_id,
                    binding.preview_service_id,
                    binding.preview_revision_id,
                    binding.preview_url,
                    binding.attestation_sig,
                    attestation_json,
                    to_i64(binding.updated_at_ms),
                ],
            )
            .map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// Gets the latest [`ChangeBinding`] for `change_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn get_latest_binding(&self, change_id: &str) -> Result<Option<ChangeBinding>, StoreError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT change_id, commit_sha, base_template_id, sandbox_id, harness_ref,
                        verified_checkpoint_id, preview_service_id, preview_revision_id,
                        preview_url, attestation_sig, attestation_json, updated_at_ms
                 FROM change_bindings WHERE change_id = ?1
                 ORDER BY updated_at_ms DESC LIMIT 1",
                params![change_id],
                row_to_binding,
            )
            .optional()
            .map_err(|e| map_sqlite(&e))
        })
    }

    /// Lists all [`ChangeBinding`] records for `change_id` ordered newest-first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn list_bindings_for_change(
        &self,
        change_id: &str,
    ) -> Result<Vec<ChangeBinding>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT change_id, commit_sha, base_template_id, sandbox_id, harness_ref,
                            verified_checkpoint_id, preview_service_id, preview_revision_id,
                            preview_url, attestation_sig, attestation_json, updated_at_ms
                     FROM change_bindings WHERE change_id = ?1
                     ORDER BY updated_at_ms DESC, commit_sha ASC",
                )
                .map_err(|e| map_sqlite(&e))?;
            let rows = stmt
                .query_map(params![change_id], row_to_binding)
                .map_err(|e| map_sqlite(&e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| map_sqlite(&e))?);
            }
            Ok(out)
        })
    }

    /// Persists a [`TrajectoryRecord`] (`training_opt_in` defaults to `false`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn upsert_trajectory(&self, rec: &TrajectoryRecord) -> Result<(), StoreError> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO trajectories (
                    trace_id, change_id, base_template_cas, harness_ref, blob_cas_ref,
                    attempts_summary_json, human_diff_cas_ref, training_opt_in, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(trace_id) DO UPDATE SET
                    blob_cas_ref = excluded.blob_cas_ref,
                    attempts_summary_json = excluded.attempts_summary_json,
                    human_diff_cas_ref = excluded.human_diff_cas_ref,
                    training_opt_in = excluded.training_opt_in",
                params![
                    rec.trace_id,
                    rec.change_id,
                    rec.base_template_cas,
                    rec.harness_ref,
                    rec.blob_cas_ref,
                    rec.attempts_summary_json,
                    rec.human_diff_cas_ref,
                    i64::from(rec.training_opt_in),
                    to_i64(rec.created_at_ms),
                ],
            )
            .map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// Fetches a [`TrajectoryRecord`] by `trace_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn get_trajectory(&self, trace_id: &str) -> Result<Option<TrajectoryRecord>, StoreError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT trace_id, change_id, base_template_cas, harness_ref, blob_cas_ref,
                        attempts_summary_json, human_diff_cas_ref, training_opt_in, created_at_ms
                 FROM trajectories WHERE trace_id = ?1",
                params![trace_id],
                row_to_trajectory,
            )
            .optional()
            .map_err(|e| map_sqlite(&e))
        })
    }

    /// Fetches the latest [`TrajectoryRecord`] for a `change_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn get_latest_trajectory_for_change(
        &self,
        change_id: &str,
    ) -> Result<Option<TrajectoryRecord>, StoreError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT trace_id, change_id, base_template_cas, harness_ref, blob_cas_ref,
                        attempts_summary_json, human_diff_cas_ref, training_opt_in, created_at_ms
                 FROM trajectories WHERE change_id = ?1
                 ORDER BY created_at_ms DESC LIMIT 1",
                params![change_id],
                row_to_trajectory,
            )
            .optional()
            .map_err(|e| map_sqlite(&e))
        })
    }

    /// Lists all persisted [`TrajectoryRecord`] rows, optionally filtered to
    /// `created_at_ms >= min_created_at_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn list_trajectories(
        &self,
        min_created_at_ms: Option<u64>,
    ) -> Result<Vec<TrajectoryRecord>, StoreError> {
        self.with_conn(|conn| {
            let mut out = Vec::new();
            if let Some(since_ms) = min_created_at_ms {
                let mut stmt = conn
                    .prepare(
                        "SELECT trace_id, change_id, base_template_cas, harness_ref, blob_cas_ref,
                                attempts_summary_json, human_diff_cas_ref, training_opt_in, created_at_ms
                         FROM trajectories WHERE created_at_ms >= ?1
                         ORDER BY created_at_ms ASC, trace_id ASC",
                    )
                    .map_err(|e| map_sqlite(&e))?;
                let rows = stmt
                    .query_map(params![to_i64(since_ms)], row_to_trajectory)
                    .map_err(|e| map_sqlite(&e))?;
                for row in rows {
                    out.push(row.map_err(|e| map_sqlite(&e))?);
                }
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT trace_id, change_id, base_template_cas, harness_ref, blob_cas_ref,
                                attempts_summary_json, human_diff_cas_ref, training_opt_in, created_at_ms
                         FROM trajectories ORDER BY created_at_ms ASC, trace_id ASC",
                    )
                    .map_err(|e| map_sqlite(&e))?;
                let rows = stmt
                    .query_map([], row_to_trajectory)
                    .map_err(|e| map_sqlite(&e))?;
                for row in rows {
                    out.push(row.map_err(|e| map_sqlite(&e))?);
                }
            }
            Ok(out)
        })
    }

    /// Upserts a repository's tenant ownership and fail-closed training opt-in policy.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn upsert_repo_policy(&self, policy: &RepoPolicy) -> Result<(), StoreError> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO repo_policies (repo_id, tenant_id, export_for_training, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(repo_id) DO UPDATE SET
                    tenant_id = excluded.tenant_id,
                    export_for_training = excluded.export_for_training,
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    policy.repo_id,
                    policy.tenant_id,
                    i64::from(policy.export_for_training),
                    to_i64(policy.updated_at_ms),
                ],
            )
            .map_err(|e| map_sqlite(&e))?;
            Ok(())
        })
    }

    /// Reads a repository's [`RepoPolicy`], returning `None` if never configured
    /// (callers must fail closed to `export_for_training = false`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn get_repo_policy(&self, repo_id: &str) -> Result<Option<RepoPolicy>, StoreError> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT repo_id, tenant_id, export_for_training, updated_at_ms
                 FROM repo_policies WHERE repo_id = ?1",
                params![repo_id],
                |r| {
                    let opt: i64 = r.get(2)?;
                    Ok(RepoPolicy {
                        repo_id: r.get(0)?,
                        tenant_id: r.get(1)?,
                        export_for_training: opt != 0,
                        updated_at_ms: to_u64(r.get(3)?),
                    })
                },
            )
            .optional()
            .map_err(|e| map_sqlite(&e))
        })
    }

    /// Lists all [`Attempt`] records belonging to `repo_id` (via `intents`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] on database failure.
    pub fn list_attempts_for_repo(&self, repo_id: &str) -> Result<Vec<Attempt>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT a.attempt_id, a.intent_id, a.parent_attempt_id, a.grant_id, a.harness_ref,
                            a.base_template_id, a.sandbox_id, a.head_commit_sha, a.checkpoint_id,
                            a.preview_url, a.verifier_exit_code, a.attestation_json, a.staged_effects_json,
                            a.projected_git_ref, a.status, a.created_at_ms
                     FROM attempts a
                     INNER JOIN intents i ON a.intent_id = i.intent_id
                     WHERE i.repo_id = ?1
                     ORDER BY a.created_at_ms ASC, a.attempt_id ASC",
                )
                .map_err(|e| map_sqlite(&e))?;
            let rows = stmt
                .query_map(params![repo_id], row_to_attempt)
                .map_err(|e| map_sqlite(&e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| map_sqlite(&e))?);
            }
            Ok(out)
        })
    }
}

fn row_to_mirror(row: &rusqlite::Row<'_>) -> rusqlite::Result<GitHubMirror> {
    let sync_raw: String = row.get(4)?;
    let sync_mode = MirrorSyncMode::parse(&sync_raw).unwrap_or(MirrorSyncMode::Bidirectional);
    Ok(GitHubMirror {
        repo_id: row.get(0)?,
        owner: row.get(1)?,
        repo: row.get(2)?,
        default_branch: row.get(3)?,
        sync_mode,
        current_main_sha: row.get(5)?,
        current_main_template_id: row.get(6)?,
        last_synced_at_ms: to_u64(row.get(7)?),
        created_at_ms: to_u64(row.get(8)?),
    })
}

fn row_to_attempt(row: &rusqlite::Row<'_>) -> rusqlite::Result<Attempt> {
    let att_raw: Option<String> = row.get(11)?;
    let attestation: Option<ExecutionAttestation> =
        att_raw.and_then(|s| serde_json::from_str(&s).ok());
    let effects_raw: String = row.get(12)?;
    let staged_effects: Vec<StagedEffect> = serde_json::from_str(&effects_raw).unwrap_or_default();
    let status_raw: String = row.get(14)?;
    let status = AttemptStatus::parse(&status_raw).unwrap_or(AttemptStatus::Pending);
    let exit_code: Option<i64> = row.get(10)?;
    Ok(Attempt {
        attempt_id: row.get(0)?,
        intent_id: row.get(1)?,
        parent_attempt_id: row.get(2)?,
        grant_id: row.get(3)?,
        harness_ref: row.get(4)?,
        base_template_id: row.get(5)?,
        sandbox_id: row.get(6)?,
        head_commit_sha: row.get(7)?,
        checkpoint_id: row.get(8)?,
        preview_url: row.get(9)?,
        verifier_exit_code: exit_code.and_then(|v| i32::try_from(v).ok()),
        attestation,
        staged_effects,
        projected_git_ref: row.get(13)?,
        status,
        created_at_ms: to_u64(row.get(15)?),
    })
}

fn row_to_change(row: &rusqlite::Row<'_>) -> rusqlite::Result<ChangeRecord> {
    let pr_raw: Option<i64> = row.get(4)?;
    let conflict_raw: String = row.get(7)?;
    let status_raw: String = row.get(8)?;
    let effects_raw: String = row.get(9)?;
    Ok(ChangeRecord {
        change_id: row.get(0)?,
        repo_id: row.get(1)?,
        parent_change_id: row.get(2)?,
        intent_id: row.get(3)?,
        pr_number: pr_raw.map(to_u64),
        head_commit_sha: row.get(5)?,
        base_commit_sha: row.get(6)?,
        conflict_state: ConflictState::parse(&conflict_raw).unwrap_or(ConflictState::Clean),
        status: ChangeStatus::parse(&status_raw).unwrap_or(ChangeStatus::Draft),
        staged_effects: serde_json::from_str(&effects_raw).unwrap_or_default(),
        updated_at_ms: to_u64(row.get(10)?),
    })
}

fn row_to_binding(row: &rusqlite::Row<'_>) -> rusqlite::Result<ChangeBinding> {
    let att_raw: Option<String> = row.get(10)?;
    let attestation: Option<ExecutionAttestation> =
        att_raw.and_then(|s| serde_json::from_str(&s).ok());
    Ok(ChangeBinding {
        change_id: row.get(0)?,
        commit_sha: row.get(1)?,
        base_template_id: row.get(2)?,
        sandbox_id: row.get(3)?,
        harness_ref: row.get(4)?,
        verified_checkpoint_id: row.get(5)?,
        preview_service_id: row.get(6)?,
        preview_revision_id: row.get(7)?,
        preview_url: row.get(8)?,
        attestation_sig: row.get(9)?,
        attestation,
        updated_at_ms: to_u64(row.get(11)?),
    })
}

fn row_to_trajectory(row: &rusqlite::Row<'_>) -> rusqlite::Result<TrajectoryRecord> {
    let opt_in: i64 = row.get(7)?;
    Ok(TrajectoryRecord {
        trace_id: row.get(0)?,
        change_id: row.get(1)?,
        base_template_cas: row.get(2)?,
        harness_ref: row.get(3)?,
        blob_cas_ref: row.get(4)?,
        attempts_summary_json: row.get(5)?,
        human_diff_cas_ref: row.get(6)?,
        training_opt_in: opt_in != 0,
        created_at_ms: to_u64(row.get(8)?),
    })
}

fn row_to_grant(row: &rusqlite::Row<'_>) -> rusqlite::Result<Grant> {
    let principal_raw: String = row.get(1)?;
    let ceiling_raw: String = row.get(2)?;
    let caps_raw: String = row.get(3)?;
    let principal: Principal = serde_json::from_str(&principal_raw).unwrap_or(Principal::Human {
        subject: "unknown".to_owned(),
        tenant: "default".to_owned(),
    });
    let ceiling = match ceiling_raw.as_str() {
        "read" => CapabilityLevel::Read,
        "stage_write" => CapabilityLevel::StageWrite,
        "direct_write" => CapabilityLevel::DirectWrite,
        _ => CapabilityLevel::Deny,
    };
    let capabilities = serde_json::from_str(&caps_raw).unwrap_or_default();
    Ok(Grant {
        grant_id: row.get(0)?,
        principal,
        ceiling,
        capabilities,
        issued_at_ms: to_u64(row.get(4)?),
        ttl_ms: to_u64(row.get(5)?),
    })
}

fn row_to_intent(row: &rusqlite::Row<'_>) -> rusqlite::Result<Intent> {
    let verifiers_raw: String = row.get(6)?;
    let budget: i64 = row.get(9)?;
    Ok(Intent {
        intent_id: row.get(0)?,
        repo_id: row.get(1)?,
        parent_intent_id: row.get(2)?,
        external_ref: row.get(3)?,
        title: row.get(4)?,
        description: row.get(5)?,
        verifiers: serde_json::from_str(&verifiers_raw).unwrap_or_default(),
        repro_checkpoint_id: row.get(7)?,
        owner: row.get(8)?,
        budget_max_attempts: u32::try_from(budget).unwrap_or(1),
        created_at_ms: to_u64(row.get(10)?),
    })
}

fn row_to_verification(row: &rusqlite::Row<'_>) -> rusqlite::Result<VerificationVerdict> {
    let exit_code: i64 = row.get(6)?;
    let passed: i64 = row.get(7)?;
    let key_ok: i64 = row.get(8)?;
    let att_raw: Option<String> = row.get(9)?;
    Ok(VerificationVerdict {
        verdict_id: row.get(0)?,
        change_id: row.get(1)?,
        verifier_agent: row.get(2)?,
        source_checkpoint_id: row.get(3)?,
        source_git_ref: row.get(4)?,
        verify_cmd: row.get(5)?,
        exit_code: i32::try_from(exit_code).unwrap_or(1),
        passed: passed != 0,
        attestation_key_verified: key_ok != 0,
        attestation: att_raw.and_then(|s| serde_json::from_str(&s).ok()),
        output_summary: row.get(10)?,
        created_at_ms: to_u64(row.get(11)?),
    })
}

fn row_to_review(row: &rusqlite::Row<'_>) -> rusqlite::Result<ChangeReview> {
    let dec_raw: String = row.get(3)?;
    Ok(ChangeReview {
        review_id: row.get(0)?,
        change_id: row.get(1)?,
        reviewer: row.get(2)?,
        decision: ReviewDecision::parse(&dec_raw).unwrap_or(ReviewDecision::Comment),
        comment: row.get(4)?,
        takeover_acp_diff: row.get(5)?,
        grant_id: row.get(6)?,
        created_at_ms: to_u64(row.get(7)?),
    })
}

fn row_to_decision(row: &rusqlite::Row<'_>) -> rusqlite::Result<DecisionRecord> {
    let opts_raw: String = row.get(6)?;
    let status_raw: String = row.get(8)?;
    let resolved_at: Option<i64> = row.get(13)?;
    Ok(DecisionRecord {
        decision_id: row.get(0)?,
        repo_id: row.get(1)?,
        change_id: row.get(2)?,
        intent_id: row.get(3)?,
        guard_id: row.get(4)?,
        reason: row.get(5)?,
        options: serde_json::from_str(&opts_raw).unwrap_or_default(),
        repro_checkpoint_id: row.get(7)?,
        status: DecisionStatus::parse(&status_raw).unwrap_or(DecisionStatus::Open),
        selected_option: row.get(9)?,
        resolved_by: row.get(10)?,
        resolution_note: row.get(11)?,
        created_at_ms: to_u64(row.get(12)?),
        resolved_at_ms: resolved_at.map(to_u64),
    })
}
