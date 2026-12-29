//! High-performance lock-free embedded SQLite control-plane store.
//!
//! Combines a single-file normalized SQLite database (`WAL` journal mode,
//! 256 MiB memory-mapped I/O, 64 MiB page cache, pre-prepared statements, and
//! an 8-table relational schema matching cloud [`crate::NormalizedPostgresStore`])
//! with the lock-free `papaya` in-memory index and a dedicated single-writer
//! group-commit thread.
//!
//! Concurrency architecture (zero `Mutex`, `RwLock`, or `Condvar`):
//! - Point lookups and indexed queries (`get_sandbox`, `get_operation`,
//!   `autopause_due`, `pending_node_commands`, `pending_node_execs`,
//!   `audit_events`) are served wait-free directly from `papaya` memory tables.
//! - Per-sandbox state transitions use lock-free compare-and-swap via
//!   `papaya::HashMap::compute` and serialize compact row payloads on the
//!   calling thread before submitting typed delta operations over an unbounded
//!   MPSC channel.
//! - One dedicated writer thread coalesces up to 256 pending commits into a
//!   single `BEGIN IMMEDIATE ... COMMIT` SQLite WAL transaction using
//!   pre-prepared statements, completely eliminating `SQLITE_BUSY` contention
//!   while amortizing `fsync` across concurrent threads.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread::{self, JoinHandle, Thread};

use mabox_core::fsm::persistence::{
    CommitWaiterEffect, CommitWaiterEvent, CommitWaiterFsm, CommitWaiterPhase,
};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::Value;
use tokio::sync::mpsc::{self, UnboundedSender};
use tokio::sync::oneshot;

use crate::autoscaler::PersistedAutoscalerState;
use crate::lsm_store::{LsmDurability, LsmMeta, LsmStore, Ordered};
use crate::{
    ApiKeyRecord, AuditEvent, CheckpointDeleteEvent, CheckpointRecord, ControlError, ControlState,
    ControlStore, CreateRequest, CreateTemplateBuildInput, DefragConfig, DefragExecutionReport,
    DesiredState, ExecOperationRef, ExecRecord, ExecRequest, IdempotencyKey,
    NodeCheckpointDeleteDispatch, NodeCommand, NodeCommandKind, NodeEvent, NodeExecResult,
    NodeHeartbeatMetrics, NodeId, NodeRestartReconcileReport, NodeTemplateBuildDispatch,
    OperationKind, OperationListFilter, OperationListPage, OperationRef, PersistedExecRequest,
    PersistedExecResult, PersistedIdempotency, PersistedNode, PersistedOperation, PersistedSandbox,
    PruneStats, RebalanceConfig, RebalanceExecutionReport, STATE_VERSION, SandboxKey,
    SandboxListFilter, SandboxListPage, SandboxPolicy, SandboxRecord, SandboxStateWire,
    SchedulerStrategy, StoreError, TemplateBuildEvent, TemplateBuildRecord, TemplateRecord,
};

const MAX_GROUP_COMMIT_BATCH: usize = 256;

pub(crate) const SQLITE_SCHEMA_DDL: &str = "
CREATE TABLE IF NOT EXISTS mabox_control_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL,
    store_revision INTEGER NOT NULL,
    next_sequence INTEGER NOT NULL,
    order_seq INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mabox_sandboxes (
    tenant TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    order_seq INTEGER NOT NULL,
    desired TEXT NOT NULL,
    observed TEXT NOT NULL,
    assigned_node TEXT,
    revision INTEGER NOT NULL,
    fence_token INTEGER NOT NULL,
    runtime_generation INTEGER NOT NULL,
    last_activity_unix_ms INTEGER NOT NULL,
    autopause_enabled INTEGER NOT NULL,
    autopause_due_at_unix_ms INTEGER,
    lease_hard_deadline_unix_ms INTEGER,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (tenant, sandbox)
);
CREATE INDEX IF NOT EXISTS idx_mabox_sandboxes_node
    ON mabox_sandboxes (assigned_node)
    WHERE assigned_node IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_mabox_sandboxes_autopause_due
    ON mabox_sandboxes (autopause_due_at_unix_ms)
    WHERE autopause_due_at_unix_ms IS NOT NULL;

CREATE TABLE IF NOT EXISTS mabox_operations (
    id TEXT PRIMARY KEY,
    order_seq INTEGER NOT NULL,
    tenant TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    kind TEXT NOT NULL,
    phase TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mabox_operations_running
    ON mabox_operations (tenant, sandbox)
    WHERE phase = 'running';

CREATE TABLE IF NOT EXISTS mabox_idempotency_keys (
    tenant TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    order_seq INTEGER NOT NULL,
    operation_id TEXT NOT NULL,
    PRIMARY KEY (tenant, idempotency_key)
);

CREATE TABLE IF NOT EXISTS mabox_nodes (
    id TEXT PRIMARY KEY,
    order_seq INTEGER NOT NULL,
    last_heartbeat_unix_ms INTEGER NOT NULL,
    capacity_cpu INTEGER NOT NULL,
    capacity_memory_mib INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mabox_exec_requests (
    operation_id TEXT PRIMARY KEY,
    order_seq INTEGER NOT NULL,
    tenant TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mabox_exec_results (
    operation_id TEXT PRIMARY KEY,
    order_seq INTEGER NOT NULL,
    request_id INTEGER NOT NULL,
    exit_code INTEGER,
    stdout BLOB NOT NULL,
    stderr BLOB NOT NULL,
    error TEXT
);

CREATE TABLE IF NOT EXISTS mabox_audit_events (
    order_seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL,
    at_unix_ms INTEGER NOT NULL,
    tenant TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    operation_id TEXT,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mabox_autoscaler_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mabox_templates (
    tenant TEXT NOT NULL,
    template_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (tenant, template_id)
);

CREATE TABLE IF NOT EXISTS mabox_checkpoints (
    tenant TEXT NOT NULL,
    sandbox TEXT NOT NULL,
    checkpoint_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (tenant, sandbox, checkpoint_id)
);

CREATE TABLE IF NOT EXISTS mabox_api_keys (
    key_id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
";

/// Durability level applied to SQLite WAL commits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SqliteDurability {
    /// `PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;` — WAL appends
    /// are OS page-cache buffered (survives process crashes with maximum
    /// throughput) and checkpointed cleanly on `flush()` / drop.
    #[default]
    Buffered,
    /// `PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;` with lock-free
    /// group commit coalescing up to 256 concurrent writers per `fsync`.
    SyncData,
    /// `PRAGMA journal_mode = WAL; PRAGMA synchronous = EXTRA;` with lock-free
    /// group commit.
    SyncAll,
}

impl SqliteDurability {
    /// Parses `MABOX_SQLITE_DURABILITY` (`buffered`, `sync-data`, `sync-all`).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string when the value is unrecognized.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(Self::Buffered);
        };
        if value.eq_ignore_ascii_case("buffered")
            || value.eq_ignore_ascii_case("buffer")
            || value.eq_ignore_ascii_case("normal")
        {
            Ok(Self::Buffered)
        } else if value.eq_ignore_ascii_case("sync-data")
            || value.eq_ignore_ascii_case("sync_data")
            || value.eq_ignore_ascii_case("full")
        {
            Ok(Self::SyncData)
        } else if value.eq_ignore_ascii_case("sync-all")
            || value.eq_ignore_ascii_case("sync_all")
            || value.eq_ignore_ascii_case("extra")
        {
            Ok(Self::SyncAll)
        } else {
            Err(format!(
                "unsupported MABOX_SQLITE_DURABILITY={value}; use buffered, sync-data, or sync-all"
            ))
        }
    }

    pub(crate) const fn to_lsm_durability(self) -> LsmDurability {
        match self {
            Self::Buffered => LsmDurability::Buffered,
            Self::SyncData => LsmDurability::SyncData,
            Self::SyncAll => LsmDurability::SyncAll,
        }
    }

    const fn from_lsm_durability(durability: LsmDurability) -> Self {
        match durability {
            LsmDurability::Buffered => Self::Buffered,
            LsmDurability::SyncData => Self::SyncData,
            LsmDurability::SyncAll => Self::SyncAll,
        }
    }

    const fn synchronous_pragma(self) -> &'static str {
        match self {
            Self::Buffered => "NORMAL",
            Self::SyncData => "FULL",
            Self::SyncAll => "EXTRA",
        }
    }
}

pub(crate) enum SqliteOp {
    PutMeta(LsmMeta),
    PutSandbox {
        tenant: String,
        sandbox: String,
        order: u64,
        desired: &'static str,
        observed: &'static str,
        assigned_node: Option<String>,
        revision: u64,
        fence_token: u64,
        runtime_generation: u64,
        last_activity_unix_ms: u64,
        autopause_enabled: bool,
        autopause_due_at_unix_ms: Option<u64>,
        lease_hard_deadline_unix_ms: Option<u64>,
        payload_json: String,
    },
    DeleteSandbox {
        tenant: String,
        sandbox: String,
    },
    PutOperation {
        id: String,
        order: u64,
        tenant: String,
        sandbox: String,
        kind: &'static str,
        phase: &'static str,
        payload_json: String,
    },
    DeleteOperation {
        id: String,
    },
    PutIdempotency {
        tenant: String,
        key: String,
        order: u64,
        operation_id: String,
    },
    DeleteIdempotency {
        tenant: String,
        key: String,
    },
    PutNode {
        id: String,
        order: u64,
        last_heartbeat_unix_ms: u64,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        payload_json: String,
    },
    DeleteNode {
        id: String,
    },
    PutExecRequest {
        operation_id: String,
        order: u64,
        tenant: String,
        sandbox: String,
        payload_json: String,
    },
    DeleteExecRequest {
        operation_id: String,
    },
    PutExecResult {
        operation_id: String,
        order: u64,
        request_id: u64,
        exit_code: Option<i32>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        error: Option<String>,
        attestation_json: Option<String>,
    },
    DeleteExecResult {
        operation_id: String,
    },
    PutAuditEvent {
        order: u64,
        event_id: String,
        at_unix_ms: u64,
        tenant: String,
        sandbox: String,
        action: String,
        actor: String,
        operation_id: Option<String>,
        payload_json: String,
    },
    DeleteAuditEvent {
        order: u64,
    },
    PutAutoscalerState {
        payload_json: String,
    },
    PutTemplate {
        tenant: String,
        template_id: String,
        payload_json: String,
    },
    DeleteTemplate {
        tenant: String,
        template_id: String,
    },
    PutCheckpoint {
        tenant: String,
        sandbox: String,
        checkpoint_id: String,
        payload_json: String,
    },
    DeleteCheckpoint {
        tenant: String,
        sandbox: String,
        checkpoint_id: String,
    },
    PutApiKey {
        key_id: String,
        tenant: String,
        payload_json: String,
    },
    DeleteApiKey {
        key_id: String,
    },
    PutRelease {
        release_id: String,
        created_unix_ms: u64,
        payload_json: String,
    },
    DeleteRelease {
        release_id: String,
    },
    PutRollout {
        rollout_id: String,
        pool: String,
        status: String,
        updated_unix_ms: u64,
        payload_json: String,
    },
    DeleteRollout {
        rollout_id: String,
    },
    PutExchange {
        tenant: String,
        exchange_id: String,
        pool: String,
        updated_unix_ms: u64,
        payload_json: String,
    },
    DeleteExchange {
        tenant: String,
        exchange_id: String,
    },
    PutPrivateNetwork {
        tenant: String,
        network_id: String,
        environment: Option<String>,
        updated_unix_ms: u64,
        payload_json: String,
    },
    DeletePrivateNetwork {
        tenant: String,
        network_id: String,
    },
    PutVolume {
        tenant: String,
        volume_id: String,
        driver: String,
        status: String,
        epoch: u64,
        updated_unix_ms: u64,
        payload_json: String,
    },
    DeleteVolume {
        tenant: String,
        volume_id: String,
    },
}

struct CommitWaiter {
    state: AtomicU8,
    thread: Thread,
}

impl CommitWaiter {
    fn new() -> Self {
        Self {
            state: AtomicU8::new(CommitWaiterPhase::Pending.as_u8()),
            thread: thread::current(),
        }
    }

    fn wait(&self) -> CommitWaiterPhase {
        loop {
            let phase = CommitWaiterPhase::from_u8(self.state.load(Ordering::Acquire));
            if phase.is_settled() {
                return phase;
            }
            thread::park();
        }
    }

    fn settle(&self, event: CommitWaiterEvent) {
        let mut raw = self.state.load(Ordering::Acquire);
        loop {
            let current = CommitWaiterPhase::from_u8(raw);
            let (next, effect) = CommitWaiterFsm::transition(current, event);
            let Some(CommitWaiterEffect::PublishAndUnpark(target)) = effect else {
                return;
            };
            debug_assert_eq!(next, target);
            match self.state.compare_exchange_weak(
                raw,
                target.as_u8(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.thread.unpark();
                    return;
                }
                Err(observed) => raw = observed,
            }
        }
    }
}

enum CommitResponder {
    Sync(Arc<CommitWaiter>),
    Async(oneshot::Sender<bool>),
}

impl CommitResponder {
    fn settle(self, event: CommitWaiterEvent) {
        match self {
            Self::Sync(waiter) => waiter.settle(event),
            Self::Async(tx) => {
                let _ = tx.send(event == CommitWaiterEvent::CompleteOk);
            }
        }
    }
}

enum WriterCommand {
    Commit {
        ops: Vec<SqliteOp>,
        responder: CommitResponder,
    },
    Flush {
        meta: LsmMeta,
        responder: CommitResponder,
    },
    Shutdown {
        meta: LsmMeta,
    },
}

pub(crate) struct LoadedSqliteState {
    pub meta: LsmMeta,
    pub sandboxes: Vec<Ordered<PersistedSandbox>>,
    pub operations: Vec<Ordered<PersistedOperation>>,
    pub idempotency: Vec<Ordered<PersistedIdempotency>>,
    pub nodes: Vec<Ordered<PersistedNode>>,
    pub exec_requests: Vec<Ordered<PersistedExecRequest>>,
    pub exec_results: Vec<Ordered<PersistedExecResult>>,
    pub audit_events: Vec<(u64, AuditEvent)>,
    pub autoscaler: Option<PersistedAutoscalerState>,
    pub templates: Vec<TemplateRecord>,
    pub checkpoints: Vec<CheckpointRecord>,
    pub api_keys: Vec<ApiKeyRecord>,
    pub releases: Vec<crate::ReleaseManifest>,
    pub rollouts: Vec<crate::RolloutRecord>,
    pub exchanges: Vec<crate::ExchangeRecord>,
    pub private_networks: Vec<crate::PrivateNetworkRecord>,
    pub volumes: Vec<crate::VolumeRecord>,
}

pub(crate) struct SqliteDriver {
    writer_tx: Option<UnboundedSender<WriterCommand>>,
    writer_thread: Option<JoinHandle<()>>,
}

impl SqliteDriver {
    pub(crate) fn open(
        path: &Path,
        durability: SqliteDurability,
    ) -> Result<(Self, LoadedSqliteState), StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|error| {
                StoreError::Backend(format!(
                    "failed to create sqlite parent directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
        let conn = open_configured_connection(path, durability)?;
        let loaded = load_initial_state(&conn)?;

        let (tx, mut rx) = mpsc::unbounded_channel::<WriterCommand>();
        let writer_handle = thread::Builder::new()
            .name("mabox-sqlite-writer".into())
            .spawn(move || {
                run_writer_loop(&conn, &mut rx);
            })
            .map_err(|error| {
                StoreError::Backend(format!("failed to spawn sqlite writer thread: {error}"))
            })?;

        Ok((
            Self {
                writer_tx: Some(tx),
                writer_thread: Some(writer_handle),
            },
            loaded,
        ))
    }

    pub(crate) fn commit_ops(&self, ops: Vec<SqliteOp>) -> Result<(), StoreError> {
        if ops.is_empty() {
            return Ok(());
        }
        let Some(tx) = self.writer_tx.as_ref() else {
            return Err(StoreError::Backend(
                "sqlite writer thread is already shut down".into(),
            ));
        };
        let waiter = Arc::new(CommitWaiter::new());
        tx.send(WriterCommand::Commit {
            ops,
            responder: CommitResponder::Sync(Arc::clone(&waiter)),
        })
        .map_err(|_| StoreError::Backend("sqlite writer channel closed".into()))?;
        if waiter.wait() == CommitWaiterPhase::Succeeded {
            Ok(())
        } else {
            Err(StoreError::Backend(
                "sqlite group-commit transaction failed".into(),
            ))
        }
    }

    /// Asynchronously submits `ops` to the SQLite group-commit writer thread
    /// and awaits completion via `tokio::sync::oneshot` without parking any OS
    /// or Tokio worker thread (Issue #149 Wave 1).
    #[allow(dead_code)]
    pub(crate) async fn commit_ops_async(&self, ops: Vec<SqliteOp>) -> Result<(), StoreError> {
        if ops.is_empty() {
            return Ok(());
        }
        let Some(tx) = self.writer_tx.as_ref() else {
            return Err(StoreError::Backend(
                "sqlite writer thread is already shut down".into(),
            ));
        };
        let (done_tx, done_rx) = oneshot::channel();
        tx.send(WriterCommand::Commit {
            ops,
            responder: CommitResponder::Async(done_tx),
        })
        .map_err(|_| StoreError::Backend("sqlite writer channel closed".into()))?;
        match done_rx.await {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(StoreError::Backend(
                "sqlite group-commit transaction failed".into(),
            )),
        }
    }

    pub(crate) fn flush_meta(&self, meta: LsmMeta) -> Result<(), StoreError> {
        let Some(tx) = self.writer_tx.as_ref() else {
            return Ok(());
        };
        let waiter = Arc::new(CommitWaiter::new());
        tx.send(WriterCommand::Flush {
            meta,
            responder: CommitResponder::Sync(Arc::clone(&waiter)),
        })
        .map_err(|_| StoreError::Backend("sqlite writer channel closed".into()))?;
        if waiter.wait() == CommitWaiterPhase::Succeeded {
            Ok(())
        } else {
            Err(StoreError::Backend(
                "sqlite metadata flush and WAL checkpoint failed".into(),
            ))
        }
    }

    /// Asynchronously flushes metadata and runs `PRAGMA wal_checkpoint(TRUNCATE)`
    /// via `tokio::sync::oneshot` without parking any Tokio worker thread.
    #[allow(dead_code)]
    pub(crate) async fn flush_meta_async(&self, meta: LsmMeta) -> Result<(), StoreError> {
        let Some(tx) = self.writer_tx.as_ref() else {
            return Ok(());
        };
        let (done_tx, done_rx) = oneshot::channel();
        tx.send(WriterCommand::Flush {
            meta,
            responder: CommitResponder::Async(done_tx),
        })
        .map_err(|_| StoreError::Backend("sqlite writer channel closed".into()))?;
        match done_rx.await {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(StoreError::Backend(
                "sqlite metadata flush and WAL checkpoint failed".into(),
            )),
        }
    }

    pub(crate) fn shutdown(&mut self, meta: LsmMeta) {
        if let Some(tx) = self.writer_tx.take() {
            let _ = tx.send(WriterCommand::Shutdown { meta });
        }
        if let Some(handle) = self.writer_thread.take() {
            let _ = handle.join();
        }
    }
}

#[allow(clippy::needless_pass_by_value)]
fn sqlite_err(error: rusqlite::Error) -> StoreError {
    StoreError::Backend(format!("sqlite store error: {error}"))
}

fn u64_to_sql(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn sql_to_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn open_configured_connection(
    path: &Path,
    durability: SqliteDurability,
) -> Result<Connection, StoreError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags).map_err(sqlite_err)?;
    let pragmas = format!(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = {};
         PRAGMA temp_store = MEMORY;
         PRAGMA mmap_size = 268435456;
         PRAGMA cache_size = -65536;
         PRAGMA busy_timeout = 5000;
         PRAGMA wal_autocheckpoint = 4000;
         PRAGMA foreign_keys = OFF;",
        durability.synchronous_pragma()
    );
    conn.execute_batch(&pragmas).map_err(sqlite_err)?;
    let release_id = std::env::var("MABOX_RELEASE_ID")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
    crate::migrations::apply_sqlite_migrations(
        &conn,
        crate::normalized_postgres::SCHEMA_SQL,
        SQLITE_SCHEMA_DDL,
        &release_id,
    )?;
    Ok(conn)
}

#[allow(clippy::too_many_lines)]
fn load_initial_state(conn: &Connection) -> Result<LoadedSqliteState, StoreError> {
    let meta = {
        let mut stmt = conn
            .prepare(
                "SELECT version, store_revision, next_sequence, order_seq
                 FROM mabox_control_meta
                 WHERE id = 1",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        if let Some(row) = rows.next().map_err(sqlite_err)? {
            let version_raw: i64 = row.get(0).map_err(sqlite_err)?;
            let version = u32::try_from(version_raw).unwrap_or(STATE_VERSION);
            LsmMeta {
                version: if version == 0 { STATE_VERSION } else { version },
                store_revision: sql_to_u64(row.get(1).map_err(sqlite_err)?),
                next_sequence: sql_to_u64(row.get(2).map_err(sqlite_err)?),
                order_seq: sql_to_u64(row.get(3).map_err(sqlite_err)?),
            }
        } else {
            LsmMeta {
                version: STATE_VERSION,
                store_revision: 0,
                next_sequence: 0,
                order_seq: 0,
            }
        }
    };

    let sandboxes = {
        let mut stmt = conn
            .prepare("SELECT order_seq, payload_json FROM mabox_sandboxes ORDER BY order_seq ASC")
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let order = sql_to_u64(row.get(0).map_err(sqlite_err)?);
            let payload: String = row.get(1).map_err(sqlite_err)?;
            let item: PersistedSandbox =
                serde_json::from_str(&payload).map_err(StoreError::Serialization)?;
            items.push(Ordered { order, item });
        }
        items
    };

    let operations = {
        let mut stmt = conn
            .prepare("SELECT order_seq, payload_json FROM mabox_operations ORDER BY order_seq ASC")
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let order = sql_to_u64(row.get(0).map_err(sqlite_err)?);
            let payload: String = row.get(1).map_err(sqlite_err)?;
            let item: PersistedOperation =
                serde_json::from_str(&payload).map_err(StoreError::Serialization)?;
            items.push(Ordered { order, item });
        }
        items
    };

    let idempotency = {
        let mut stmt = conn
            .prepare(
                "SELECT order_seq, tenant, idempotency_key, operation_id
                 FROM mabox_idempotency_keys
                 ORDER BY order_seq ASC",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let order = sql_to_u64(row.get(0).map_err(sqlite_err)?);
            items.push(Ordered {
                order,
                item: PersistedIdempotency {
                    tenant: row.get(1).map_err(sqlite_err)?,
                    key: row.get(2).map_err(sqlite_err)?,
                    operation_id: row.get(3).map_err(sqlite_err)?,
                },
            });
        }
        items
    };

    let nodes = {
        let mut stmt = conn
            .prepare("SELECT order_seq, payload_json FROM mabox_nodes ORDER BY order_seq ASC")
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let order = sql_to_u64(row.get(0).map_err(sqlite_err)?);
            let payload: String = row.get(1).map_err(sqlite_err)?;
            let item: PersistedNode =
                serde_json::from_str(&payload).map_err(StoreError::Serialization)?;
            items.push(Ordered { order, item });
        }
        items
    };

    let exec_requests = {
        let mut stmt = conn
            .prepare(
                "SELECT order_seq, payload_json FROM mabox_exec_requests ORDER BY order_seq ASC",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let order = sql_to_u64(row.get(0).map_err(sqlite_err)?);
            let payload: String = row.get(1).map_err(sqlite_err)?;
            let item: PersistedExecRequest =
                serde_json::from_str(&payload).map_err(StoreError::Serialization)?;
            items.push(Ordered { order, item });
        }
        items
    };

    let exec_results = {
        let mut stmt = conn
            .prepare(
                "SELECT order_seq, operation_id, request_id, exit_code, stdout, stderr, error, attestation_json
                 FROM mabox_exec_results
                 ORDER BY order_seq ASC",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let order = sql_to_u64(row.get(0).map_err(sqlite_err)?);
            let attestation_raw: Option<String> = row.get(7).map_err(sqlite_err)?;
            let attestation = match attestation_raw {
                Some(raw) if !raw.is_empty() => {
                    Some(serde_json::from_str(&raw).map_err(StoreError::Serialization)?)
                }
                _ => None,
            };
            items.push(Ordered {
                order,
                item: PersistedExecResult {
                    operation_id: row.get(1).map_err(sqlite_err)?,
                    request_id: sql_to_u64(row.get(2).map_err(sqlite_err)?),
                    exit_code: row.get(3).map_err(sqlite_err)?,
                    stdout: row.get(4).map_err(sqlite_err)?,
                    stderr: row.get(5).map_err(sqlite_err)?,
                    error: row.get(6).map_err(sqlite_err)?,
                    attestation,
                },
            });
        }
        items
    };

    let audit_events = {
        let mut stmt = conn
            .prepare(
                "SELECT order_seq, payload_json FROM mabox_audit_events ORDER BY order_seq ASC",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let order = sql_to_u64(row.get(0).map_err(sqlite_err)?);
            let payload: String = row.get(1).map_err(sqlite_err)?;
            let event: AuditEvent =
                serde_json::from_str(&payload).map_err(StoreError::Serialization)?;
            items.push((order, event));
        }
        items
    };

    let autoscaler = {
        let mut stmt = conn
            .prepare("SELECT payload_json FROM mabox_autoscaler_state WHERE id = 1")
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        if let Some(row) = rows.next().map_err(sqlite_err)? {
            let payload: String = row.get(0).map_err(sqlite_err)?;
            Some(serde_json::from_str(&payload).map_err(StoreError::Serialization)?)
        } else {
            None
        }
    };

    let templates = {
        let mut stmt = conn
            .prepare(
                "SELECT payload_json FROM mabox_templates ORDER BY tenant ASC, template_id ASC",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let payload: String = row.get(0).map_err(sqlite_err)?;
            let record: TemplateRecord =
                serde_json::from_str(&payload).map_err(StoreError::Serialization)?;
            items.push(record);
        }
        items
    };

    let checkpoints = {
        let mut stmt = conn
            .prepare(
                "SELECT payload_json FROM mabox_checkpoints ORDER BY tenant ASC, sandbox ASC, checkpoint_id ASC",
            )
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let payload: String = row.get(0).map_err(sqlite_err)?;
            let record: CheckpointRecord =
                serde_json::from_str(&payload).map_err(StoreError::Serialization)?;
            items.push(record);
        }
        items
    };

    let api_keys = {
        let mut stmt = conn
            .prepare("SELECT payload_json FROM mabox_api_keys ORDER BY key_id ASC")
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let payload: String = row.get(0).map_err(sqlite_err)?;
            let record: ApiKeyRecord =
                serde_json::from_str(&payload).map_err(StoreError::Serialization)?;
            items.push(record);
        }
        items
    };

    let releases = {
        let mut stmt = conn
            .prepare("SELECT payload_json FROM mabox_releases ORDER BY created_unix_ms DESC, release_id ASC")
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let payload: String = row.get(0).map_err(sqlite_err)?;
            let record: crate::ReleaseManifest =
                serde_json::from_str(&payload).map_err(StoreError::Serialization)?;
            items.push(record);
        }
        items
    };

    let rollouts = {
        let mut stmt = conn
            .prepare("SELECT payload_json FROM mabox_rollouts ORDER BY updated_unix_ms DESC, rollout_id ASC")
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let payload: String = row.get(0).map_err(sqlite_err)?;
            let record: crate::RolloutRecord =
                serde_json::from_str(&payload).map_err(StoreError::Serialization)?;
            items.push(record);
        }
        items
    };

    let exchanges = {
        let mut stmt = conn
            .prepare("SELECT payload_json FROM mabox_exchanges ORDER BY updated_unix_ms DESC, exchange_id ASC")
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let payload: String = row.get(0).map_err(sqlite_err)?;
            let record: crate::ExchangeRecord =
                serde_json::from_str(&payload).map_err(StoreError::Serialization)?;
            items.push(record);
        }
        items
    };

    let private_networks = {
        let mut stmt = conn
            .prepare("SELECT payload_json FROM mabox_private_networks ORDER BY updated_unix_ms DESC, network_id ASC")
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let payload: String = row.get(0).map_err(sqlite_err)?;
            let record: crate::PrivateNetworkRecord =
                serde_json::from_str(&payload).map_err(StoreError::Serialization)?;
            items.push(record);
        }
        items
    };

    let volumes = {
        let mut stmt = conn
            .prepare("SELECT payload_json FROM mabox_volumes ORDER BY updated_unix_ms DESC, volume_id ASC")
            .map_err(sqlite_err)?;
        let mut rows = stmt.query([]).map_err(sqlite_err)?;
        let mut items = Vec::new();
        while let Some(row) = rows.next().map_err(sqlite_err)? {
            let payload: String = row.get(0).map_err(sqlite_err)?;
            let record: crate::VolumeRecord =
                serde_json::from_str(&payload).map_err(StoreError::Serialization)?;
            items.push(record);
        }
        items
    };

    Ok(LoadedSqliteState {
        meta,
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
        exchanges,
        private_networks,
        volumes,
    })
}

struct PreparedStatements<'conn> {
    put_meta: rusqlite::Statement<'conn>,
    put_sandbox: rusqlite::Statement<'conn>,
    del_sandbox: rusqlite::Statement<'conn>,
    put_operation: rusqlite::Statement<'conn>,
    del_operation: rusqlite::Statement<'conn>,
    put_idempotency: rusqlite::Statement<'conn>,
    del_idempotency: rusqlite::Statement<'conn>,
    put_node: rusqlite::Statement<'conn>,
    del_node: rusqlite::Statement<'conn>,
    put_exec_request: rusqlite::Statement<'conn>,
    del_exec_request: rusqlite::Statement<'conn>,
    put_exec_result: rusqlite::Statement<'conn>,
    del_exec_result: rusqlite::Statement<'conn>,
    put_audit_event: rusqlite::Statement<'conn>,
    del_audit_event: rusqlite::Statement<'conn>,
    put_autoscaler_state: rusqlite::Statement<'conn>,
    put_template: rusqlite::Statement<'conn>,
    del_template: rusqlite::Statement<'conn>,
    put_checkpoint: rusqlite::Statement<'conn>,
    del_checkpoint: rusqlite::Statement<'conn>,
    put_api_key: rusqlite::Statement<'conn>,
    del_api_key: rusqlite::Statement<'conn>,
    put_release: rusqlite::Statement<'conn>,
    del_release: rusqlite::Statement<'conn>,
    put_rollout: rusqlite::Statement<'conn>,
    del_rollout: rusqlite::Statement<'conn>,
    put_exchange: rusqlite::Statement<'conn>,
    del_exchange: rusqlite::Statement<'conn>,
    put_private_network: rusqlite::Statement<'conn>,
    del_private_network: rusqlite::Statement<'conn>,
    put_volume: rusqlite::Statement<'conn>,
    del_volume: rusqlite::Statement<'conn>,
}

impl<'conn> PreparedStatements<'conn> {
    #[allow(clippy::too_many_lines)]
    fn prepare(conn: &'conn Connection) -> rusqlite::Result<Self> {
        Ok(Self {
            put_meta: conn.prepare(
                "INSERT INTO mabox_control_meta (id, version, store_revision, next_sequence, order_seq)
                 VALUES (1, ?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                   version = excluded.version,
                   store_revision = excluded.store_revision,
                   next_sequence = excluded.next_sequence,
                   order_seq = excluded.order_seq",
            )?,
            put_sandbox: conn.prepare(
                "INSERT INTO mabox_sandboxes (
                   tenant, sandbox, order_seq, desired, observed, assigned_node,
                   revision, fence_token, runtime_generation, last_activity_unix_ms,
                   autopause_enabled, autopause_due_at_unix_ms, lease_hard_deadline_unix_ms,
                   payload_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                 ON CONFLICT(tenant, sandbox) DO UPDATE SET
                   order_seq = excluded.order_seq,
                   desired = excluded.desired,
                   observed = excluded.observed,
                   assigned_node = excluded.assigned_node,
                   revision = excluded.revision,
                   fence_token = excluded.fence_token,
                   runtime_generation = excluded.runtime_generation,
                   last_activity_unix_ms = excluded.last_activity_unix_ms,
                   autopause_enabled = excluded.autopause_enabled,
                   autopause_due_at_unix_ms = excluded.autopause_due_at_unix_ms,
                   lease_hard_deadline_unix_ms = excluded.lease_hard_deadline_unix_ms,
                   payload_json = excluded.payload_json",
            )?,
            del_sandbox: conn.prepare(
                "DELETE FROM mabox_sandboxes WHERE tenant = ?1 AND sandbox = ?2",
            )?,
            put_operation: conn.prepare(
                "INSERT INTO mabox_operations (id, order_seq, tenant, sandbox, kind, phase, payload_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET
                   order_seq = excluded.order_seq,
                   tenant = excluded.tenant,
                   sandbox = excluded.sandbox,
                   kind = excluded.kind,
                   phase = excluded.phase,
                   payload_json = excluded.payload_json",
            )?,
            del_operation: conn.prepare("DELETE FROM mabox_operations WHERE id = ?1")?,
            put_idempotency: conn.prepare(
                "INSERT INTO mabox_idempotency_keys (tenant, idempotency_key, order_seq, operation_id)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(tenant, idempotency_key) DO UPDATE SET
                   order_seq = excluded.order_seq,
                   operation_id = excluded.operation_id",
            )?,
            del_idempotency: conn.prepare(
                "DELETE FROM mabox_idempotency_keys WHERE tenant = ?1 AND idempotency_key = ?2",
            )?,
            put_node: conn.prepare(
                "INSERT INTO mabox_nodes (
                   id, order_seq, last_heartbeat_unix_ms, capacity_cpu, capacity_memory_mib, payload_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET
                   order_seq = excluded.order_seq,
                   last_heartbeat_unix_ms = excluded.last_heartbeat_unix_ms,
                   capacity_cpu = excluded.capacity_cpu,
                   capacity_memory_mib = excluded.capacity_memory_mib,
                   payload_json = excluded.payload_json",
            )?,
            del_node: conn.prepare("DELETE FROM mabox_nodes WHERE id = ?1")?,
            put_exec_request: conn.prepare(
                "INSERT INTO mabox_exec_requests (operation_id, order_seq, tenant, sandbox, payload_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(operation_id) DO UPDATE SET
                   order_seq = excluded.order_seq,
                   tenant = excluded.tenant,
                   sandbox = excluded.sandbox,
                   payload_json = excluded.payload_json",
            )?,
            del_exec_request: conn
                .prepare("DELETE FROM mabox_exec_requests WHERE operation_id = ?1")?,
            put_exec_result: conn.prepare(
                "INSERT INTO mabox_exec_results (
                   operation_id, order_seq, request_id, exit_code, stdout, stderr, error, attestation_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(operation_id) DO UPDATE SET
                   order_seq = excluded.order_seq,
                   request_id = excluded.request_id,
                   exit_code = excluded.exit_code,
                   stdout = excluded.stdout,
                   stderr = excluded.stderr,
                   error = excluded.error,
                   attestation_json = excluded.attestation_json",
            )?,
            del_exec_result: conn
                .prepare("DELETE FROM mabox_exec_results WHERE operation_id = ?1")?,
            put_audit_event: conn.prepare(
                "INSERT INTO mabox_audit_events (
                   order_seq, event_id, at_unix_ms, tenant, sandbox, action, actor, operation_id, payload_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(order_seq) DO UPDATE SET
                   event_id = excluded.event_id,
                   at_unix_ms = excluded.at_unix_ms,
                   tenant = excluded.tenant,
                   sandbox = excluded.sandbox,
                   action = excluded.action,
                   actor = excluded.actor,
                   operation_id = excluded.operation_id,
                   payload_json = excluded.payload_json",
            )?,
            del_audit_event: conn
                .prepare("DELETE FROM mabox_audit_events WHERE order_seq = ?1")?,
            put_autoscaler_state: conn.prepare(
                "INSERT INTO mabox_autoscaler_state (id, payload_json)
                 VALUES (1, ?1)
                 ON CONFLICT(id) DO UPDATE SET payload_json = excluded.payload_json",
            )?,
            put_template: conn.prepare(
                "INSERT INTO mabox_templates (tenant, template_id, payload_json)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(tenant, template_id) DO UPDATE SET payload_json = excluded.payload_json",
            )?,
            del_template: conn.prepare(
                "DELETE FROM mabox_templates WHERE tenant = ?1 AND template_id = ?2",
            )?,
            put_checkpoint: conn.prepare(
                "INSERT INTO mabox_checkpoints (tenant, sandbox, checkpoint_id, payload_json)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(tenant, sandbox, checkpoint_id) DO UPDATE SET payload_json = excluded.payload_json",
            )?,
            del_checkpoint: conn.prepare(
                "DELETE FROM mabox_checkpoints WHERE tenant = ?1 AND sandbox = ?2 AND checkpoint_id = ?3",
            )?,
            put_api_key: conn.prepare(
                "INSERT INTO mabox_api_keys (key_id, tenant, payload_json)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key_id) DO UPDATE SET
                   tenant = excluded.tenant,
                   payload_json = excluded.payload_json",
            )?,
            del_api_key: conn.prepare("DELETE FROM mabox_api_keys WHERE key_id = ?1")?,
            put_release: conn.prepare(
                "INSERT INTO mabox_releases (release_id, created_unix_ms, payload_json)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(release_id) DO UPDATE SET payload_json = excluded.payload_json",
            )?,
            del_release: conn.prepare("DELETE FROM mabox_releases WHERE release_id = ?1")?,
            put_rollout: conn.prepare(
                "INSERT INTO mabox_rollouts (rollout_id, pool, status, updated_unix_ms, payload_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(rollout_id) DO UPDATE SET
                   pool = excluded.pool,
                   status = excluded.status,
                   updated_unix_ms = excluded.updated_unix_ms,
                   payload_json = excluded.payload_json",
            )?,
            del_rollout: conn.prepare("DELETE FROM mabox_rollouts WHERE rollout_id = ?1")?,
            put_exchange: conn.prepare(
                "INSERT INTO mabox_exchanges (tenant, exchange_id, pool, updated_unix_ms, payload_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(tenant, exchange_id) DO UPDATE SET
                   pool = excluded.pool,
                   updated_unix_ms = excluded.updated_unix_ms,
                   payload_json = excluded.payload_json",
            )?,
            del_exchange: conn
                .prepare("DELETE FROM mabox_exchanges WHERE tenant = ?1 AND exchange_id = ?2")?,
            put_private_network: conn.prepare(
                "INSERT INTO mabox_private_networks (tenant, network_id, environment, updated_unix_ms, payload_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(tenant, network_id) DO UPDATE SET
                   environment = excluded.environment,
                   updated_unix_ms = excluded.updated_unix_ms,
                   payload_json = excluded.payload_json",
            )?,
            del_private_network: conn.prepare(
                "DELETE FROM mabox_private_networks WHERE tenant = ?1 AND network_id = ?2",
            )?,
            put_volume: conn.prepare(
                "INSERT INTO mabox_volumes (tenant, volume_id, driver, status, epoch, updated_unix_ms, payload_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(tenant, volume_id) DO UPDATE SET
                   driver = excluded.driver,
                   status = excluded.status,
                   epoch = excluded.epoch,
                   updated_unix_ms = excluded.updated_unix_ms,
                   payload_json = excluded.payload_json",
            )?,
            del_volume: conn.prepare(
                "DELETE FROM mabox_volumes WHERE tenant = ?1 AND volume_id = ?2",
            )?,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn apply_op(&mut self, op: &SqliteOp) -> rusqlite::Result<()> {
        match op {
            SqliteOp::PutMeta(meta) => {
                self.put_meta.execute(params![
                    i64::from(meta.version),
                    u64_to_sql(meta.store_revision),
                    u64_to_sql(meta.next_sequence),
                    u64_to_sql(meta.order_seq),
                ])?;
            }
            SqliteOp::PutSandbox {
                tenant,
                sandbox,
                order,
                desired,
                observed,
                assigned_node,
                revision,
                fence_token,
                runtime_generation,
                last_activity_unix_ms,
                autopause_enabled,
                autopause_due_at_unix_ms,
                lease_hard_deadline_unix_ms,
                payload_json,
            } => {
                self.put_sandbox.execute(params![
                    tenant,
                    sandbox,
                    u64_to_sql(*order),
                    desired,
                    observed,
                    assigned_node,
                    u64_to_sql(*revision),
                    u64_to_sql(*fence_token),
                    u64_to_sql(*runtime_generation),
                    u64_to_sql(*last_activity_unix_ms),
                    i64::from(*autopause_enabled),
                    autopause_due_at_unix_ms.map(u64_to_sql),
                    lease_hard_deadline_unix_ms.map(u64_to_sql),
                    payload_json,
                ])?;
            }
            SqliteOp::DeleteSandbox { tenant, sandbox } => {
                self.del_sandbox.execute(params![tenant, sandbox])?;
            }
            SqliteOp::PutOperation {
                id,
                order,
                tenant,
                sandbox,
                kind,
                phase,
                payload_json,
            } => {
                self.put_operation.execute(params![
                    id,
                    u64_to_sql(*order),
                    tenant,
                    sandbox,
                    kind,
                    phase,
                    payload_json,
                ])?;
            }
            SqliteOp::DeleteOperation { id } => {
                self.del_operation.execute(params![id])?;
            }
            SqliteOp::PutIdempotency {
                tenant,
                key,
                order,
                operation_id,
            } => {
                self.put_idempotency.execute(params![
                    tenant,
                    key,
                    u64_to_sql(*order),
                    operation_id,
                ])?;
            }
            SqliteOp::DeleteIdempotency { tenant, key } => {
                self.del_idempotency.execute(params![tenant, key])?;
            }
            SqliteOp::PutNode {
                id,
                order,
                last_heartbeat_unix_ms,
                capacity_cpu,
                capacity_memory_mib,
                payload_json,
            } => {
                self.put_node.execute(params![
                    id,
                    u64_to_sql(*order),
                    u64_to_sql(*last_heartbeat_unix_ms),
                    i64::from(*capacity_cpu),
                    u64_to_sql(*capacity_memory_mib),
                    payload_json,
                ])?;
            }
            SqliteOp::DeleteNode { id } => {
                self.del_node.execute(params![id])?;
            }
            SqliteOp::PutExecRequest {
                operation_id,
                order,
                tenant,
                sandbox,
                payload_json,
            } => {
                self.put_exec_request.execute(params![
                    operation_id,
                    u64_to_sql(*order),
                    tenant,
                    sandbox,
                    payload_json,
                ])?;
            }
            SqliteOp::DeleteExecRequest { operation_id } => {
                self.del_exec_request.execute(params![operation_id])?;
            }
            SqliteOp::PutExecResult {
                operation_id,
                order,
                request_id,
                exit_code,
                stdout,
                stderr,
                error,
                attestation_json,
            } => {
                self.put_exec_result.execute(params![
                    operation_id,
                    u64_to_sql(*order),
                    u64_to_sql(*request_id),
                    *exit_code,
                    stdout,
                    stderr,
                    error,
                    attestation_json,
                ])?;
            }
            SqliteOp::DeleteExecResult { operation_id } => {
                self.del_exec_result.execute(params![operation_id])?;
            }
            SqliteOp::PutAuditEvent {
                order,
                event_id,
                at_unix_ms,
                tenant,
                sandbox,
                action,
                actor,
                operation_id,
                payload_json,
            } => {
                self.put_audit_event.execute(params![
                    u64_to_sql(*order),
                    event_id,
                    u64_to_sql(*at_unix_ms),
                    tenant,
                    sandbox,
                    action,
                    actor,
                    operation_id,
                    payload_json,
                ])?;
            }
            SqliteOp::DeleteAuditEvent { order } => {
                self.del_audit_event.execute(params![u64_to_sql(*order)])?;
            }
            SqliteOp::PutAutoscalerState { payload_json } => {
                self.put_autoscaler_state.execute(params![payload_json])?;
            }
            SqliteOp::PutTemplate {
                tenant,
                template_id,
                payload_json,
            } => {
                self.put_template
                    .execute(params![tenant, template_id, payload_json])?;
            }
            SqliteOp::DeleteTemplate {
                tenant,
                template_id,
            } => {
                self.del_template.execute(params![tenant, template_id])?;
            }
            SqliteOp::PutCheckpoint {
                tenant,
                sandbox,
                checkpoint_id,
                payload_json,
            } => {
                self.put_checkpoint.execute(params![
                    tenant,
                    sandbox,
                    checkpoint_id,
                    payload_json
                ])?;
            }
            SqliteOp::DeleteCheckpoint {
                tenant,
                sandbox,
                checkpoint_id,
            } => {
                self.del_checkpoint
                    .execute(params![tenant, sandbox, checkpoint_id])?;
            }
            SqliteOp::PutApiKey {
                key_id,
                tenant,
                payload_json,
            } => {
                self.put_api_key
                    .execute(params![key_id, tenant, payload_json])?;
            }
            SqliteOp::DeleteApiKey { key_id } => {
                self.del_api_key.execute(params![key_id])?;
            }
            SqliteOp::PutRelease {
                release_id,
                created_unix_ms,
                payload_json,
            } => {
                self.put_release.execute(params![
                    release_id,
                    u64_to_sql(*created_unix_ms),
                    payload_json
                ])?;
            }
            SqliteOp::DeleteRelease { release_id } => {
                self.del_release.execute(params![release_id])?;
            }
            SqliteOp::PutRollout {
                rollout_id,
                pool,
                status,
                updated_unix_ms,
                payload_json,
            } => {
                self.put_rollout.execute(params![
                    rollout_id,
                    pool,
                    status,
                    u64_to_sql(*updated_unix_ms),
                    payload_json
                ])?;
            }
            SqliteOp::DeleteRollout { rollout_id } => {
                self.del_rollout.execute(params![rollout_id])?;
            }
            SqliteOp::PutExchange {
                tenant,
                exchange_id,
                pool,
                updated_unix_ms,
                payload_json,
            } => {
                self.put_exchange.execute(params![
                    tenant,
                    exchange_id,
                    pool,
                    u64_to_sql(*updated_unix_ms),
                    payload_json
                ])?;
            }
            SqliteOp::DeleteExchange {
                tenant,
                exchange_id,
            } => {
                self.del_exchange.execute(params![tenant, exchange_id])?;
            }
            SqliteOp::PutPrivateNetwork {
                tenant,
                network_id,
                environment,
                updated_unix_ms,
                payload_json,
            } => {
                self.put_private_network.execute(params![
                    tenant,
                    network_id,
                    environment,
                    u64_to_sql(*updated_unix_ms),
                    payload_json
                ])?;
            }
            SqliteOp::DeletePrivateNetwork { tenant, network_id } => {
                self.del_private_network
                    .execute(params![tenant, network_id])?;
            }
            SqliteOp::PutVolume {
                tenant,
                volume_id,
                driver,
                status,
                epoch,
                updated_unix_ms,
                payload_json,
            } => {
                self.put_volume.execute(params![
                    tenant,
                    volume_id,
                    driver,
                    status,
                    u64_to_sql(*epoch),
                    u64_to_sql(*updated_unix_ms),
                    payload_json
                ])?;
            }
            SqliteOp::DeleteVolume { tenant, volume_id } => {
                self.del_volume.execute(params![tenant, volume_id])?;
            }
        }
        Ok(())
    }
}

fn execute_group_commit(
    conn: &Connection,
    stmts: &mut PreparedStatements<'_>,
    batches: &[Vec<SqliteOp>],
) -> rusqlite::Result<()> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    for ops in batches {
        for op in ops {
            if let Err(error) = stmts.apply_op(op) {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(error);
            }
        }
    }
    if let Err(error) = conn.execute_batch("COMMIT") {
        let _ = conn.execute_batch("ROLLBACK");
        return Err(error);
    }
    Ok(())
}

fn flush_meta_and_checkpoint(
    conn: &Connection,
    stmts: &mut PreparedStatements<'_>,
    meta: &LsmMeta,
) -> rusqlite::Result<()> {
    conn.execute_batch("BEGIN IMMEDIATE")?;
    if let Err(error) = stmts.apply_op(&SqliteOp::PutMeta(meta.clone())) {
        let _ = conn.execute_batch("ROLLBACK");
        return Err(error);
    }
    if let Err(error) = conn.execute_batch("COMMIT") {
        let _ = conn.execute_batch("ROLLBACK");
        return Err(error);
    }
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)");
    Ok(())
}

fn abort_writer_command(cmd: WriterCommand) {
    match cmd {
        WriterCommand::Commit { responder, .. } | WriterCommand::Flush { responder, .. } => {
            responder.settle(CommitWaiterEvent::AbortOnShutdownOrDrop);
        }
        WriterCommand::Shutdown { .. } => {}
    }
}

struct WriterLoopShutdownGuard<'a> {
    rx: &'a mut mpsc::UnboundedReceiver<WriterCommand>,
    pending_responders: Vec<CommitResponder>,
    deferred: Option<WriterCommand>,
}

impl Drop for WriterLoopShutdownGuard<'_> {
    fn drop(&mut self) {
        // Close the receiver first, then fail-fast settle every in-flight,
        // deferred, or queued waiter so no caller thread or async task can
        // ever stay parked permanently on shutdown or writer unwind (Bug #29 fix).
        self.rx.close();
        for responder in self.pending_responders.drain(..) {
            responder.settle(CommitWaiterEvent::AbortOnShutdownOrDrop);
        }
        if let Some(cmd) = self.deferred.take() {
            abort_writer_command(cmd);
        }
        while let Ok(cmd) = self.rx.try_recv() {
            abort_writer_command(cmd);
        }
    }
}

fn run_writer_loop(conn: &Connection, rx: &mut mpsc::UnboundedReceiver<WriterCommand>) {
    let mut guard = WriterLoopShutdownGuard {
        rx,
        pending_responders: Vec::with_capacity(64),
        deferred: None,
    };

    let Ok(mut stmts) = PreparedStatements::prepare(conn) else {
        while let Some(cmd) = guard.rx.blocking_recv() {
            if matches!(cmd, WriterCommand::Shutdown { .. }) {
                break;
            }
            abort_writer_command(cmd);
        }
        return;
    };

    let mut pending_batches: Vec<Vec<SqliteOp>> = Vec::with_capacity(64);

    loop {
        let first = match guard.deferred.take() {
            Some(cmd) => cmd,
            None => match guard.rx.blocking_recv() {
                Some(cmd) => cmd,
                None => break,
            },
        };

        match first {
            WriterCommand::Commit { ops, responder } => {
                pending_batches.clear();
                guard.pending_responders.clear();
                pending_batches.push(ops);
                guard.pending_responders.push(responder);

                while pending_batches.len() < MAX_GROUP_COMMIT_BATCH {
                    match guard.rx.try_recv() {
                        Ok(WriterCommand::Commit { ops, responder }) => {
                            pending_batches.push(ops);
                            guard.pending_responders.push(responder);
                        }
                        Ok(other) => {
                            guard.deferred = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }

                let event = if execute_group_commit(conn, &mut stmts, &pending_batches).is_ok() {
                    CommitWaiterEvent::CompleteOk
                } else {
                    CommitWaiterEvent::CompleteErr
                };
                for responder in guard.pending_responders.drain(..) {
                    responder.settle(event);
                }
            }
            WriterCommand::Flush { meta, responder } => {
                let event = if flush_meta_and_checkpoint(conn, &mut stmts, &meta).is_ok() {
                    CommitWaiterEvent::CompleteOk
                } else {
                    CommitWaiterEvent::CompleteErr
                };
                responder.settle(event);
            }
            WriterCommand::Shutdown { meta } => {
                let _ = flush_meta_and_checkpoint(conn, &mut stmts, &meta);
                break;
            }
        }
    }
}

pub(crate) fn make_put_sandbox_op(
    record: &Ordered<PersistedSandbox>,
) -> Result<SqliteOp, StoreError> {
    let sb = &record.item;
    let payload_json = serde_json::to_string(sb).map_err(StoreError::Serialization)?;
    let autopause_due_at_unix_ms =
        if sb.policy.autopause.enabled && sb.observed == SandboxStateWire::Running {
            Some(
                sb.last_activity_unix_ms
                    .saturating_add(sb.policy.autopause.idle_ttl_ms),
            )
        } else {
            None
        };
    Ok(SqliteOp::PutSandbox {
        tenant: sb.tenant.clone(),
        sandbox: sb.sandbox.clone(),
        order: record.order,
        desired: desired_state_name(sb.desired),
        observed: observed_state_name(sb.observed),
        assigned_node: sb.assigned_node.clone(),
        revision: sb.revision,
        fence_token: sb.fence_token,
        runtime_generation: sb.runtime_generation,
        last_activity_unix_ms: sb.last_activity_unix_ms,
        autopause_enabled: sb.policy.autopause.enabled,
        autopause_due_at_unix_ms,
        lease_hard_deadline_unix_ms: sb.lease.hard_deadline_unix_ms,
        payload_json,
    })
}

pub(crate) fn make_put_operation_op(
    record: &Ordered<PersistedOperation>,
) -> Result<SqliteOp, StoreError> {
    let op = &record.item;
    let payload_json = serde_json::to_string(op).map_err(StoreError::Serialization)?;
    Ok(SqliteOp::PutOperation {
        id: op.id.clone(),
        order: record.order,
        tenant: op.tenant.clone(),
        sandbox: op.sandbox.clone(),
        kind: operation_kind_name(op.kind),
        phase: operation_phase_name(op.phase),
        payload_json,
    })
}

pub(crate) fn make_put_node_op(record: &Ordered<PersistedNode>) -> Result<SqliteOp, StoreError> {
    let node = &record.item;
    let payload_json = serde_json::to_string(node).map_err(StoreError::Serialization)?;
    Ok(SqliteOp::PutNode {
        id: node.id.clone(),
        order: record.order,
        last_heartbeat_unix_ms: node.last_heartbeat_unix_ms,
        capacity_cpu: node.capacity_cpu,
        capacity_memory_mib: node.capacity_memory_mib,
        payload_json,
    })
}

pub(crate) fn make_put_exec_request_op(
    record: &Ordered<PersistedExecRequest>,
) -> Result<SqliteOp, StoreError> {
    let req = &record.item;
    let payload_json = serde_json::to_string(req).map_err(StoreError::Serialization)?;
    Ok(SqliteOp::PutExecRequest {
        operation_id: req.operation_id.clone(),
        order: record.order,
        tenant: req.tenant.clone(),
        sandbox: req.sandbox.clone(),
        payload_json,
    })
}

pub(crate) fn make_put_exec_result_op(record: &Ordered<PersistedExecResult>) -> SqliteOp {
    let res = &record.item;
    let attestation_json = res
        .attestation
        .as_ref()
        .and_then(|att| serde_json::to_string(att).ok());
    SqliteOp::PutExecResult {
        operation_id: res.operation_id.clone(),
        order: record.order,
        request_id: res.request_id,
        exit_code: res.exit_code,
        stdout: res.stdout.clone(),
        stderr: res.stderr.clone(),
        error: res.error.clone(),
        attestation_json,
    }
}

pub(crate) fn make_put_audit_event_op(
    order: u64,
    event: &AuditEvent,
) -> Result<SqliteOp, StoreError> {
    let payload_json = serde_json::to_string(event).map_err(StoreError::Serialization)?;
    Ok(SqliteOp::PutAuditEvent {
        order,
        event_id: event.event_id.clone(),
        at_unix_ms: event.at_unix_ms,
        tenant: event.tenant.clone(),
        sandbox: event.sandbox.clone(),
        action: event.action.clone(),
        actor: event.actor.clone(),
        operation_id: event.operation_id.clone(),
        payload_json,
    })
}

const fn desired_state_name(state: DesiredState) -> &'static str {
    match state {
        DesiredState::Running => "running",
        DesiredState::Paused => "paused",
        DesiredState::Stopped => "stopped",
    }
}

const fn observed_state_name(state: SandboxStateWire) -> &'static str {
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

const fn operation_kind_name(kind: OperationKind) -> &'static str {
    match kind {
        OperationKind::Create => "create",
        OperationKind::Start => "start",
        OperationKind::Exec => "exec",
        OperationKind::Pause => "pause",
        OperationKind::Resume => "resume",
        OperationKind::Snapshot => "snapshot",
        OperationKind::LiveDiskSnapshot => "live_disk_snapshot",
        OperationKind::Restore => "restore",
        OperationKind::Fork => "fork",
        OperationKind::Destroy => "destroy",
        OperationKind::RenewLease => "renew_lease",
    }
}

const fn operation_phase_name(phase: crate::OperationPhase) -> &'static str {
    match phase {
        crate::OperationPhase::Pending => "pending",
        crate::OperationPhase::Running => "running",
        crate::OperationPhase::Succeeded => "succeeded",
        crate::OperationPhase::Failed => "failed",
    }
}

/// High-performance embedded SQLite control-plane store backed by WAL +
/// pre-prepared group-commit transactions + lock-free `papaya` read tables.
///
/// Cloning is O(1) via an atomic `Arc` reference count; all operations share
/// the exact same lock-free state machine as [`LsmStore`].
#[derive(Clone)]
pub struct SqliteStore {
    inner: LsmStore,
}

impl fmt::Debug for SqliteStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SqliteStore")
            .field("path", &self.inner.path())
            .field("durability", &self.durability())
            .finish()
    }
}

impl SqliteStore {
    /// Opens or creates a normalized single-file SQLite control store at `path`
    /// using `MABOX_SQLITE_DURABILITY` (default `buffered` / WAL `NORMAL`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the database file cannot be opened or
    /// existing records fail to decode.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let durability =
            SqliteDurability::parse(std::env::var("MABOX_SQLITE_DURABILITY").ok().as_deref())
                .map_err(StoreError::Backend)?;
        Self::open_with_durability(path, durability)
    }

    /// Opens or creates a normalized single-file SQLite control store with
    /// explicit WAL durability.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the database file cannot be opened or
    /// existing records fail to decode.
    pub fn open_with_durability(
        path: impl Into<PathBuf>,
        durability: SqliteDurability,
    ) -> Result<Self, StoreError> {
        let inner = LsmStore::open_sqlite_with_durability(path.into(), durability)?;
        Ok(Self { inner })
    }

    /// Returns the filesystem path to the SQLite database file.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.inner.path()
    }

    /// Returns the configured SQLite WAL durability mode.
    #[must_use]
    pub fn durability(&self) -> SqliteDurability {
        SqliteDurability::from_lsm_durability(self.inner.durability())
    }

    /// Persists control metadata and runs a truncating WAL checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the SQLite flush fails.
    pub fn flush(&self) -> Result<(), StoreError> {
        self.inner.flush()
    }

    /// Reclaims aged historical operations and audit events from both in-memory
    /// indexes and the SQLite tables.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the prune transaction fails.
    pub fn prune_history(
        &self,
        audit_before_unix_ms: Option<u64>,
        ops_before_unix_ms: Option<u64>,
        max_rows: usize,
    ) -> Result<PruneStats, StoreError> {
        self.inner
            .prune_history(audit_before_unix_ms, ops_before_unix_ms, max_rows)
    }

    /// Loads a full snapshot of control-plane state.
    ///
    /// # Errors
    ///
    /// Never fails in-memory, matching [`ControlStore::load`].
    pub fn load_state(&self) -> Result<ControlState, StoreError> {
        self.inner.load_state()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn load_state_call_count(&self) -> u64 {
        self.inner.load_state_call_count()
    }

    /// Wait-free sandbox lookup.
    #[must_use]
    pub fn get_sandbox_ref(&self, key: &SandboxKey) -> Option<PersistedSandbox> {
        self.inner.get_sandbox_ref(key)
    }

    /// Wait-free operation lookup.
    #[must_use]
    pub fn get_operation_ref(
        &self,
        operation_id: &str,
    ) -> Option<(PersistedOperation, Option<PersistedExecResult>)> {
        self.inner.get_operation_ref(operation_id)
    }

    /// Wait-free count of non-terminal sandboxes belonging to `tenant`.
    #[must_use]
    pub fn active_sandbox_count(&self, tenant: &str) -> u64 {
        self.inner.active_sandbox_count(tenant)
    }

    /// Lock-free defragmentation step.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when persistence fails.
    pub fn execute_defrag_step(
        &self,
        config: &DefragConfig,
        dry_run: bool,
    ) -> Result<DefragExecutionReport, ControlError> {
        self.inner.execute_defrag_step(config, dry_run)
    }

    pub(crate) fn as_embedded(&self) -> &LsmStore {
        &self.inner
    }

    #[allow(dead_code)]
    pub(crate) fn into_embedded(self) -> LsmStore {
        self.inner
    }

    /// Lock-free `create_with_policy`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation, duplicate, conflict, or SQLite failure.
    pub fn create_with_policy(
        &self,
        request: &CreateRequest,
        policy: &SandboxPolicy,
    ) -> Result<OperationRef, ControlError> {
        self.inner.create_with_policy(request, policy)
    }

    /// Lock-free `fork_with_policy`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation, conflict, or SQLite failure.
    pub fn fork_with_policy(
        &self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&SandboxPolicy>,
    ) -> Result<OperationRef, ControlError> {
        self.inner
            .fork_with_policy(source, child, idempotency_key, now_unix_ms, policy_override)
    }

    /// Lock-free `fork_from_checkpoint`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing checkpoint, validation, conflict, or SQLite failure.
    pub fn fork_from_checkpoint(
        &self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&SandboxPolicy>,
        checkpoint_id: Option<&str>,
    ) -> Result<OperationRef, ControlError> {
        self.inner.fork_from_checkpoint(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            checkpoint_id,
        )
    }

    /// Lock-free `fork_from_checkpoint` with optional [`crate::RestoreOptions`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing source/checkpoint or invalid options.
    #[allow(clippy::too_many_arguments)]
    pub fn fork_from_checkpoint_with_options(
        &self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
        policy_override: Option<&SandboxPolicy>,
        checkpoint_id: Option<&str>,
        options: &crate::RestoreOptions,
    ) -> Result<OperationRef, ControlError> {
        self.inner.fork_from_checkpoint_with_options(
            source,
            child,
            idempotency_key,
            now_unix_ms,
            policy_override,
            checkpoint_id,
            options,
        )
    }

    /// Lock-free `restore_checkpoint`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when checkpoint is missing/deleting or restore fails.
    pub fn restore_checkpoint(
        &self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        checkpoint_id: Option<&str>,
    ) -> Result<NodeCommand, ControlError> {
        self.inner
            .restore_checkpoint(key, node, expected_revision, idempotency_key, checkpoint_id)
    }

    /// Lock-free `restore_checkpoint` with optional [`crate::RestoreOptions`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when checkpoint is missing/deleting or options fail validation.
    pub fn restore_checkpoint_with_options(
        &self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        checkpoint_id: Option<&str>,
        options: &crate::RestoreOptions,
    ) -> Result<NodeCommand, ControlError> {
        self.inner.restore_checkpoint_with_options(
            key,
            node,
            expected_revision,
            idempotency_key,
            checkpoint_id,
            options,
        )
    }

    /// Persists or updates a durable checkpoint metadata record.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation or SQLite failure.
    pub fn upsert_checkpoint(
        &self,
        record: &CheckpointRecord,
    ) -> Result<CheckpointRecord, ControlError> {
        self.inner.upsert_checkpoint(record)
    }

    /// Fetches one checkpoint record by `(tenant, sandbox, checkpoint_id)`.
    #[must_use]
    pub fn get_checkpoint(
        &self,
        tenant: &str,
        sandbox: &str,
        checkpoint_id: &str,
    ) -> Option<CheckpointRecord> {
        self.inner.get_checkpoint(tenant, sandbox, checkpoint_id)
    }

    /// Lists checkpoint records filtered by optional `tenant` and `sandbox`.
    #[must_use]
    pub fn list_checkpoints(
        &self,
        tenant: Option<&str>,
        sandbox: Option<&str>,
    ) -> Vec<CheckpointRecord> {
        self.inner.list_checkpoints(tenant, sandbox)
    }

    /// Marks a checkpoint `Deleting` after fail-closed pin safety checks.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when missing, pinned, or on SQLite failure.
    pub fn request_delete_checkpoint(
        &self,
        tenant: &str,
        sandbox: &str,
        checkpoint_id: &str,
        now_unix_ms: u64,
    ) -> Result<CheckpointRecord, ControlError> {
        self.inner
            .request_delete_checkpoint(tenant, sandbox, checkpoint_id, now_unix_ms)
    }

    /// Returns pending `Deleting` checkpoints for `pool`.
    #[must_use]
    pub fn pending_checkpoint_deletes(
        &self,
        pool: &str,
        max_items: usize,
    ) -> Vec<NodeCheckpointDeleteDispatch> {
        self.inner.pending_checkpoint_deletes(pool, max_items)
    }

    /// Commits a worker [`CheckpointDeleteEvent`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn apply_checkpoint_delete_event(
        &self,
        event: &CheckpointDeleteEvent,
    ) -> Result<Option<CheckpointRecord>, ControlError> {
        self.inner.apply_checkpoint_delete_event(event)
    }

    /// Commits a worker [`crate::CheckpointDurabilityEvent`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn apply_checkpoint_durability_event(
        &self,
        event: &crate::CheckpointDurabilityEvent,
    ) -> Result<Option<CheckpointRecord>, ControlError> {
        self.inner.apply_checkpoint_durability_event(event)
    }

    /// Registers an immutable release manifest (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid manifest, conflicting duplicate, or SQLite failure.
    pub fn register_release(
        &self,
        manifest: &crate::ReleaseManifest,
    ) -> Result<crate::ReleaseManifest, ControlError> {
        self.inner.register_release(manifest)
    }

    /// Fetches one registered release manifest by `release_id`.
    #[must_use]
    pub fn get_release(&self, release_id: &str) -> Option<crate::ReleaseManifest> {
        self.inner.get_release(release_id)
    }

    /// Lists all registered release manifests newest first.
    #[must_use]
    pub fn list_releases(&self) -> Vec<crate::ReleaseManifest> {
        self.inner.list_releases()
    }

    /// Creates a new native rollout record (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing release, concurrent active rollout on pool, or SQLite failure.
    pub fn create_rollout(
        &self,
        rollout: &crate::RolloutRecord,
    ) -> Result<crate::RolloutRecord, ControlError> {
        self.inner.create_rollout(rollout)
    }

    /// Fetches one rollout record by `rollout_id`.
    #[must_use]
    pub fn get_rollout(&self, rollout_id: &str) -> Option<crate::RolloutRecord> {
        self.inner.get_rollout(rollout_id)
    }

    /// Lists rollout records, optionally filtered by `pool`.
    #[must_use]
    pub fn list_rollouts(&self, pool: Option<&str>) -> Vec<crate::RolloutRecord> {
        self.inner.list_rollouts(pool)
    }

    /// Persists an updated rollout record (phase/wave/status/SLO/rollback).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when missing or on SQLite failure.
    pub fn update_rollout(
        &self,
        rollout: &crate::RolloutRecord,
    ) -> Result<crate::RolloutRecord, ControlError> {
        self.inner.update_rollout(rollout)
    }

    /// Creates (or idempotently replays) a tenant-scoped artifact exchange in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid spec, idempotency conflict, or SQLite failure.
    pub fn create_exchange(
        &self,
        request: &crate::CreateExchangeRequest,
    ) -> Result<crate::ExchangeRecord, ControlError> {
        self.inner.create_exchange(request)
    }

    /// Fetches one exchange by `(tenant, exchange_id)`.
    #[must_use]
    pub fn get_exchange(&self, tenant: &str, exchange_id: &str) -> Option<crate::ExchangeRecord> {
        self.inner.get_exchange(tenant, exchange_id)
    }

    /// Lists exchanges, optionally filtered by `tenant`.
    #[must_use]
    pub fn list_exchanges(&self, tenant: Option<&str>) -> Vec<crate::ExchangeRecord> {
        self.inner.list_exchanges(tenant)
    }

    /// Registers a sealed CAS pack blob on an active exchange in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing/expired exchange, stale fence, or conflict.
    pub fn seal_exchange_pack(
        &self,
        request: &crate::SealPackRequest,
    ) -> Result<crate::ExchangeRecord, ControlError> {
        self.inner.seal_exchange_pack(request)
    }

    /// Commits a fenced exchange barrier in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing/expired exchange, stale fence, or conflict.
    pub fn commit_exchange_barrier(
        &self,
        request: &crate::CommitBarrierRequest,
    ) -> Result<crate::ExchangeRecord, ControlError> {
        self.inner.commit_exchange_barrier(request)
    }

    /// Returns healthy same-pool, same-AZ Tier-2 `CacheOnly` nodes for worker
    /// heartbeat discovery (Issue #85 Phase 2).
    #[must_use]
    pub fn list_healthy_cache_nodes(
        &self,
        pool: &str,
        requester_az: Option<&str>,
        exclude_node_id: Option<&str>,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Vec<crate::CacheNodeInfo> {
        self.inner.list_healthy_cache_nodes(
            pool,
            requester_az,
            exclude_node_id,
            now_unix_ms,
            max_heartbeat_age_ms,
        )
    }

    /// Queries item and partition ranges with live `peer_hints` from SQLite node heartbeats.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::NotFound`] when missing or expired.
    pub fn list_exchange_ranges(
        &self,
        query: &crate::ExchangeRangeQuery,
    ) -> Result<crate::ExchangeRangesResponse, ControlError> {
        self.inner.list_exchange_ranges(query)
    }

    /// Drops an exchange by `(tenant, exchange_id)` in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite commit failure.
    pub fn drop_exchange(
        &self,
        tenant: &str,
        exchange_id: &str,
        now_unix_ms: u64,
    ) -> Result<Option<crate::ExchangeRecord>, ControlError> {
        self.inner.drop_exchange(tenant, exchange_id, now_unix_ms)
    }

    /// Creates (or idempotently replays) a tenant-scoped `PrivateNetwork` in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid spec, conflict, or SQLite failure.
    pub fn create_private_network(
        &self,
        request: &crate::CreatePrivateNetworkRequest,
    ) -> Result<crate::PrivateNetworkRecord, ControlError> {
        self.inner.create_private_network(request)
    }

    /// Fetches one `PrivateNetwork` by `(tenant, network_id)`.
    #[must_use]
    pub fn get_private_network(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Option<crate::PrivateNetworkRecord> {
        self.inner.get_private_network(tenant, network_id)
    }

    /// Lists `PrivateNetwork`s, optionally filtered by `tenant`.
    #[must_use]
    pub fn list_private_networks(&self, tenant: Option<&str>) -> Vec<crate::PrivateNetworkRecord> {
        self.inner.list_private_networks(tenant)
    }

    /// Deletes a tenant-scoped `PrivateNetwork` in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when active sandboxes remain attached or SQLite fails.
    pub fn delete_private_network(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Result<Option<crate::PrivateNetworkRecord>, ControlError> {
        self.inner.delete_private_network(tenant, network_id)
    }

    /// Clones a tenant-scoped `PrivateNetwork` into a fresh isolated target network in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing source, conflict, or SQLite failure.
    pub fn clone_private_network(
        &self,
        request: &crate::ClonePrivateNetworkRequest,
    ) -> Result<crate::PrivateNetworkRecord, ControlError> {
        self.inner.clone_private_network(request)
    }

    /// Projects live internal DNS and private IP endpoint bindings for `(tenant, network_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::PrivateNetworkNotFound`] when missing.
    pub fn list_private_network_endpoints(
        &self,
        tenant: &str,
        network_id: &str,
    ) -> Result<Vec<crate::PrivateNetworkEndpoint>, ControlError> {
        self.inner
            .list_private_network_endpoints(tenant, network_id)
    }

    /// Returns scoped [`crate::NodePrivateNetworkSync`] snapshots strictly for
    /// networks active on `node_id`.
    #[must_use]
    pub fn node_private_network_syncs(&self, node_id: &str) -> Vec<crate::NodePrivateNetworkSync> {
        self.inner.node_private_network_syncs(node_id)
    }

    /// Creates (or idempotently returns) a tenant-scoped persistent volume in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid spec, conflict, or SQLite failure.
    pub fn create_volume(
        &self,
        request: &crate::CreateVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        self.inner.create_volume(request)
    }

    /// Fetches one persistent volume by `(tenant, volume_id)`.
    #[must_use]
    pub fn get_volume(&self, tenant: &str, volume_id: &str) -> Option<crate::VolumeRecord> {
        self.inner.get_volume(tenant, volume_id)
    }

    /// Lists persistent volumes, optionally filtered by `tenant`.
    #[must_use]
    pub fn list_volumes(&self, tenant: Option<&str>) -> Vec<crate::VolumeRecord> {
        self.inner.list_volumes(tenant)
    }

    /// Deletes a tenant-scoped persistent volume in SQLite when unattached.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] if attached or SQLite fails.
    pub fn delete_volume(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<Option<crate::VolumeRecord>, ControlError> {
        self.inner.delete_volume(tenant, volume_id)
    }

    /// Attaches a sandbox to a persistent volume in SQLite, advancing `epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing volume, conflict, or SQLite failure.
    pub fn attach_volume(
        &self,
        request: &crate::AttachVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        self.inner.attach_volume(request)
    }

    /// Detaches a sandbox from a persistent volume in SQLite, advancing `epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing volume, conflict, or SQLite failure.
    pub fn detach_volume(
        &self,
        request: &crate::DetachVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        self.inner.detach_volume(request)
    }

    /// Fences the previous owner host of a co-located `SharedPosix` workspace in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing volume, guard rejection, or SQLite failure.
    pub fn fence_volume(
        &self,
        request: &crate::FenceVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        self.inner.fence_volume(request)
    }

    /// Creates a live `#88` `CoW` branch from an existing co-located `SharedPosix`
    /// workspace in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing source, conflict, or SQLite failure.
    pub fn fork_volume(
        &self,
        request: &crate::ForkVolumeRequest,
    ) -> Result<crate::VolumeRecord, ControlError> {
        self.inner.fork_volume(request)
    }

    /// Detaches all volumes held by `sandbox_id` on terminal transition in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn detach_sandbox_volumes(
        &self,
        tenant: &str,
        sandbox_id: &str,
        node_id: Option<&str>,
        now_unix_ms: u64,
    ) -> Result<usize, ControlError> {
        self.inner
            .detach_sandbox_volumes(tenant, sandbox_id, node_id, now_unix_ms)
    }

    /// Creates a new scoped API key record (hash-only) in SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation, duplicate `key_id`, or SQLite failure.
    pub fn create_api_key(&self, record: &ApiKeyRecord) -> Result<ApiKeyRecord, ControlError> {
        self.inner.create_api_key(record)
    }

    /// Looks up one API key record by `key_id`.
    #[must_use]
    pub fn get_api_key(&self, key_id: &str) -> Option<ApiKeyRecord> {
        self.inner.get_api_key(key_id)
    }

    /// Lists API key records, optionally filtered by `tenant`.
    #[must_use]
    pub fn list_api_keys(&self, tenant: Option<&str>) -> Vec<ApiKeyRecord> {
        self.inner.list_api_keys(tenant)
    }

    /// Revokes and removes a persisted API key record by `key_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation or SQLite failure.
    pub fn revoke_api_key(
        &self,
        key_id: &str,
        now_unix_ms: u64,
    ) -> Result<Option<ApiKeyRecord>, ControlError> {
        self.inner.revoke_api_key(key_id, now_unix_ms)
    }

    /// Persists or updates a dynamic template record.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation or SQLite failure.
    pub fn upsert_template(&self, record: &TemplateRecord) -> Result<TemplateRecord, ControlError> {
        self.inner.upsert_template(record)
    }

    /// Looks up a template by tenant and id or alias.
    #[must_use]
    pub fn get_template(&self, tenant: &str, id_or_alias: &str) -> Option<TemplateRecord> {
        self.inner.get_template(tenant, id_or_alias)
    }

    /// Lists durable templates, optionally filtered by tenant.
    #[must_use]
    pub fn list_templates(&self, tenant: Option<&str>) -> Vec<TemplateRecord> {
        self.inner.list_templates(tenant)
    }

    /// Deletes a durable template by tenant and id or alias.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn delete_template(
        &self,
        tenant: &str,
        id_or_alias: &str,
    ) -> Result<Option<TemplateRecord>, ControlError> {
        self.inner.delete_template(tenant, id_or_alias)
    }

    /// Claims up to `max_claims` pending template builds in `pool`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn claim_pending_template_builds(
        &self,
        node_id: &str,
        pool: &str,
        max_claims: usize,
        now_unix_ms: u64,
    ) -> Result<Vec<NodeTemplateBuildDispatch>, ControlError> {
        self.inner
            .claim_pending_template_builds(node_id, pool, max_claims, now_unix_ms)
    }

    /// Applies a worker [`TemplateBuildEvent`] onto a durable template.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when missing or on SQLite failure.
    pub fn apply_template_build_event(
        &self,
        event: &TemplateBuildEvent,
    ) -> Result<TemplateRecord, ControlError> {
        self.inner.apply_template_build_event(event)
    }

    /// Allocates a two-phase [`TemplateBuildRecord`] (`INV-S23`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on validation, FSM, or SQLite failure.
    pub fn create_template_build(
        &self,
        input: &CreateTemplateBuildInput,
        now_unix_ms: u64,
    ) -> Result<(TemplateRecord, TemplateBuildRecord), ControlError> {
        self.inner.create_template_build(input, now_unix_ms)
    }

    /// Starts (enqueues) a Phase 1 `Waiting`/`Uploading` build (`INV-S23`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when missing, invalid phase, or SQLite failure.
    pub fn start_template_build(
        &self,
        tenant: &str,
        template_id: &str,
        build_id: &str,
        now_unix_ms: u64,
    ) -> Result<(TemplateRecord, TemplateBuildRecord), ControlError> {
        self.inner
            .start_template_build(tenant, template_id, build_id, now_unix_ms)
    }

    /// Explicitly cancels a two-phase build prior to `Publishing` (`INV-S23`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when missing, `Publishing`/terminal, or SQLite failure.
    pub fn cancel_template_build(
        &self,
        tenant: &str,
        template_id: &str,
        build_id: &str,
        reason: Option<&str>,
        now_unix_ms: u64,
    ) -> Result<(TemplateRecord, TemplateBuildRecord), ControlError> {
        self.inner
            .cancel_template_build(tenant, template_id, build_id, reason, now_unix_ms)
    }

    /// Reaps expired orphan allocations and expired worker leases (`INV-L10`, ADR-024).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn reap_expired_template_builds(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<TemplateBuildRecord>, ControlError> {
        self.inner.reap_expired_template_builds(now_unix_ms)
    }

    /// Lock-free `renew_lease`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on conflict, expiry, or SQLite failure.
    pub fn renew_lease(
        &self,
        key: &SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> Result<SandboxRecord, ControlError> {
        self.inner
            .renew_lease(key, expected_revision, extension_ms, now_unix_ms)
    }

    /// Lock-free `update_sandbox_network_policy`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid policy, missing/terminal sandbox, or SQLite failure.
    pub fn update_sandbox_network_policy(
        &self,
        key: &SandboxKey,
        network: &crate::NetworkPolicy,
        now_unix_ms: u64,
    ) -> Result<SandboxRecord, ControlError> {
        self.inner
            .update_sandbox_network_policy(key, network, now_unix_ms)
    }

    /// Lock-free `heartbeat`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn heartbeat(
        &self,
        node: &NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> Result<(), ControlError> {
        self.inner
            .heartbeat(node, capacity_cpu, capacity_memory_mib, now_unix_ms)
    }

    /// Lock-free `assign_node`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on conflict or SQLite failure.
    pub fn assign_node(
        &self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
    ) -> Result<NodeCommand, ControlError> {
        self.inner
            .assign_node(key, node, expected_revision, idempotency_key)
    }

    /// Lock-free `exec`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid state, conflict, or SQLite failure.
    pub fn exec(
        &self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        request: &ExecRequest,
    ) -> Result<ExecOperationRef, ControlError> {
        self.inner
            .exec(key, expected_revision, idempotency_key, request)
    }

    /// Lock-free `apply_node_event`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on fencing or SQLite failure.
    pub fn apply_node_event(
        &self,
        key: &SandboxKey,
        event: &NodeEvent,
    ) -> Result<SandboxRecord, ControlError> {
        self.inner.apply_node_event(key, event)
    }

    /// Lock-free `apply_node_exec_result`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on fencing or SQLite failure.
    pub fn apply_node_exec_result(
        &self,
        key: &SandboxKey,
        result: &NodeExecResult,
    ) -> Result<ExecRecord, ControlError> {
        self.inner.apply_node_exec_result(key, result)
    }

    /// Lock-free `fork`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing checkpoint, duplicate, or SQLite failure.
    pub fn fork(
        &self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
    ) -> Result<OperationRef, ControlError> {
        self.inner.fork(source, child, idempotency_key, now_unix_ms)
    }

    /// Lock-free `request_node_command`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid state, conflict, or SQLite failure.
    pub fn request_node_command(
        &self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: &NodeCommandKind,
    ) -> Result<OperationRef, ControlError> {
        self.inner.request_node_command(
            key,
            expected_revision,
            idempotency_key,
            kind,
            desired,
            command_kind,
        )
    }

    /// Attaches (or clears) an external [`crate::AuditStore`] sink.
    pub fn set_audit_sink(&self, sink: Option<std::sync::Arc<dyn crate::AuditStore>>) {
        self.inner.set_audit_sink(sink);
    }

    /// Wait-free lookup of the sandbox ID already bound to `(tenant, idempotency_key)`.
    #[must_use]
    pub fn lookup_idempotency_sandbox(
        &self,
        tenant: &str,
        idempotency_key: &str,
    ) -> Option<String> {
        self.inner
            .lookup_idempotency_sandbox(tenant, idempotency_key)
    }

    /// Lock-free `record_audit`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    #[allow(clippy::too_many_arguments)]
    pub fn record_audit(
        &self,
        tenant: &str,
        sandbox: &str,
        action: &str,
        actor: &str,
        at_unix_ms: u64,
        operation_id: Option<&str>,
        details: &Value,
    ) -> Result<AuditEvent, ControlError> {
        self.inner.record_audit(
            tenant,
            sandbox,
            action,
            actor,
            at_unix_ms,
            operation_id,
            details,
        )
    }

    /// Lock-free `reconcile_node_restart`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn reconcile_node_restart(&self, node: &NodeId) -> Result<u64, ControlError> {
        self.inner.reconcile_node_restart(node)
    }

    /// Lock-free Track A selective reattach reconciliation (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn reconcile_node_reattach(
        &self,
        node: &NodeId,
        reattached: &[crate::ReattachedSandbox],
        at_unix_ms: u64,
    ) -> Result<crate::ReattachReconciliationReport, ControlError> {
        self.inner
            .reconcile_node_reattach(node, reattached, at_unix_ms)
    }

    /// Lock-free selective restart reconciliation preserving reattached sandboxes.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn reconcile_node_restart_preserving(
        &self,
        node: &NodeId,
        preserved_sandboxes: &HashSet<String>,
    ) -> Result<NodeRestartReconcileReport, ControlError> {
        self.inner
            .reconcile_node_restart_preserving(node, preserved_sandboxes)
    }

    /// Lock-free paginated sandbox listing.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid cursor.
    pub fn list_sandboxes_page(
        &self,
        filter: &SandboxListFilter,
    ) -> Result<SandboxListPage, ControlError> {
        self.inner.list_sandboxes_page(filter)
    }

    /// Lock-free paginated newest-first operation listing.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on invalid cursor.
    pub fn list_operations_page(
        &self,
        filter: &OperationListFilter,
    ) -> Result<OperationListPage, ControlError> {
        self.inner.list_operations_page(filter)
    }

    /// Lock-free `heartbeat_with_metrics` (Wave 7/8 multi-pool + physical headroom).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn heartbeat_with_metrics(
        &self,
        node: &NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> Result<(), ControlError> {
        self.inner
            .heartbeat_with_metrics(node, metrics, now_unix_ms)
    }

    /// Lock-free `execute_rebalance_step` (Wave 7 idle-first rebalance).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn execute_rebalance_step(
        &self,
        config: &RebalanceConfig,
        dry_run: bool,
    ) -> Result<RebalanceExecutionReport, ControlError> {
        self.inner.execute_rebalance_step(config, dry_run)
    }

    /// Transitions a node's native release/maintenance lifecycle state (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when the node is missing or persistence fails.
    pub fn set_node_lifecycle_state(
        &self,
        node: &NodeId,
        requested_state: crate::NodeLifecycleState,
        reason: Option<String>,
        deadline_unix_ms: Option<u64>,
        now_unix_ms: u64,
    ) -> Result<crate::NodeCapacityView, ControlError> {
        self.inner.set_node_lifecycle_state(
            node,
            requested_state,
            reason,
            deadline_unix_ms,
            now_unix_ms,
        )
    }

    /// Commits a fenced emergency preemption checkpoint (ADR-012).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on missing sandbox, stale fence, or persistence failure.
    pub fn apply_emergency_checkpoint(
        &self,
        report: &crate::EmergencyCheckpointReport,
    ) -> Result<SandboxRecord, ControlError> {
        self.inner.apply_emergency_checkpoint(report)
    }

    /// Lock-free `queue_pending_assignment` (Wave 7 queued pending scale-from-zero).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure or revision conflict.
    pub fn queue_pending_assignment(
        &self,
        key: &SandboxKey,
        expected_revision: u64,
    ) -> Result<u64, ControlError> {
        self.inner.queue_pending_assignment(key, expected_revision)
    }

    /// Lock-free `claim_pending_assignments`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn claim_pending_assignments(
        &self,
        strategy: SchedulerStrategy,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Result<Vec<(NodeId, NodeCommand)>, ControlError> {
        self.inner
            .claim_pending_assignments(strategy, now_unix_ms, max_heartbeat_age_ms)
    }

    /// Lock-free atomic autoscaler lease acquisition.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn try_acquire_autoscaler_lease(
        &self,
        holder: &str,
        now_unix_ms: u64,
        lease_ttl_ms: u64,
    ) -> Result<Option<BTreeMap<String, u64>>, ControlError> {
        self.inner
            .try_acquire_autoscaler_lease(holder, now_unix_ms, lease_ttl_ms)
    }

    /// Lock-free atomic autoscaler state commit.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] on SQLite failure.
    pub fn commit_autoscaler_state(
        &self,
        holder: &str,
        idle_since_ms: &BTreeMap<String, u64>,
        release_lease: bool,
    ) -> Result<(), ControlError> {
        self.inner
            .commit_autoscaler_state(holder, idle_since_ms, release_lease)
    }

    /// Looks up a persisted sandbox by globally unique `sandbox_id`.
    #[must_use]
    pub fn find_sandbox_by_id(&self, sandbox_id: &str) -> Option<PersistedSandbox> {
        self.inner.find_sandbox_by_id(sandbox_id)
    }

    /// Lock-free narrow node capacity projection without loading full state.
    #[must_use]
    pub fn node_capacities(&self) -> Vec<crate::NodeCapacityView> {
        self.inner.node_capacities()
    }

    /// Lock-free narrow projection returning all registered nodes.
    #[must_use]
    pub fn list_nodes(&self) -> Vec<crate::PersistedNode> {
        self.inner.list_nodes()
    }

    /// O(1) lock-free lookup of a single registered node by `node_id`.
    #[must_use]
    pub fn get_node(&self, node_id: &str) -> Option<crate::PersistedNode> {
        self.inner.get_node(node_id)
    }

    /// Lock-free zero-allocation sum of non-`Stopped` allocated disk MiB for `tenant`.
    #[must_use]
    pub fn tenant_allocated_disk_mib(&self, tenant: &str) -> u64 {
        self.inner.tenant_allocated_disk_mib(tenant)
    }

    /// Lock-free narrow projection returning active anti-affinity peers in
    /// `(tenant, anti_affinity_key)`.
    #[must_use]
    pub fn active_anti_affinity_peers(
        &self,
        tenant: &str,
        anti_affinity_key: &str,
        exclude_sandbox: Option<&str>,
    ) -> Vec<mabox_core::fsm::postgres_ha::PlacedPeer> {
        self.inner
            .active_anti_affinity_peers(tenant, anti_affinity_key, exclude_sandbox)
    }
}

impl ControlStore for SqliteStore {
    fn load(&self) -> Result<ControlState, StoreError> {
        self.inner.load()
    }

    fn save(&mut self, state: &ControlState) -> Result<(), StoreError> {
        self.inner.save(state)
    }

    fn commit(&mut self, before: &ControlState, after: &ControlState) -> Result<(), StoreError> {
        self.inner.commit(before, after)
    }

    fn get_sandbox(&self, key: &SandboxKey) -> Result<Option<PersistedSandbox>, StoreError> {
        self.inner.get_sandbox(key)
    }

    fn expired_leases_due(&self, now_unix_ms: u64) -> Result<Vec<PersistedSandbox>, StoreError> {
        self.inner.expired_leases_due(now_unix_ms)
    }

    fn autopause_due(&self, now_unix_ms: u64) -> Result<Vec<PersistedSandbox>, StoreError> {
        self.inner.autopause_due(now_unix_ms)
    }

    fn audit_events(&self) -> Result<Vec<AuditEvent>, StoreError> {
        self.inner.audit_events()
    }

    fn pending_node_commands(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox)>, StoreError> {
        self.inner.pending_node_commands(node)
    }

    fn pending_node_execs(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox, PersistedExecRequest)>, StoreError> {
        self.inner.pending_node_execs(node)
    }

    fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<(PersistedOperation, Option<PersistedExecResult>)>, StoreError> {
        self.inner.get_operation(operation_id)
    }

    fn check_ready(&self) -> Result<(), StoreError> {
        self.inner.check_ready()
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
        self.inner.try_record_audit(
            tenant,
            sandbox,
            action,
            actor,
            at_unix_ms,
            operation_id,
            details,
        )
    }

    fn try_create_with_policy(
        &mut self,
        request: &CreateRequest,
        policy: &SandboxPolicy,
    ) -> Result<Option<OperationRef>, ControlError> {
        self.inner.try_create_with_policy(request, policy)
    }

    fn try_heartbeat(
        &mut self,
        node: &NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        self.inner
            .try_heartbeat(node, capacity_cpu, capacity_memory_mib, now_unix_ms)
    }

    fn try_heartbeat_with_metrics(
        &mut self,
        node: &NodeId,
        metrics: NodeHeartbeatMetrics,
        now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        self.inner
            .try_heartbeat_with_metrics(node, metrics, now_unix_ms)
    }

    fn try_exec(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        request: &ExecRequest,
    ) -> Result<Option<ExecOperationRef>, ControlError> {
        self.inner
            .try_exec(key, expected_revision, idempotency_key, request)
    }

    fn try_apply_node_exec_result(
        &mut self,
        key: &SandboxKey,
        result: &NodeExecResult,
    ) -> Result<Option<ExecRecord>, ControlError> {
        self.inner.try_apply_node_exec_result(key, result)
    }

    fn try_reconcile_node_restart(&mut self, node: &NodeId) -> Result<Option<u64>, ControlError> {
        self.inner.try_reconcile_node_restart(node)
    }

    fn try_reconcile_node_restart_at(
        &mut self,
        node: &NodeId,
        at_unix_ms: u64,
    ) -> Result<Option<u64>, ControlError> {
        self.inner.try_reconcile_node_restart_at(node, at_unix_ms)
    }

    fn try_reconcile_node_restart_preserving_at(
        &mut self,
        node: &NodeId,
        preserved_sandboxes: &HashSet<String>,
        at_unix_ms: u64,
    ) -> Result<Option<NodeRestartReconcileReport>, ControlError> {
        self.inner
            .try_reconcile_node_restart_preserving_at(node, preserved_sandboxes, at_unix_ms)
    }

    fn try_list_sandboxes_page(
        &self,
        filter: &SandboxListFilter,
    ) -> Result<Option<SandboxListPage>, StoreError> {
        self.inner.try_list_sandboxes_page(filter)
    }

    fn try_list_operations_page(
        &self,
        filter: &OperationListFilter,
    ) -> Result<Option<OperationListPage>, StoreError> {
        self.inner.try_list_operations_page(filter)
    }

    fn try_assign_node(
        &mut self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
    ) -> Result<Option<NodeCommand>, ControlError> {
        self.inner
            .try_assign_node(key, node, expected_revision, idempotency_key)
    }

    fn try_apply_node_event(
        &mut self,
        key: &SandboxKey,
        event: &NodeEvent,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        self.inner.try_apply_node_event(key, event)
    }

    fn try_apply_node_event_at(
        &mut self,
        key: &SandboxKey,
        event: &NodeEvent,
        at_unix_ms: u64,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        self.inner.try_apply_node_event_at(key, event, at_unix_ms)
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
        self.inner.try_request_node_command(
            key,
            expected_revision,
            idempotency_key,
            kind,
            desired,
            command_kind,
        )
    }

    fn try_renew_lease(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        self.inner
            .try_renew_lease(key, expected_revision, extension_ms, now_unix_ms)
    }

    fn try_fork(
        &mut self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
    ) -> Result<Option<OperationRef>, ControlError> {
        self.inner
            .try_fork(source, child, idempotency_key, now_unix_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_loop_shutdown_drains_queued_waiters_without_deadlock() {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        conn.execute_batch(SQLITE_SCHEMA_DDL).expect("init schema");
        let (tx, mut rx) = mpsc::unbounded_channel::<WriterCommand>();

        let trailing_waiter = Arc::new(CommitWaiter::new());
        let (async_tx, async_rx) = oneshot::channel();
        // Queue Shutdown and both trailing commits BEFORE starting the writer loop so
        // the writer cannot exit and close `rx` before the trailing sends run (which
        // would leave an ignored `SendError` and deadlock `trailing_waiter.wait()`).
        tx.send(WriterCommand::Shutdown {
            meta: LsmMeta::default(),
        })
        .expect("send shutdown");
        tx.send(WriterCommand::Commit {
            ops: Vec::new(),
            responder: CommitResponder::Sync(Arc::clone(&trailing_waiter)),
        })
        .expect("queue trailing sync commit behind shutdown");
        tx.send(WriterCommand::Commit {
            ops: Vec::new(),
            responder: CommitResponder::Async(async_tx),
        })
        .expect("queue trailing async commit behind shutdown");
        drop(tx);

        let writer = thread::spawn(move || {
            run_writer_loop(&conn, &mut rx);
        });
        writer.join().expect("writer exits cleanly");

        // Bug #29 regression: queued sync and async responders after Shutdown MUST
        // settle Failed immediately rather than deadlocking or hanging.
        assert_eq!(trailing_waiter.wait(), CommitWaiterPhase::Failed);
        assert_eq!(async_rx.blocking_recv(), Ok(false));
    }
}
