//! Isolated audit & metering event persistence boundary decoupled from the
//! cluster orchestration control-plane store ([`crate::ControlRepository`]).
//!
//! Analogous to Kubernetes keeping cluster live state lightweight in `etcd`
//! while routing unbounded audit/metering event streams to an external audit
//! sink:
//!
//! - [`DisabledAuditStore`] (`MABOX_AUDIT_STORE=disabled|off|none`): zero
//!   audit-table writes or queries for lean single-tenant / external-telemetry
//!   deployments.
//! - [`SqliteAuditStore`] (`MABOX_AUDIT_SQLITE_PATH` or
//!   `MABOX_AUDIT_STORE=sqlite`): physically separate standalone SQLite DB
//!   (`WAL` + lock-free `papaya` read index + single-writer actor, zero `Mutex`).
//! - [`PostgresAuditStore`] (`MABOX_AUDIT_DATABASE_DSN` or
//!   `MABOX_AUDIT_STORE=postgres`): physically separate `PostgreSQL` database
//!   and `deadpool-postgres` pool containing only audit/metering tables.
//! - [`ControlRepoAuditAdapter`] (`MABOX_AUDIT_STORE=embedded`, default when
//!   no dedicated audit store is configured): backwards-compatible co-located
//!   adapter delegating to [`crate::ControlRepository`].

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};

use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use papaya::HashMap as LockFreeMap;
use rusqlite::{Connection, OpenFlags, params};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};
use tokio_postgres::Config;
use tokio_postgres::types::Json;

use crate::{
    AuditEvent, ControlError, ControlRepository, RepoFuture, StoreError, build_postgres_tls,
};

const DEFAULT_AUDIT_PG_POOL_MAX: usize = 16;
const SQLITE_AUDIT_CHANNEL_CAPACITY: usize = 4096;

const SQLITE_AUDIT_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_external_audit_events (\
    order_seq INTEGER PRIMARY KEY,\
    event_id TEXT NOT NULL,\
    at_unix_ms INTEGER NOT NULL,\
    tenant_id TEXT NOT NULL,\
    sandbox_id TEXT NOT NULL,\
    action TEXT NOT NULL,\
    payload_json TEXT NOT NULL\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_ext_audit_tenant_time \
    ON mabox_external_audit_events (tenant_id, at_unix_ms);\
CREATE INDEX IF NOT EXISTS idx_mabox_ext_audit_time \
    ON mabox_external_audit_events (at_unix_ms);";

const PG_AUDIT_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_external_audit_events (\
    order_seq BIGSERIAL PRIMARY KEY,\
    event_id TEXT NOT NULL,\
    at_unix_ms BIGINT NOT NULL,\
    tenant_id TEXT NOT NULL,\
    sandbox_id TEXT NOT NULL,\
    action TEXT NOT NULL,\
    payload JSONB COMPRESSION lz4 NOT NULL\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_ext_audit_tenant_time \
    ON mabox_external_audit_events (tenant_id, at_unix_ms);\
CREATE INDEX IF NOT EXISTS idx_mabox_ext_audit_time \
    ON mabox_external_audit_events (at_unix_ms);";

/// Configured persistence mode for the optional audit/metering event store.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AuditStoreMode {
    /// Automatically selects `Postgres` if `MABOX_AUDIT_DATABASE_DSN` is set,
    /// `Sqlite` if `MABOX_AUDIT_SQLITE_PATH` is set, or `Embedded` otherwise.
    #[default]
    Auto,
    /// Backwards-compatible co-located adapter delegating to [`ControlRepository`].
    Embedded,
    /// Physically separate standalone SQLite database file.
    Sqlite,
    /// Physically separate standalone `PostgreSQL` database and pool.
    Postgres,
    /// Completely disabled (zero audit persistence or queries).
    Disabled,
}

impl AuditStoreMode {
    /// Parses `MABOX_AUDIT_STORE` (`auto`, `embedded`, `sqlite`, `postgres`,
    /// `disabled` / `off` / `none`).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string when the value is unrecognized.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(Self::Auto);
        };
        match value.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "embedded" | "control" => Ok(Self::Embedded),
            "sqlite" | "sqlite3" => Ok(Self::Sqlite),
            "postgres" | "postgresql" | "pg" => Ok(Self::Postgres),
            "disabled" | "off" | "none" => Ok(Self::Disabled),
            other => Err(format!(
                "unsupported MABOX_AUDIT_STORE={other:?}; use auto, embedded, sqlite, postgres, or disabled"
            )),
        }
    }
}

/// Asynchronous persistence & sink boundary for audit and metering event logs,
/// completely decoupled from cluster orchestration state storage.
pub trait AuditStore: Send + Sync + fmt::Debug {
    /// Short identifier of this audit-store backend (e.g. `"disabled"`,
    /// `"audit-sqlite"`, `"audit-postgres"`, `"embedded"`).
    fn backend_name(&self) -> &'static str;

    /// Returns `false` when audit persistence is disabled.
    fn is_enabled(&self) -> bool {
        true
    }

    /// Returns `true` when audit events are persisted outside [`ControlRepository`]
    /// (including [`DisabledAuditStore`]).
    fn is_external(&self) -> bool {
        true
    }

    /// Checks readiness of this audit store independently of the control plane.
    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>>;

    /// Records a newly constructed audit event and waits for durable persistence.
    #[allow(clippy::too_many_arguments)]
    fn record_audit<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        action: &'a str,
        actor: &'a str,
        at_unix_ms: u64,
        operation_id: Option<&'a str>,
        details: &'a Value,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>>;

    /// Appends a pre-built audit event (e.g., emitted by the control plane)
    /// and waits for durable persistence.
    fn append_event<'a>(
        &'a self,
        event: &'a AuditEvent,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>>;

    /// Non-blocking sink hook called after a control-plane state mutation
    /// commits so the control-plane database stays free of unbounded audit rows.
    fn emit_background(&self, event: AuditEvent);

    /// Lists persisted audit events in append order, optionally filtered by `tenant`.
    fn list_events<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<AuditEvent>, StoreError>>;

    /// Prunes up to `max_rows` audit events older than `before_unix_ms`.
    fn prune_before(
        &self,
        before_unix_ms: u64,
        max_rows: usize,
    ) -> RepoFuture<'_, Result<u64, StoreError>>;
}

/// No-op audit sink for lean deployments where audit persistence is disabled
/// or handled out-of-band.
#[derive(Clone, Copy, Debug, Default)]
pub struct DisabledAuditStore;

impl AuditStore for DisabledAuditStore {
    fn backend_name(&self) -> &'static str {
        "disabled"
    }

    fn is_enabled(&self) -> bool {
        false
    }

    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn record_audit<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        action: &'a str,
        actor: &'a str,
        at_unix_ms: u64,
        operation_id: Option<&'a str>,
        details: &'a Value,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>> {
        let event = AuditEvent {
            event_id: "audit-disabled".to_owned(),
            at_unix_ms,
            tenant: tenant.to_owned(),
            sandbox: sandbox.to_owned(),
            action: action.to_owned(),
            actor: actor.to_owned(),
            operation_id: operation_id.map(str::to_owned),
            details: details.clone(),
        };
        Box::pin(std::future::ready(Ok(event)))
    }

    fn append_event<'a>(
        &'a self,
        event: &'a AuditEvent,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>> {
        Box::pin(std::future::ready(Ok(event.clone())))
    }

    fn emit_background(&self, _event: AuditEvent) {}

    fn list_events<'a>(
        &'a self,
        _tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<AuditEvent>, StoreError>> {
        Box::pin(std::future::ready(Ok(Vec::new())))
    }

    fn prune_before(
        &self,
        _before_unix_ms: u64,
        _max_rows: usize,
    ) -> RepoFuture<'_, Result<u64, StoreError>> {
        Box::pin(std::future::ready(Ok(0)))
    }
}

/// Backwards-compatible adapter delegating audit persistence to the co-located
/// [`ControlRepository`].
#[derive(Clone, Debug)]
pub struct ControlRepoAuditAdapter {
    repo: Arc<dyn ControlRepository>,
}

impl ControlRepoAuditAdapter {
    /// Wraps an existing [`ControlRepository`] as an embedded [`AuditStore`].
    #[must_use]
    pub fn new(repo: Arc<dyn ControlRepository>) -> Self {
        Self { repo }
    }
}

impl AuditStore for ControlRepoAuditAdapter {
    fn backend_name(&self) -> &'static str {
        "embedded"
    }

    fn is_external(&self) -> bool {
        false
    }

    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>> {
        // Shares backing DB with the control repository already checked by `/readyz`.
        Box::pin(std::future::ready(Ok(())))
    }

    fn record_audit<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        action: &'a str,
        actor: &'a str,
        at_unix_ms: u64,
        operation_id: Option<&'a str>,
        details: &'a Value,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>> {
        self.repo.record_audit(
            tenant,
            sandbox,
            action,
            actor,
            at_unix_ms,
            operation_id,
            details,
        )
    }

    fn append_event<'a>(
        &'a self,
        event: &'a AuditEvent,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>> {
        self.repo.record_audit(
            &event.tenant,
            &event.sandbox,
            &event.action,
            &event.actor,
            event.at_unix_ms,
            event.operation_id.as_deref(),
            &event.details,
        )
    }

    fn emit_background(&self, _event: AuditEvent) {
        // Embedded mode persists audit events directly inside ControlRepository transactions.
    }

    fn list_events<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<AuditEvent>, StoreError>> {
        let tenant_owned = tenant
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned);
        Box::pin(async move {
            let events = self.repo.audit_events().await?;
            Ok(match tenant_owned.as_deref() {
                Some(t) => events.into_iter().filter(|ev| ev.tenant == t).collect(),
                None => events,
            })
        })
    }

    fn prune_before(
        &self,
        _before_unix_ms: u64,
        _max_rows: usize,
    ) -> RepoFuture<'_, Result<u64, StoreError>> {
        // Embedded mode is pruned directly by `ControlRepository::prune_history`.
        Box::pin(std::future::ready(Ok(0)))
    }
}

enum SqliteAuditCmd {
    Ping {
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    Append {
        order: u64,
        event: AuditEvent,
        reply: Option<oneshot::Sender<Result<(), ControlError>>>,
    },
    Prune {
        before_unix_ms: u64,
        max_rows: usize,
        reply: oneshot::Sender<Result<u64, StoreError>>,
    },
}

struct SqliteAuditInner {
    path: PathBuf,
    cache: Arc<LockFreeMap<u64, Arc<AuditEvent>>>,
    next_order: AtomicU64,
    next_seq: AtomicU64,
    tx: Option<mpsc::Sender<SqliteAuditCmd>>,
    worker: Option<JoinHandle<()>>,
}

impl Drop for SqliteAuditInner {
    fn drop(&mut self) {
        let _ = self.tx.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// Physically isolated standalone SQLite audit/metering event store (`WAL` +
/// wait-free `papaya` read index + single-writer actor channel, zero `Mutex`).
#[derive(Clone)]
pub struct SqliteAuditStore {
    inner: Arc<SqliteAuditInner>,
}

impl fmt::Debug for SqliteAuditStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SqliteAuditStore")
            .field("path", &self.inner.path)
            .finish()
    }
}

impl SqliteAuditStore {
    /// Opens (or creates) a dedicated SQLite audit database at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the parent directory or SQLite file cannot
    /// be initialized or pre-loaded.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|error| {
                StoreError::Backend(format!(
                    "failed to create audit SQLite directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
        let conn = open_sqlite_audit_connection(&path)?;
        let cache = Arc::new(LockFreeMap::new());
        let mut max_order: u64 = 0;
        {
            let mut stmt = conn
                .prepare(
                    "SELECT order_seq, payload_json \
                     FROM mabox_external_audit_events \
                     ORDER BY order_seq ASC",
                )
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(sqlite_err)?;
            let pinned = cache.pin();
            for row in rows {
                let (order_i64, raw) = row.map_err(sqlite_err)?;
                let order = u64::try_from(order_i64).unwrap_or(0);
                max_order = max_order.max(order);
                let event: AuditEvent = serde_json::from_str(&raw).map_err(|error| {
                    StoreError::Backend(format!("corrupt audit event JSON in SQLite: {error}"))
                })?;
                pinned.insert(order, Arc::new(event));
            }
        }

        let (tx, mut rx) = mpsc::channel::<SqliteAuditCmd>(SQLITE_AUDIT_CHANNEL_CAPACITY);
        let worker_cache = Arc::clone(&cache);
        let worker = thread::Builder::new()
            .name("mabox-audit-sqlite".to_owned())
            .spawn(move || {
                while let Some(cmd) = rx.blocking_recv() {
                    match cmd {
                        SqliteAuditCmd::Ping { reply } => {
                            let res = conn
                                .query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                                .map(|_| ())
                                .map_err(sqlite_err);
                            let _ = reply.send(res);
                        }
                        SqliteAuditCmd::Append {
                            order,
                            event,
                            reply,
                        } => {
                            let res = sqlite_insert_audit(&conn, order, &event);
                            if let Some(reply) = reply {
                                let _ = reply.send(res);
                            }
                        }
                        SqliteAuditCmd::Prune {
                            before_unix_ms,
                            max_rows,
                            reply,
                        } => {
                            let res =
                                sqlite_prune_audit(&conn, &worker_cache, before_unix_ms, max_rows);
                            let _ = reply.send(res);
                        }
                    }
                }
            })
            .map_err(|error| {
                StoreError::Backend(format!("failed to spawn audit SQLite worker: {error}"))
            })?;

        Ok(Self {
            inner: Arc::new(SqliteAuditInner {
                path,
                cache,
                next_order: AtomicU64::new(max_order),
                next_seq: AtomicU64::new(max_order),
                tx: Some(tx),
                worker: Some(worker),
            }),
        })
    }

    /// Returns the path of this dedicated audit SQLite file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    fn alloc_order(&self) -> u64 {
        self.inner.next_order.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn alloc_event_id(&self) -> String {
        let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("audit-ext-{seq}")
    }

    fn sender(&self) -> Result<&mpsc::Sender<SqliteAuditCmd>, StoreError> {
        self.inner
            .tx
            .as_ref()
            .ok_or_else(|| StoreError::Backend("audit SQLite writer shut down".to_owned()))
    }
}

fn open_sqlite_audit_connection(path: &Path) -> Result<Connection, StoreError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(sqlite_err)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;\
         PRAGMA synchronous = NORMAL;\
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(sqlite_err)?;
    conn.execute_batch(SQLITE_AUDIT_SCHEMA_DDL)
        .map_err(sqlite_err)?;
    Ok(conn)
}

fn sqlite_insert_audit(
    conn: &Connection,
    order: u64,
    event: &AuditEvent,
) -> Result<(), ControlError> {
    let order_i64 = u64_to_i64(order, "audit.order_seq")?;
    let at_i64 = u64_to_i64(event.at_unix_ms, "audit.at_unix_ms")?;
    let payload_json = serde_json::to_string(event).map_err(|error| {
        ControlError::Store(StoreError::Backend(format!(
            "failed to serialize audit event: {error}"
        )))
    })?;
    conn.execute(
        "INSERT OR REPLACE INTO mabox_external_audit_events \
         (order_seq, event_id, at_unix_ms, tenant_id, sandbox_id, action, payload_json) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            order_i64,
            event.event_id,
            at_i64,
            event.tenant,
            event.sandbox,
            event.action,
            payload_json,
        ],
    )
    .map_err(|error| ControlError::Store(sqlite_err(error)))?;
    Ok(())
}

fn sqlite_prune_audit(
    conn: &Connection,
    cache: &LockFreeMap<u64, Arc<AuditEvent>>,
    before_unix_ms: u64,
    max_rows: usize,
) -> Result<u64, StoreError> {
    let limit = i64::try_from(max_rows.clamp(1, 50_000)).unwrap_or(50_000);
    let cutoff = i64::try_from(before_unix_ms).unwrap_or(i64::MAX);
    let mut stmt = conn
        .prepare(
            "SELECT order_seq FROM mabox_external_audit_events \
             WHERE at_unix_ms < ?1 \
             ORDER BY order_seq ASC \
             LIMIT ?2",
        )
        .map_err(sqlite_err)?;
    let rows = stmt
        .query_map(params![cutoff, limit], |row| row.get::<_, i64>(0))
        .map_err(sqlite_err)?;
    let mut to_delete: Vec<i64> = Vec::new();
    for row in rows {
        to_delete.push(row.map_err(sqlite_err)?);
    }
    drop(stmt);
    if to_delete.is_empty() {
        return Ok(0);
    }
    let tx = conn.unchecked_transaction().map_err(sqlite_err)?;
    {
        let mut del = tx
            .prepare("DELETE FROM mabox_external_audit_events WHERE order_seq = ?1")
            .map_err(sqlite_err)?;
        for order_i64 in &to_delete {
            del.execute(params![order_i64]).map_err(sqlite_err)?;
        }
    }
    tx.commit().map_err(sqlite_err)?;

    let pinned = cache.pin();
    for order_i64 in &to_delete {
        if let Ok(order_u64) = u64::try_from(*order_i64) {
            pinned.remove(&order_u64);
        }
    }
    Ok(u64::try_from(to_delete.len()).unwrap_or(u64::MAX))
}

impl AuditStore for SqliteAuditStore {
    fn backend_name(&self) -> &'static str {
        "audit-sqlite"
    }

    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            let tx = self.sender()?.clone();
            let (reply, rx) = oneshot::channel();
            tx.send(SqliteAuditCmd::Ping { reply })
                .await
                .map_err(|_| StoreError::Backend("audit SQLite worker closed".to_owned()))?;
            rx.await
                .map_err(|_| StoreError::Backend("audit SQLite worker dropped reply".to_owned()))?
        })
    }

    fn record_audit<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        action: &'a str,
        actor: &'a str,
        at_unix_ms: u64,
        operation_id: Option<&'a str>,
        details: &'a Value,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>> {
        let event = AuditEvent {
            event_id: self.alloc_event_id(),
            at_unix_ms,
            tenant: tenant.to_owned(),
            sandbox: sandbox.to_owned(),
            action: action.to_owned(),
            actor: actor.to_owned(),
            operation_id: operation_id.map(str::to_owned),
            details: details.clone(),
        };
        Box::pin(async move { self.append_event(&event).await })
    }

    fn append_event<'a>(
        &'a self,
        event: &'a AuditEvent,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>> {
        let mut event = event.clone();
        if event.event_id.trim().is_empty() {
            event.event_id = self.alloc_event_id();
        }
        Box::pin(async move {
            let tx = self.sender().map_err(ControlError::Store)?.clone();
            let order = self.alloc_order();
            let (reply, rx) = oneshot::channel();
            tx.send(SqliteAuditCmd::Append {
                order,
                event: event.clone(),
                reply: Some(reply),
            })
            .await
            .map_err(|_| {
                ControlError::Store(StoreError::Backend("audit SQLite worker closed".to_owned()))
            })?;
            rx.await.map_err(|_| {
                ControlError::Store(StoreError::Backend(
                    "audit SQLite worker dropped reply".to_owned(),
                ))
            })??;
            self.inner
                .cache
                .pin()
                .insert(order, Arc::new(event.clone()));
            Ok(event)
        })
    }

    fn emit_background(&self, mut event: AuditEvent) {
        if event.event_id.trim().is_empty() {
            event.event_id = self.alloc_event_id();
        }
        let order = self.alloc_order();
        self.inner
            .cache
            .pin()
            .insert(order, Arc::new(event.clone()));
        let Ok(tx) = self.sender() else {
            return;
        };
        let cmd = SqliteAuditCmd::Append {
            order,
            event,
            reply: None,
        };
        match tx.try_send(cmd) {
            Err(mpsc::error::TrySendError::Full(cmd)) => {
                let tx = tx.clone();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = tx.send(cmd).await;
                    });
                } else {
                    let _ = tx.blocking_send(cmd);
                }
            }
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    fn list_events<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<AuditEvent>, StoreError>> {
        let filter = tenant.map(str::trim).filter(|t| !t.is_empty());
        let pinned = self.inner.cache.pin();
        let mut entries: Vec<(u64, AuditEvent)> = pinned
            .iter()
            .filter(|(_, ev)| filter.is_none_or(|t| ev.tenant == t))
            .map(|(order, ev)| (*order, (**ev).clone()))
            .collect();
        entries.sort_by_key(|(order, _)| *order);
        let events = entries.into_iter().map(|(_, ev)| ev).collect();
        Box::pin(std::future::ready(Ok(events)))
    }

    fn prune_before(
        &self,
        before_unix_ms: u64,
        max_rows: usize,
    ) -> RepoFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            let tx = self.sender()?.clone();
            let (reply, rx) = oneshot::channel();
            tx.send(SqliteAuditCmd::Prune {
                before_unix_ms,
                max_rows,
                reply,
            })
            .await
            .map_err(|_| StoreError::Backend("audit SQLite worker closed".to_owned()))?;
            rx.await
                .map_err(|_| StoreError::Backend("audit SQLite worker dropped reply".to_owned()))?
        })
    }
}

struct PostgresAuditBackend {
    dsn: String,
    max_connections: usize,
    pool: OnceLock<Pool>,
    schema_ready: AtomicBool,
    next_seq: AtomicU64,
}

/// Physically isolated standalone `PostgreSQL` audit/metering event store with
/// its own `deadpool-postgres` pool and DSN (`MABOX_AUDIT_DATABASE_DSN`).
#[derive(Clone)]
pub struct PostgresAuditStore {
    inner: Arc<PostgresAuditBackend>,
}

impl fmt::Debug for PostgresAuditStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PostgresAuditStore")
            .field("dsn", &"[REDACTED]")
            .field("max_connections", &self.inner.max_connections)
            .finish()
    }
}

impl PostgresAuditStore {
    /// Creates an isolated `PostgreSQL` audit store from a connection string.
    #[must_use]
    pub fn new(dsn: impl Into<String>) -> Self {
        let max_connections = std::env::var("MABOX_AUDIT_DATABASE_MAX_CONNECTIONS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_AUDIT_PG_POOL_MAX);
        Self::with_max_connections(dsn, max_connections)
    }

    /// Creates an isolated `PostgreSQL` audit store with an explicit pool cap.
    #[must_use]
    pub fn with_max_connections(dsn: impl Into<String>, max_connections: usize) -> Self {
        Self {
            inner: Arc::new(PostgresAuditBackend {
                dsn: dsn.into(),
                max_connections: max_connections.max(1),
                pool: OnceLock::new(),
                schema_ready: AtomicBool::new(false),
                next_seq: AtomicU64::new(0),
            }),
        }
    }

    fn alloc_event_id(&self) -> String {
        let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("audit-ext-{}-{seq}", crate::unix_now_ms())
    }

    fn build_pool(&self) -> Result<&Pool, StoreError> {
        if let Some(pool) = self.inner.pool.get() {
            return Ok(pool);
        }
        let (driver_dsn, tls_connector) = build_postgres_tls(&self.inner.dsn)?;
        let pg_config: Config = driver_dsn.parse().map_err(pg_err)?;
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
                StoreError::Backend(format!("audit PostgreSQL pool build failed: {error}"))
            })?;
        let _ = self.inner.pool.set(pool);
        Ok(self.inner.pool.get().expect("pool was just initialized"))
    }

    async fn get_client(&self) -> Result<deadpool_postgres::Client, StoreError> {
        let pool = self.build_pool()?;
        let client = pool
            .get()
            .await
            .map_err(|error| StoreError::Backend(format!("audit PostgreSQL connect: {error}")))?;
        if !self.inner.schema_ready.load(Ordering::Acquire) {
            client
                .batch_execute(PG_AUDIT_SCHEMA_DDL)
                .await
                .map_err(pg_err)?;
            self.inner.schema_ready.store(true, Ordering::Release);
        }
        Ok(client)
    }

    async fn insert_event_async(&self, event: &AuditEvent) -> Result<AuditEvent, ControlError> {
        let client = self.get_client().await.map_err(ControlError::Store)?;
        let at_i64 = u64_to_i64(event.at_unix_ms, "audit.at_unix_ms")?;
        let stmt = client
            .prepare_cached(
                "INSERT INTO mabox_external_audit_events \
                 (event_id, at_unix_ms, tenant_id, sandbox_id, action, payload) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .await
            .map_err(|error| ControlError::Store(pg_err(error)))?;
        client
            .execute(
                &stmt,
                &[
                    &event.event_id,
                    &at_i64,
                    &event.tenant,
                    &event.sandbox,
                    &event.action,
                    &Json(event),
                ],
            )
            .await
            .map_err(|error| ControlError::Store(pg_err(error)))?;
        Ok(event.clone())
    }
}

impl AuditStore for PostgresAuditStore {
    fn backend_name(&self) -> &'static str {
        "audit-postgres"
    }

    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            let client = self.get_client().await?;
            client.simple_query("SELECT 1").await.map_err(pg_err)?;
            Ok(())
        })
    }

    fn record_audit<'a>(
        &'a self,
        tenant: &'a str,
        sandbox: &'a str,
        action: &'a str,
        actor: &'a str,
        at_unix_ms: u64,
        operation_id: Option<&'a str>,
        details: &'a Value,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>> {
        let event = AuditEvent {
            event_id: self.alloc_event_id(),
            at_unix_ms,
            tenant: tenant.to_owned(),
            sandbox: sandbox.to_owned(),
            action: action.to_owned(),
            actor: actor.to_owned(),
            operation_id: operation_id.map(str::to_owned),
            details: details.clone(),
        };
        Box::pin(async move { self.insert_event_async(&event).await })
    }

    fn append_event<'a>(
        &'a self,
        event: &'a AuditEvent,
    ) -> RepoFuture<'a, Result<AuditEvent, ControlError>> {
        let mut event = event.clone();
        if event.event_id.trim().is_empty() {
            event.event_id = self.alloc_event_id();
        }
        Box::pin(async move { self.insert_event_async(&event).await })
    }

    fn emit_background(&self, mut event: AuditEvent) {
        if event.event_id.trim().is_empty() {
            event.event_id = self.alloc_event_id();
        }
        let store = self.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(error) = store.insert_event_async(&event).await {
                    eprintln!("mabox audit-postgres background emit failed: {error}");
                }
            });
        }
    }

    fn list_events<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<AuditEvent>, StoreError>> {
        let filter = tenant
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned);
        Box::pin(async move {
            let client = self.get_client().await?;
            let rows = if let Some(t) = filter {
                let stmt = client
                    .prepare_cached(
                        "SELECT payload FROM mabox_external_audit_events \
                         WHERE tenant_id = $1 \
                         ORDER BY order_seq ASC",
                    )
                    .await
                    .map_err(pg_err)?;
                client.query(&stmt, &[&t]).await.map_err(pg_err)?
            } else {
                let stmt = client
                    .prepare_cached(
                        "SELECT payload FROM mabox_external_audit_events \
                         ORDER BY order_seq ASC",
                    )
                    .await
                    .map_err(pg_err)?;
                client.query(&stmt, &[]).await.map_err(pg_err)?
            };
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let payload: Json<AuditEvent> = row.try_get(0).map_err(pg_err)?;
                out.push(payload.0);
            }
            Ok(out)
        })
    }

    fn prune_before(
        &self,
        before_unix_ms: u64,
        max_rows: usize,
    ) -> RepoFuture<'_, Result<u64, StoreError>> {
        let limit = i64::try_from(max_rows.clamp(1, 50_000)).unwrap_or(50_000);
        let cutoff = i64::try_from(before_unix_ms).unwrap_or(i64::MAX);
        Box::pin(async move {
            let client = self.get_client().await?;
            let stmt = client
                .prepare_cached(
                    "WITH aged AS (\
                        SELECT order_seq FROM mabox_external_audit_events \
                        WHERE at_unix_ms < $1 \
                        ORDER BY order_seq ASC \
                        LIMIT $2\
                    ) \
                    DELETE FROM mabox_external_audit_events \
                    WHERE order_seq IN (SELECT order_seq FROM aged)",
                )
                .await
                .map_err(pg_err)?;
            let deleted = client
                .execute(&stmt, &[&cutoff, &limit])
                .await
                .map_err(pg_err)?;
            Ok(deleted)
        })
    }
}

fn sqlite_err(error: impl fmt::Display) -> StoreError {
    StoreError::Backend(format!("audit SQLite error: {error}"))
}

fn pg_err(error: impl fmt::Display) -> StoreError {
    StoreError::Backend(format!("audit PostgreSQL error: {error}"))
}

fn u64_to_i64(value: u64, field: &str) -> Result<i64, ControlError> {
    i64::try_from(value)
        .map_err(|_| ControlError::InvalidSpec(format!("{field} overflows signed 64-bit integer")))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{AuditStore, AuditStoreMode, DisabledAuditStore, SqliteAuditStore};
    use crate::unix_now_ms;

    #[test]
    fn parses_audit_store_modes() {
        assert_eq!(
            AuditStoreMode::parse(None).expect("none"),
            AuditStoreMode::Auto
        );
        assert_eq!(
            AuditStoreMode::parse(Some("disabled")).expect("disabled"),
            AuditStoreMode::Disabled
        );
        assert_eq!(
            AuditStoreMode::parse(Some("off")).expect("off"),
            AuditStoreMode::Disabled
        );
        assert_eq!(
            AuditStoreMode::parse(Some("sqlite")).expect("sqlite"),
            AuditStoreMode::Sqlite
        );
        assert_eq!(
            AuditStoreMode::parse(Some("postgres")).expect("pg"),
            AuditStoreMode::Postgres
        );
        assert_eq!(
            AuditStoreMode::parse(Some("embedded")).expect("embedded"),
            AuditStoreMode::Embedded
        );
        assert!(AuditStoreMode::parse(Some("invalid")).is_err());
    }

    #[tokio::test]
    async fn disabled_audit_store_is_noop_for_sink_and_reads() {
        let store = DisabledAuditStore;
        assert!(!store.is_enabled());
        assert!(store.is_external());
        assert_eq!(store.backend_name(), "disabled");
        store.check_ready().await.expect("ready");
        let ev = store
            .record_audit("acme", "sb-1", "test", "actor", 1_000, None, &json!({}))
            .await
            .expect("record");
        assert_eq!(ev.event_id, "audit-disabled");
        store.emit_background(ev);
        assert_eq!(store.list_events(None).await.expect("list").len(), 0);
        assert_eq!(store.prune_before(2_000, 100).await.expect("prune"), 0);
    }

    #[tokio::test]
    async fn sqlite_audit_store_persists_lists_prunes_and_reopens_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-audit-sqlite-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("audit.db");

        let store = SqliteAuditStore::open(&db_path).expect("open");
        assert!(store.is_enabled());
        assert!(store.is_external());
        assert_eq!(store.backend_name(), "audit-sqlite");
        store.check_ready().await.expect("ready");

        let e1 = store
            .record_audit(
                "acme",
                "sb-1",
                "sandbox.create.requested",
                "control-plane",
                1_000,
                Some("op-1"),
                &json!({"ok": true}),
            )
            .await
            .expect("e1");
        let e2 = store
            .record_audit(
                "beta",
                "sb-2",
                "metering.telemetry",
                "node-agent",
                5_000,
                None,
                &json!({"proxy_egress_bytes": 4096}),
            )
            .await
            .expect("e2");
        assert_ne!(e1.event_id, e2.event_id);

        assert_eq!(store.list_events(None).await.expect("all").len(), 2);
        let acme_only = store.list_events(Some("acme")).await.expect("acme");
        assert_eq!(acme_only.len(), 1);
        assert_eq!(acme_only[0].sandbox, "sb-1");

        // Reopen from disk to confirm durability.
        drop(store);
        let reopened = SqliteAuditStore::open(&db_path).expect("reopen");
        let loaded = reopened.list_events(None).await.expect("reopened list");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].action, "sandbox.create.requested");
        assert_eq!(loaded[1].action, "metering.telemetry");

        // Prune events older than 3_000 -> removes e1 only.
        let pruned = reopened.prune_before(3_000, 100).await.expect("prune");
        assert_eq!(pruned, 1);
        let after_prune = reopened.list_events(None).await.expect("after prune");
        assert_eq!(after_prune.len(), 1);
        assert_eq!(after_prune[0].tenant, "beta");

        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
