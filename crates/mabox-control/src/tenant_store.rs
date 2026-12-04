//! Isolated tenant/identity persistence boundary decoupled from the
//! cluster orchestration control-plane store ([`crate::ControlRepository`]).
//!
//! Analogous to Kubernetes keeping cluster orchestration state in `etcd` while
//! externalizing tenant credentials and identity into an optional auth/business
//! database:
//!
//! - [`DisabledTenantStore`] (`MABOX_TENANT_STORE=disabled|off|none`): pure
//!   single-tenant or external-IdP/JWT deployments with zero tenant-plane DB.
//! - [`SqliteTenantStore`] (`MABOX_TENANT_SQLITE_PATH` or
//!   `MABOX_TENANT_STORE=sqlite`): physically separate single-file SQLite DB
//!   (`WAL` + lock-free `papaya` read cache + single-writer actor, zero `Mutex`).
//! - [`PostgresTenantStore`] (`MABOX_TENANT_DATABASE_DSN` or
//!   `MABOX_TENANT_STORE=postgres`): physically separate `PostgreSQL` database
//!   and `deadpool-postgres` pool containing only tenant-plane tables.
//! - [`ControlRepoTenantAdapter`] (`MABOX_TENANT_STORE=embedded`, default when
//!   no dedicated tenant store is configured): backwards-compatible co-located
//!   adapter delegating to [`crate::ControlRepository`].

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};

use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use papaya::HashMap as LockFreeMap;
use rusqlite::{Connection, OpenFlags, params};
use tokio::sync::{mpsc, oneshot};
use tokio_postgres::Config;
use tokio_postgres::types::Json;

use crate::{
    ApiKeyRecord, ControlError, ControlRepository, RepoFuture, StoreError, build_postgres_tls,
    validate_api_key_record,
};

const DEFAULT_TENANT_PG_POOL_MAX: usize = 16;
const SQLITE_TENANT_CHANNEL_CAPACITY: usize = 256;

const SQLITE_TENANT_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_tenant_api_keys (\
    key_id TEXT PRIMARY KEY,\
    tenant_id TEXT NOT NULL,\
    role TEXT NOT NULL,\
    created_unix_ms INTEGER NOT NULL,\
    payload_json TEXT NOT NULL\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_tenant_api_keys_tenant \
    ON mabox_tenant_api_keys (tenant_id);";

const PG_TENANT_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_tenant_api_keys (\
    key_id TEXT PRIMARY KEY,\
    tenant_id TEXT NOT NULL,\
    role TEXT NOT NULL,\
    created_unix_ms BIGINT NOT NULL,\
    payload JSONB COMPRESSION lz4 NOT NULL\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_tenant_api_keys_tenant \
    ON mabox_tenant_api_keys (tenant_id);";

/// Configured persistence mode for the optional tenant/identity store.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TenantStoreMode {
    /// Automatically selects `Postgres` if `MABOX_TENANT_DATABASE_DSN` is set,
    /// `Sqlite` if `MABOX_TENANT_SQLITE_PATH` is set, or `Embedded` otherwise.
    #[default]
    Auto,
    /// Backwards-compatible co-located adapter delegating to [`ControlRepository`].
    Embedded,
    /// Physically separate standalone SQLite database file.
    Sqlite,
    /// Physically separate standalone `PostgreSQL` database and pool.
    Postgres,
    /// Completely disabled (single-tenant or external JWT/IdP auth only).
    Disabled,
}

impl TenantStoreMode {
    /// Parses `MABOX_TENANT_STORE` (`auto`, `embedded`, `sqlite`, `postgres`,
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
                "unsupported MABOX_TENANT_STORE={other:?}; use auto, embedded, sqlite, postgres, or disabled"
            )),
        }
    }
}

/// Asynchronous persistence boundary for tenant-plane identity & API key state,
/// completely decoupled from cluster orchestration storage.
pub trait TenantStore: Send + Sync + fmt::Debug {
    /// Short identifier of this tenant-store backend (e.g. `"disabled"`,
    /// `"tenant-sqlite"`, `"tenant-postgres"`, `"embedded"`).
    fn backend_name(&self) -> &'static str;

    /// Returns `false` when the built-in tenant key store is disabled.
    fn is_enabled(&self) -> bool {
        true
    }

    /// Checks readiness of this tenant store independently of the control plane.
    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>>;

    /// Persists a new scoped API key record (hash-only).
    fn create_api_key<'a>(
        &'a self,
        record: &'a ApiKeyRecord,
    ) -> RepoFuture<'a, Result<ApiKeyRecord, ControlError>>;

    /// Looks up one API key record by `key_id`.
    fn get_api_key<'a>(
        &'a self,
        key_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>>;

    /// Lists persisted API key records, optionally filtered by `tenant`.
    fn list_api_keys<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<ApiKeyRecord>, ControlError>>;

    /// Revokes and removes a persisted API key record by `key_id`.
    fn revoke_api_key<'a>(
        &'a self,
        key_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>>;
}

/// No-op tenant store for single-tenant or external-IdP/JWT deployments where
/// the control plane holds zero tenant credential tables.
#[derive(Clone, Copy, Debug, Default)]
pub struct DisabledTenantStore;

impl TenantStore for DisabledTenantStore {
    fn backend_name(&self) -> &'static str {
        "disabled"
    }

    fn is_enabled(&self) -> bool {
        false
    }

    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn create_api_key<'a>(
        &'a self,
        _record: &'a ApiKeyRecord,
    ) -> RepoFuture<'a, Result<ApiKeyRecord, ControlError>> {
        Box::pin(std::future::ready(Err(ControlError::InvalidSpec(
            "tenant key store is disabled (MABOX_TENANT_STORE=disabled)".to_owned(),
        ))))
    }

    fn get_api_key<'a>(
        &'a self,
        _key_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    fn list_api_keys<'a>(
        &'a self,
        _tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<ApiKeyRecord>, ControlError>> {
        Box::pin(std::future::ready(Ok(Vec::new())))
    }

    fn revoke_api_key<'a>(
        &'a self,
        _key_id: &'a str,
        _now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        Box::pin(std::future::ready(Err(ControlError::InvalidSpec(
            "tenant key store is disabled (MABOX_TENANT_STORE=disabled)".to_owned(),
        ))))
    }
}

/// Backwards-compatible adapter delegating tenant API key persistence to the
/// co-located [`ControlRepository`].
#[derive(Clone, Debug)]
pub struct ControlRepoTenantAdapter {
    repo: Arc<dyn ControlRepository>,
}

impl ControlRepoTenantAdapter {
    /// Wraps an existing [`ControlRepository`] as an embedded [`TenantStore`].
    #[must_use]
    pub fn new(repo: Arc<dyn ControlRepository>) -> Self {
        Self { repo }
    }
}

impl TenantStore for ControlRepoTenantAdapter {
    fn backend_name(&self) -> &'static str {
        "embedded"
    }

    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>> {
        // Shares backing DB with the control repository already checked by `/readyz`.
        Box::pin(std::future::ready(Ok(())))
    }

    fn create_api_key<'a>(
        &'a self,
        record: &'a ApiKeyRecord,
    ) -> RepoFuture<'a, Result<ApiKeyRecord, ControlError>> {
        self.repo.create_api_key(record)
    }

    fn get_api_key<'a>(
        &'a self,
        key_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        self.repo.get_api_key(key_id)
    }

    fn list_api_keys<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<ApiKeyRecord>, ControlError>> {
        self.repo.list_api_keys(tenant)
    }

    fn revoke_api_key<'a>(
        &'a self,
        key_id: &'a str,
        now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        self.repo.revoke_api_key(key_id, now_unix_ms)
    }
}

enum SqliteTenantCmd {
    Ping {
        reply: oneshot::Sender<Result<(), StoreError>>,
    },
    Create {
        record: ApiKeyRecord,
        reply: oneshot::Sender<Result<ApiKeyRecord, ControlError>>,
    },
    Revoke {
        key_id: String,
        reply: oneshot::Sender<Result<Option<ApiKeyRecord>, ControlError>>,
    },
}

struct SqliteTenantInner {
    path: PathBuf,
    cache: Arc<LockFreeMap<String, ApiKeyRecord>>,
    tx: Option<mpsc::Sender<SqliteTenantCmd>>,
    worker: Option<JoinHandle<()>>,
}

impl Drop for SqliteTenantInner {
    fn drop(&mut self) {
        let _ = self.tx.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// Physically isolated standalone SQLite tenant-key store (`WAL` + wait-free
/// `papaya` read index + single-writer actor channel, zero `Mutex`).
#[derive(Clone)]
pub struct SqliteTenantStore {
    inner: Arc<SqliteTenantInner>,
}

impl fmt::Debug for SqliteTenantStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SqliteTenantStore")
            .field("path", &self.inner.path)
            .finish()
    }
}

impl SqliteTenantStore {
    /// Opens (or creates) a dedicated SQLite tenant database at `path`.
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
                    "failed to create tenant SQLite directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
        let conn = open_sqlite_tenant_connection(&path)?;
        let cache = Arc::new(LockFreeMap::new());
        {
            let mut stmt = conn
                .prepare("SELECT payload_json FROM mabox_tenant_api_keys")
                .map_err(sqlite_err)?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .map_err(sqlite_err)?;
            let pinned = cache.pin();
            for row in rows {
                let raw = row.map_err(sqlite_err)?;
                let record: ApiKeyRecord = serde_json::from_str(&raw).map_err(|error| {
                    StoreError::Backend(format!("corrupt tenant API key JSON in SQLite: {error}"))
                })?;
                pinned.insert(record.key_id.clone(), record);
            }
        }

        let (tx, mut rx) = mpsc::channel::<SqliteTenantCmd>(SQLITE_TENANT_CHANNEL_CAPACITY);
        let worker_cache = Arc::clone(&cache);
        let worker = thread::Builder::new()
            .name("mabox-tenant-sqlite".to_owned())
            .spawn(move || {
                while let Some(cmd) = rx.blocking_recv() {
                    match cmd {
                        SqliteTenantCmd::Ping { reply } => {
                            let res = conn
                                .query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                                .map(|_| ())
                                .map_err(sqlite_err);
                            let _ = reply.send(res);
                        }
                        SqliteTenantCmd::Create { record, reply } => {
                            let res = sqlite_create_api_key(&conn, &worker_cache, &record);
                            let _ = reply.send(res);
                        }
                        SqliteTenantCmd::Revoke { key_id, reply } => {
                            let res = sqlite_revoke_api_key(&conn, &worker_cache, &key_id);
                            let _ = reply.send(res);
                        }
                    }
                }
            })
            .map_err(|error| {
                StoreError::Backend(format!("failed to spawn tenant SQLite worker: {error}"))
            })?;

        Ok(Self {
            inner: Arc::new(SqliteTenantInner {
                path,
                cache,
                tx: Some(tx),
                worker: Some(worker),
            }),
        })
    }

    /// Returns the path of this dedicated tenant SQLite file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    fn sender(&self) -> Result<&mpsc::Sender<SqliteTenantCmd>, StoreError> {
        self.inner
            .tx
            .as_ref()
            .ok_or_else(|| StoreError::Backend("tenant SQLite writer shut down".to_owned()))
    }
}

fn open_sqlite_tenant_connection(path: &Path) -> Result<Connection, StoreError> {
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
    conn.execute_batch(SQLITE_TENANT_SCHEMA_DDL)
        .map_err(sqlite_err)?;
    Ok(conn)
}

fn sqlite_create_api_key(
    conn: &Connection,
    cache: &LockFreeMap<String, ApiKeyRecord>,
    record: &ApiKeyRecord,
) -> Result<ApiKeyRecord, ControlError> {
    validate_api_key_record(record)?;
    if cache.pin().contains_key(&record.key_id) {
        return Err(ControlError::InvalidNodeState(format!(
            "api key {} already exists",
            record.key_id
        )));
    }
    let created_i64 = u64_to_i64(record.created_unix_ms, "api_key.created_unix_ms")?;
    let payload_json = serde_json::to_string(record).map_err(|error| {
        ControlError::Store(StoreError::Backend(format!(
            "failed to serialize API key: {error}"
        )))
    })?;
    let inserted = conn
        .execute(
            "INSERT OR IGNORE INTO mabox_tenant_api_keys \
             (key_id, tenant_id, role, created_unix_ms, payload_json) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                record.key_id,
                record.tenant,
                record.role.as_str(),
                created_i64,
                payload_json
            ],
        )
        .map_err(|error| ControlError::Store(sqlite_err(error)))?;
    if inserted == 0 {
        return Err(ControlError::InvalidNodeState(format!(
            "api key {} already exists",
            record.key_id
        )));
    }
    cache.pin().insert(record.key_id.clone(), record.clone());
    Ok(record.clone())
}

fn sqlite_revoke_api_key(
    conn: &Connection,
    cache: &LockFreeMap<String, ApiKeyRecord>,
    key_id: &str,
) -> Result<Option<ApiKeyRecord>, ControlError> {
    let existing = cache.pin().get(key_id).cloned();
    let Some(mut removed) = existing else {
        return Ok(None);
    };
    conn.execute(
        "DELETE FROM mabox_tenant_api_keys WHERE key_id = ?1",
        params![key_id],
    )
    .map_err(|error| ControlError::Store(sqlite_err(error)))?;
    cache.pin().remove(key_id);
    removed.revoked = true;
    Ok(Some(removed))
}

impl TenantStore for SqliteTenantStore {
    fn backend_name(&self) -> &'static str {
        "tenant-sqlite"
    }

    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            let tx = self.sender()?.clone();
            let (reply, rx) = oneshot::channel();
            tx.send(SqliteTenantCmd::Ping { reply })
                .await
                .map_err(|_| StoreError::Backend("tenant SQLite worker closed".to_owned()))?;
            rx.await
                .map_err(|_| StoreError::Backend("tenant SQLite worker dropped reply".to_owned()))?
        })
    }

    fn create_api_key<'a>(
        &'a self,
        record: &'a ApiKeyRecord,
    ) -> RepoFuture<'a, Result<ApiKeyRecord, ControlError>> {
        let record = record.clone();
        Box::pin(async move {
            let tx = self.sender().map_err(ControlError::Store)?.clone();
            let (reply, rx) = oneshot::channel();
            tx.send(SqliteTenantCmd::Create { record, reply })
                .await
                .map_err(|_| {
                    ControlError::Store(StoreError::Backend(
                        "tenant SQLite worker closed".to_owned(),
                    ))
                })?;
            rx.await.map_err(|_| {
                ControlError::Store(StoreError::Backend(
                    "tenant SQLite worker dropped reply".to_owned(),
                ))
            })?
        })
    }

    fn get_api_key<'a>(
        &'a self,
        key_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        let hit = self.inner.cache.pin().get(key_id).cloned();
        Box::pin(std::future::ready(Ok(hit)))
    }

    fn list_api_keys<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<ApiKeyRecord>, ControlError>> {
        let filter = tenant.map(str::trim).filter(|t| !t.is_empty());
        let pinned = self.inner.cache.pin();
        let mut keys: Vec<ApiKeyRecord> = pinned
            .values()
            .filter(|rec| filter.is_none_or(|t| rec.tenant == t))
            .cloned()
            .collect();
        keys.sort_by(|a, b| {
            b.created_unix_ms
                .cmp(&a.created_unix_ms)
                .then_with(|| a.key_id.cmp(&b.key_id))
        });
        Box::pin(std::future::ready(Ok(keys)))
    }

    fn revoke_api_key<'a>(
        &'a self,
        key_id: &'a str,
        _now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        let key_id = key_id.to_owned();
        Box::pin(async move {
            let tx = self.sender().map_err(ControlError::Store)?.clone();
            let (reply, rx) = oneshot::channel();
            tx.send(SqliteTenantCmd::Revoke { key_id, reply })
                .await
                .map_err(|_| {
                    ControlError::Store(StoreError::Backend(
                        "tenant SQLite worker closed".to_owned(),
                    ))
                })?;
            rx.await.map_err(|_| {
                ControlError::Store(StoreError::Backend(
                    "tenant SQLite worker dropped reply".to_owned(),
                ))
            })?
        })
    }
}

struct PostgresTenantBackend {
    dsn: String,
    max_connections: usize,
    pool: OnceLock<Pool>,
    schema_ready: AtomicBool,
}

/// Physically isolated standalone `PostgreSQL` tenant-key store with its own
/// `deadpool-postgres` connection pool and DSN (`MABOX_TENANT_DATABASE_DSN`).
#[derive(Clone)]
pub struct PostgresTenantStore {
    inner: Arc<PostgresTenantBackend>,
}

impl fmt::Debug for PostgresTenantStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PostgresTenantStore")
            .field("dsn", &"[REDACTED]")
            .field("max_connections", &self.inner.max_connections)
            .finish()
    }
}

impl PostgresTenantStore {
    /// Creates an isolated `PostgreSQL` tenant store from a connection string.
    #[must_use]
    pub fn new(dsn: impl Into<String>) -> Self {
        let max_connections = std::env::var("MABOX_TENANT_DATABASE_MAX_CONNECTIONS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_TENANT_PG_POOL_MAX);
        Self::with_max_connections(dsn, max_connections)
    }

    /// Creates an isolated `PostgreSQL` tenant store with an explicit pool cap.
    #[must_use]
    pub fn with_max_connections(dsn: impl Into<String>, max_connections: usize) -> Self {
        Self {
            inner: Arc::new(PostgresTenantBackend {
                dsn: dsn.into(),
                max_connections: max_connections.max(1),
                pool: OnceLock::new(),
                schema_ready: AtomicBool::new(false),
            }),
        }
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
                StoreError::Backend(format!("tenant PostgreSQL pool build failed: {error}"))
            })?;
        let _ = self.inner.pool.set(pool);
        Ok(self.inner.pool.get().expect("pool was just initialized"))
    }

    async fn get_client(&self) -> Result<deadpool_postgres::Client, StoreError> {
        let pool = self.build_pool()?;
        let client = pool
            .get()
            .await
            .map_err(|error| StoreError::Backend(format!("tenant PostgreSQL connect: {error}")))?;
        if !self.inner.schema_ready.load(Ordering::Acquire) {
            client
                .batch_execute(PG_TENANT_SCHEMA_DDL)
                .await
                .map_err(pg_err)?;
            self.inner.schema_ready.store(true, Ordering::Release);
        }
        Ok(client)
    }
}

impl TenantStore for PostgresTenantStore {
    fn backend_name(&self) -> &'static str {
        "tenant-postgres"
    }

    fn check_ready(&self) -> RepoFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            let client = self.get_client().await?;
            client.simple_query("SELECT 1").await.map_err(pg_err)?;
            Ok(())
        })
    }

    fn create_api_key<'a>(
        &'a self,
        record: &'a ApiKeyRecord,
    ) -> RepoFuture<'a, Result<ApiKeyRecord, ControlError>> {
        let record = record.clone();
        Box::pin(async move {
            validate_api_key_record(&record)?;
            let client = self.get_client().await.map_err(ControlError::Store)?;
            let created_i64 = u64_to_i64(record.created_unix_ms, "api_key.created_unix_ms")?;
            let stmt = client
                .prepare_cached(
                    "INSERT INTO mabox_tenant_api_keys \
                     (key_id, tenant_id, role, created_unix_ms, payload) \
                     VALUES ($1, $2, $3, $4, $5) \
                     ON CONFLICT (key_id) DO NOTHING",
                )
                .await
                .map_err(|error| ControlError::Store(pg_err(error)))?;
            let affected = client
                .execute(
                    &stmt,
                    &[
                        &record.key_id,
                        &record.tenant,
                        &record.role.as_str(),
                        &created_i64,
                        &Json(&record),
                    ],
                )
                .await
                .map_err(|error| ControlError::Store(pg_err(error)))?;
            if affected == 0 {
                return Err(ControlError::InvalidNodeState(format!(
                    "api key {} already exists",
                    record.key_id
                )));
            }
            Ok(record)
        })
    }

    fn get_api_key<'a>(
        &'a self,
        key_id: &'a str,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        let key_id = key_id.to_owned();
        Box::pin(async move {
            let client = self.get_client().await.map_err(ControlError::Store)?;
            let stmt = client
                .prepare_cached("SELECT payload FROM mabox_tenant_api_keys WHERE key_id = $1")
                .await
                .map_err(|error| ControlError::Store(pg_err(error)))?;
            let row = client
                .query_opt(&stmt, &[&key_id])
                .await
                .map_err(|error| ControlError::Store(pg_err(error)))?;
            row.map(|r| {
                let payload: Json<ApiKeyRecord> = r
                    .try_get(0)
                    .map_err(|error| ControlError::Store(pg_err(error)))?;
                Ok(payload.0)
            })
            .transpose()
        })
    }

    fn list_api_keys<'a>(
        &'a self,
        tenant: Option<&'a str>,
    ) -> RepoFuture<'a, Result<Vec<ApiKeyRecord>, ControlError>> {
        let filter = tenant
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned);
        Box::pin(async move {
            let client = self.get_client().await.map_err(ControlError::Store)?;
            let rows = if let Some(t) = filter {
                let stmt = client
                    .prepare_cached(
                        "SELECT payload FROM mabox_tenant_api_keys \
                         WHERE tenant_id = $1 \
                         ORDER BY created_unix_ms DESC, key_id ASC",
                    )
                    .await
                    .map_err(|error| ControlError::Store(pg_err(error)))?;
                client
                    .query(&stmt, &[&t])
                    .await
                    .map_err(|error| ControlError::Store(pg_err(error)))?
            } else {
                let stmt = client
                    .prepare_cached(
                        "SELECT payload FROM mabox_tenant_api_keys \
                         ORDER BY created_unix_ms DESC, key_id ASC",
                    )
                    .await
                    .map_err(|error| ControlError::Store(pg_err(error)))?;
                client
                    .query(&stmt, &[])
                    .await
                    .map_err(|error| ControlError::Store(pg_err(error)))?
            };
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let payload: Json<ApiKeyRecord> = row
                    .try_get(0)
                    .map_err(|error| ControlError::Store(pg_err(error)))?;
                out.push(payload.0);
            }
            Ok(out)
        })
    }

    fn revoke_api_key<'a>(
        &'a self,
        key_id: &'a str,
        _now_unix_ms: u64,
    ) -> RepoFuture<'a, Result<Option<ApiKeyRecord>, ControlError>> {
        let key_id = key_id.to_owned();
        Box::pin(async move {
            let client = self.get_client().await.map_err(ControlError::Store)?;
            let stmt = client
                .prepare_cached(
                    "DELETE FROM mabox_tenant_api_keys WHERE key_id = $1 RETURNING payload",
                )
                .await
                .map_err(|error| ControlError::Store(pg_err(error)))?;
            let row = client
                .query_opt(&stmt, &[&key_id])
                .await
                .map_err(|error| ControlError::Store(pg_err(error)))?;
            let Some(row) = row else {
                return Ok(None);
            };
            let payload: Json<ApiKeyRecord> = row
                .try_get(0)
                .map_err(|error| ControlError::Store(pg_err(error)))?;
            let mut removed = payload.0;
            removed.revoked = true;
            Ok(Some(removed))
        })
    }
}

fn sqlite_err(error: impl fmt::Display) -> StoreError {
    StoreError::Backend(format!("tenant SQLite error: {error}"))
}

fn pg_err(error: impl fmt::Display) -> StoreError {
    StoreError::Backend(format!("tenant PostgreSQL error: {error}"))
}

fn u64_to_i64(value: u64, field: &str) -> Result<i64, ControlError> {
    i64::try_from(value)
        .map_err(|_| ControlError::InvalidSpec(format!("{field} overflows signed 64-bit integer")))
}

#[cfg(test)]
mod tests {
    use super::{DisabledTenantStore, SqliteTenantStore, TenantStore, TenantStoreMode};
    use crate::{Role, generate_api_key, unix_now_ms};

    #[test]
    fn parses_tenant_store_modes() {
        assert_eq!(
            TenantStoreMode::parse(None).expect("none"),
            TenantStoreMode::Auto
        );
        assert_eq!(
            TenantStoreMode::parse(Some("disabled")).expect("disabled"),
            TenantStoreMode::Disabled
        );
        assert_eq!(
            TenantStoreMode::parse(Some("off")).expect("off"),
            TenantStoreMode::Disabled
        );
        assert_eq!(
            TenantStoreMode::parse(Some("sqlite")).expect("sqlite"),
            TenantStoreMode::Sqlite
        );
        assert_eq!(
            TenantStoreMode::parse(Some("postgres")).expect("pg"),
            TenantStoreMode::Postgres
        );
        assert_eq!(
            TenantStoreMode::parse(Some("embedded")).expect("embedded"),
            TenantStoreMode::Embedded
        );
        assert!(TenantStoreMode::parse(Some("unknown")).is_err());
    }

    #[tokio::test]
    async fn disabled_tenant_store_is_noop_for_reads_and_fails_closed_for_writes() {
        let store = DisabledTenantStore;
        assert!(!store.is_enabled());
        assert_eq!(store.backend_name(), "disabled");
        store.check_ready().await.expect("ready");
        assert!(store.get_api_key("k1").await.expect("get").is_none());
        assert_eq!(store.list_api_keys(None).await.expect("list").len(), 0);

        let (rec, _) =
            generate_api_key("k1", "acme", Role::Tenant, String::new(), 1_000, None).expect("key");
        assert!(store.create_api_key(&rec).await.is_err());
        assert!(store.revoke_api_key("k1", 2_000).await.is_err());
    }

    #[tokio::test]
    async fn sqlite_tenant_store_isolates_persists_and_revokes_keys_across_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-tenant-sqlite-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("tenants.db");

        let store = SqliteTenantStore::open(&db_path).expect("open");
        assert!(store.is_enabled());
        assert_eq!(store.backend_name(), "tenant-sqlite");
        store.check_ready().await.expect("ready");

        let (k1, _) = generate_api_key("k-acme", "acme", Role::Tenant, "ci".to_owned(), 100, None)
            .expect("k1");
        let (k2, _) = generate_api_key("k-beta", "beta", Role::ReadOnly, String::new(), 200, None)
            .expect("k2");

        store.create_api_key(&k1).await.expect("create k1");
        assert!(store.create_api_key(&k1).await.is_err());
        store.create_api_key(&k2).await.expect("create k2");

        let acme_keys = store.list_api_keys(Some("acme")).await.expect("list acme");
        assert_eq!(acme_keys.len(), 1);
        assert_eq!(acme_keys[0].key_id, "k-acme");

        drop(store);

        // Reopen from disk and verify durability + revocation.
        let reopened = SqliteTenantStore::open(&db_path).expect("reopen");
        let fetched = reopened
            .get_api_key("k-beta")
            .await
            .expect("get")
            .expect("present");
        assert_eq!(fetched.tenant, "beta");

        let revoked = reopened
            .revoke_api_key("k-beta", 300)
            .await
            .expect("revoke")
            .expect("removed");
        assert!(revoked.revoked);
        assert!(reopened.get_api_key("k-beta").await.expect("get").is_none());
        assert_eq!(
            reopened.list_api_keys(None).await.expect("list all").len(),
            1
        );

        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
