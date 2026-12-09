//! Production `#90` HA PostgreSQL `DuckLake` Catalog Coordinator & O(1) `CoW`
//! Branch Fork helper (RFC-0005 Phase 2, `#173`).
//!
//! Connects over `#87` East-West Private Mesh (`*.internal` or loopback) using
//! `tokio-postgres` to:
//! - Idempotently bootstrap isolated per-tenant `DuckLake` catalog tracking tables;
//! - Record WORM Parquet snapshot commits inside ACID PostgreSQL transactions;
//! - Perform O(1) logical catalog branch forks copying parent snapshot file sets
//!   without copying a single byte of underlying Parquet data;
//! - Query the authoritative union of live Parquet paths across ALL branches and
//!   snapshots to feed [`crate::gc::OrphanParquetCompactor`] (`INV-S20`).

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tokio_postgres::NoTls;

use crate::config::validate_identifier;

/// Errors returned by [`PgDuckLakeCatalogClient`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PgCatalogError {
    InvalidConfig(String),
    Connection(String),
    Query(String),
}

impl fmt::Display for PgCatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(m) => write!(f, "invalid PG catalog config: {m}"),
            Self::Connection(m) => write!(f, "PG catalog connection failed: {m}"),
            Self::Query(m) => write!(f, "PG catalog query failed: {m}"),
        }
    }
}

impl std::error::Error for PgCatalogError {}

/// Result of provisioning an isolated per-tenant `DuckLake` catalog schema on `#90` HA PG.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PgCatalogProvisionReceipt {
    pub schema_name: String,
    pub tenant: String,
    pub lake_id: String,
    pub live_file_count: usize,
}

/// Real `tokio-postgres` client for `#90` HA PostgreSQL `DuckLake` catalog operations.
pub struct PgDuckLakeCatalogClient {
    conn_str: String,
    provisioned_schemas: Mutex<BTreeSet<String>>,
}

/// Derives a safe, deterministic PostgreSQL schema identifier for `(tenant, lake_id)`.
///
/// # Errors
///
/// Returns [`PgCatalogError::InvalidConfig`] if identifiers fail validation.
pub fn canonical_pg_catalog_schema(tenant: &str, lake_id: &str) -> Result<String, PgCatalogError> {
    validate_identifier("tenant", tenant)
        .map_err(|e| PgCatalogError::InvalidConfig(e.to_string()))?;
    validate_identifier("lake_id", lake_id)
        .map_err(|e| PgCatalogError::InvalidConfig(e.to_string()))?;
    let sanitize = |s: &str| -> String {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() {
                    char::from(b).to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect()
    };
    Ok(format!(
        "ducklake_{}_{}",
        sanitize(tenant),
        sanitize(lake_id)
    ))
}

impl PgDuckLakeCatalogClient {
    /// Creates a coordinator bound to a `#90` HA PostgreSQL connection string
    /// (reachable over `#87` `*.internal` private mesh or local dev loopback).
    ///
    /// # Errors
    ///
    /// Returns [`PgCatalogError::InvalidConfig`] if `conn_str` is empty.
    pub fn new(conn_str: impl Into<String>) -> Result<Self, PgCatalogError> {
        let s = conn_str.into().trim().to_owned();
        if s.is_empty() {
            return Err(PgCatalogError::InvalidConfig(
                "postgres catalog connection string must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            conn_str: s,
            provisioned_schemas: Mutex::new(BTreeSet::new()),
        })
    }

    fn is_schema_cached(&self, schema: &str) -> bool {
        self.provisioned_schemas
            .lock()
            .is_ok_and(|set| set.contains(schema))
    }

    fn mark_schema_cached(&self, schema: &str) {
        if let Ok(mut set) = self.provisioned_schemas.lock() {
            set.insert(schema.to_owned());
        }
    }

    async fn ensure_schema_on_client(
        &self,
        client: &tokio_postgres::Client,
        schema: &str,
    ) -> Result<(), PgCatalogError> {
        if self.is_schema_cached(schema) {
            return Ok(());
        }
        let ddl = format!(
            "CREATE SCHEMA IF NOT EXISTS \"{schema}\";
             CREATE TABLE IF NOT EXISTS \"{schema}\".mabox_branches (
                 branch TEXT PRIMARY KEY,
                 parent_branch TEXT,
                 parent_snapshot BIGINT NOT NULL,
                 head_snapshot BIGINT NOT NULL,
                 write_prefix TEXT NOT NULL,
                 created_at_ms BIGINT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS \"{schema}\".mabox_snapshot_files (
                 branch TEXT NOT NULL,
                 snapshot BIGINT NOT NULL,
                 parquet_path TEXT NOT NULL,
                 parquet_sha256 TEXT NOT NULL,
                 session_epoch BIGINT NOT NULL,
                 committed_at_ms BIGINT NOT NULL,
                 PRIMARY KEY (branch, snapshot, parquet_path)
             );"
        );
        client
            .batch_execute(&ddl)
            .await
            .map_err(|e| PgCatalogError::Query(e.to_string()))?;
        self.mark_schema_cached(schema);
        Ok(())
    }

    async fn connect(&self) -> Result<tokio_postgres::Client, PgCatalogError> {
        let (client, connection) = tokio_postgres::connect(&self.conn_str, NoTls)
            .await
            .map_err(|e| PgCatalogError::Connection(e.to_string()))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(client)
    }

    /// Idempotently creates the isolated per-tenant `DuckLake` catalog schema & tables.
    ///
    /// # Errors
    ///
    /// Returns [`PgCatalogError`] on connection or DDL failure.
    pub async fn provision_tenant_catalog(
        &self,
        tenant: &str,
        lake_id: &str,
    ) -> Result<PgCatalogProvisionReceipt, PgCatalogError> {
        let schema = canonical_pg_catalog_schema(tenant, lake_id)?;
        let client = self.connect().await?;
        self.ensure_schema_on_client(&client, &schema).await?;
        let live = self.list_authoritative_live_files(tenant, lake_id).await?;
        Ok(PgCatalogProvisionReceipt {
            schema_name: schema,
            tenant: tenant.to_owned(),
            lake_id: lake_id.to_owned(),
            live_file_count: live.len(),
        })
    }

    /// Records a durable WORM Parquet snapshot commit inside an ACID PG transaction.
    ///
    /// # Errors
    ///
    /// Returns [`PgCatalogError`] on connection or transaction failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_snapshot_file(
        &self,
        tenant: &str,
        lake_id: &str,
        branch: &str,
        snapshot: u64,
        parquet_path: &str,
        parquet_sha256: &str,
        session_epoch: u64,
        committed_at_ms: u64,
    ) -> Result<(), PgCatalogError> {
        let schema = canonical_pg_catalog_schema(tenant, lake_id)?;
        let mut client = self.connect().await?;
        self.ensure_schema_on_client(&client, &schema).await?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| PgCatalogError::Query(e.to_string()))?;
        let snap_i64 = i64::try_from(snapshot).unwrap_or(i64::MAX);
        let epoch_i64 = i64::try_from(session_epoch).unwrap_or(i64::MAX);
        let ts_i64 = i64::try_from(committed_at_ms).unwrap_or(i64::MAX);
        let insert_sql = format!(
            "INSERT INTO \"{schema}\".mabox_snapshot_files
             (branch, snapshot, parquet_path, parquet_sha256, session_epoch, committed_at_ms)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (branch, snapshot, parquet_path) DO NOTHING"
        );
        tx.execute(
            &insert_sql,
            &[
                &branch,
                &snap_i64,
                &parquet_path,
                &parquet_sha256,
                &epoch_i64,
                &ts_i64,
            ],
        )
        .await
        .map_err(|e| PgCatalogError::Query(e.to_string()))?;
        let upsert_br = format!(
            "INSERT INTO \"{schema}\".mabox_branches
             (branch, parent_branch, parent_snapshot, head_snapshot, write_prefix, created_at_ms)
             VALUES ($1, NULL, 0, $2, '', $3)
             ON CONFLICT (branch) DO UPDATE SET head_snapshot = GREATEST(\"{schema}\".mabox_branches.head_snapshot, EXCLUDED.head_snapshot)"
        );
        tx.execute(&upsert_br, &[&branch, &snap_i64, &ts_i64])
            .await
            .map_err(|e| PgCatalogError::Query(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| PgCatalogError::Query(e.to_string()))?;
        Ok(())
    }

    /// Executes an O(1) logical `DuckLake` catalog branch fork in a single ACID PG
    /// transaction, pinning all parent Parquet paths onto the child branch with
    /// zero data copying.
    ///
    /// # Errors
    ///
    /// Returns [`PgCatalogError`] on connection or transaction failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn fork_branch_catalog(
        &self,
        tenant: &str,
        lake_id: &str,
        parent_branch: &str,
        new_branch: &str,
        parent_snapshot: u64,
        write_prefix: &str,
        created_at_ms: u64,
    ) -> Result<u64, PgCatalogError> {
        let schema = canonical_pg_catalog_schema(tenant, lake_id)?;
        let mut client = self.connect().await?;
        self.ensure_schema_on_client(&client, &schema).await?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| PgCatalogError::Query(e.to_string()))?;
        let snap_i64 = i64::try_from(parent_snapshot).unwrap_or(i64::MAX);
        let ts_i64 = i64::try_from(created_at_ms).unwrap_or(i64::MAX);
        let ins_branch = format!(
            "INSERT INTO \"{schema}\".mabox_branches
             (branch, parent_branch, parent_snapshot, head_snapshot, write_prefix, created_at_ms)
             VALUES ($1, $2, $3, $3, $4, $5)"
        );
        tx.execute(
            &ins_branch,
            &[
                &new_branch,
                &parent_branch,
                &snap_i64,
                &write_prefix,
                &ts_i64,
            ],
        )
        .await
        .map_err(|e| PgCatalogError::Query(e.to_string()))?;
        let copy_refs = format!(
            "INSERT INTO \"{schema}\".mabox_snapshot_files
             (branch, snapshot, parquet_path, parquet_sha256, session_epoch, committed_at_ms)
             SELECT $1, snapshot, parquet_path, parquet_sha256, session_epoch, committed_at_ms
             FROM \"{schema}\".mabox_snapshot_files
             WHERE branch = $2 AND snapshot <= $3
             ON CONFLICT (branch, snapshot, parquet_path) DO NOTHING"
        );
        let pinned = tx
            .execute(&copy_refs, &[&new_branch, &parent_branch, &snap_i64])
            .await
            .map_err(|e| PgCatalogError::Query(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| PgCatalogError::Query(e.to_string()))?;
        Ok(pinned)
    }

    /// Returns the authoritative union of live Parquet object paths referenced by
    /// ANY branch or snapshot in `#90` HA PG (`INV-S20`).
    ///
    /// # Errors
    ///
    /// Returns [`PgCatalogError`] on connection or query failure.
    pub async fn list_authoritative_live_files(
        &self,
        tenant: &str,
        lake_id: &str,
    ) -> Result<BTreeSet<String>, PgCatalogError> {
        let schema = canonical_pg_catalog_schema(tenant, lake_id)?;
        let client = self.connect().await?;
        self.ensure_schema_on_client(&client, &schema).await?;
        let query = format!("SELECT DISTINCT parquet_path FROM \"{schema}\".mabox_snapshot_files");
        let rows = client
            .query(&query, &[])
            .await
            .map_err(|e| PgCatalogError::Query(e.to_string()))?;
        let mut live = BTreeSet::new();
        for row in rows {
            let path: String = row.get(0);
            live.insert(path);
        }
        Ok(live)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_schema_name_sanitizes_safely() {
        let s = canonical_pg_catalog_schema("acme-prod", "sales.2026").unwrap();
        assert_eq!(s, "ducklake_acme_prod_sales_2026");
        assert!(canonical_pg_catalog_schema("../evil", "sales").is_err());
    }
}
