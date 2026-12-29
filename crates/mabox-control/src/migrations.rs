//! Expand-and-Contract versioned database migration engine shared across
//! cloud PostgreSQL 17 ([`crate::NormalizedPostgresStore`]) and embedded
//! SQLite ([`crate::SqliteStore`]) (ADR-012).
//!
//! # N / N+1 Compatibility Invariant
//!
//! Every migration in release `N+1` MUST belong to [`MigrationPhase::Expand`]
//! (purely additive tables, nullable/defaulted columns, concurrent indexes) so
//! that:
//! 1. Release `N` and release `N+1` control-plane replicas can safely share the
//!    database simultaneously during rolling or canary cutovers.
//! 2. Instant rollback from `N+1` to `N` requires **zero** downward migrations.
//! 3. Destructive [`MigrationPhase::Contract`] steps are only allowed in
//!    release `N+2` after release `N` is completely retired, and binaries older
//!    than `max_applied_version` fail closed on startup if a Contract boundary
//!    was crossed.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use mabox_core::fsm::PureStateMachine;
pub use mabox_core::fsm::persistence::MigrationPhase;
use mabox_core::fsm::persistence::{
    SchemaLedgerError, SchemaLedgerEvent, SchemaLedgerFsm, SchemaLedgerState,
    validate_expand_migration_sql,
};
use openssl::sha::sha256;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use tokio_postgres::Client as PgClient;

use crate::{StoreError, unix_now_ms};

/// Latest schema version defined by this binary.
pub const CURRENT_SCHEMA_VERSION: u32 = 14;
/// Lowest database schema version this binary can safely operate against.
pub const MIN_SUPPORTED_SCHEMA_VERSION: u32 = 1;
/// Highest database schema version this binary can safely operate against.
///
/// Starting this binary against a database whose highest applied version
/// exceeds this constant fails closed to prevent silent schema corruption.
pub const MAX_SUPPORTED_SCHEMA_VERSION: u32 = 14;

/// Deterministic 64-bit PostgreSQL session advisory lock key (`"mabox_mi"`).
pub const PG_MIGRATION_ADVISORY_LOCK_KEY: i64 = 0x6D61_626F_785F_6D69;

/// One static, immutable schema migration step.
#[derive(Clone, Copy, Debug)]
pub struct SchemaMigration {
    pub version: u32,
    pub name: &'static str,
    pub phase: MigrationPhase,
    pub pg_sql: &'static str,
    pub sqlite_sql: &'static str,
}

impl SchemaMigration {
    /// Deterministic lowercase SHA-256 hex checksum covering version, phase,
    /// and canonical SQL definitions.
    #[must_use]
    pub fn checksum(&self) -> String {
        let input = format!(
            "v={}\nname={}\nphase={}\npg={}\nsqlite={}",
            self.version,
            self.name,
            self.phase.as_str(),
            self.pg_sql,
            self.sqlite_sql
        );
        let digest = sha256(input.as_bytes());
        let mut hex = String::with_capacity(64);
        for byte in digest {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }

    /// Deterministic lowercase SHA-256 hex checksum covering only the SQLite
    /// DDL so PostgreSQL-only schema changes never invalidate local SQLite
    /// `control.db` ledgers (Issue #289).
    #[must_use]
    pub fn sqlite_checksum(&self) -> String {
        let input = format!(
            "v={}\nname={}\nphase={}\nsqlite={}",
            self.version,
            self.name,
            self.phase.as_str(),
            self.sqlite_sql
        );
        let digest = sha256(input.as_bytes());
        let mut hex = String::with_capacity(64);
        for byte in digest {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }
}

/// One applied row recorded in `mabox_schema_migrations`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AppliedMigration {
    pub version: u32,
    pub name: String,
    pub checksum: String,
    pub phase: String,
    pub applied_unix_ms: u64,
    pub release_id: String,
}

/// Diagnostic summary returned by `migrate --check` and `migrate --apply`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MigrationStatusReport {
    pub backend: String,
    pub current_version: u32,
    pub target_version: u32,
    pub min_supported_version: u32,
    pub max_supported_version: u32,
    pub compatible: bool,
    pub applied: Vec<AppliedMigration>,
    pub pending_versions: Vec<u32>,
}

const PG_LEDGER_DDL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_schema_migrations (\
    version INTEGER PRIMARY KEY,\
    name TEXT NOT NULL,\
    checksum TEXT NOT NULL,\
    phase TEXT NOT NULL,\
    applied_unix_ms BIGINT NOT NULL,\
    release_id TEXT NOT NULL DEFAULT ''\
);";

const SQLITE_LEDGER_DDL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_schema_migrations (\
    version INTEGER PRIMARY KEY,\
    name TEXT NOT NULL,\
    checksum TEXT NOT NULL,\
    phase TEXT NOT NULL,\
    applied_unix_ms INTEGER NOT NULL,\
    release_id TEXT NOT NULL DEFAULT ''\
);";

const PG_V2_EXPAND_SQL: &str = "\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS host_cpu_used_pct SMALLINT NOT NULL DEFAULT 0;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS release_id TEXT NOT NULL DEFAULT '';\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS agent_version TEXT NOT NULL DEFAULT '';\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS supported_compat_classes JSONB NOT NULL DEFAULT '[]'::jsonb;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS lifecycle_state TEXT NOT NULL DEFAULT 'active';\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS drain_reason TEXT;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS drain_deadline_unix_ms BIGINT;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS reattach_capable BOOLEAN NOT NULL DEFAULT FALSE;\
ALTER TABLE mabox_edges ADD COLUMN IF NOT EXISTS release_id TEXT NOT NULL DEFAULT '';\
ALTER TABLE mabox_edges ADD COLUMN IF NOT EXISTS draining BOOLEAN NOT NULL DEFAULT FALSE;\
CREATE TABLE IF NOT EXISTS mabox_releases (\
    release_id TEXT PRIMARY KEY,\
    created_unix_ms BIGINT NOT NULL,\
    payload JSONB COMPRESSION lz4 NOT NULL\
);\
CREATE TABLE IF NOT EXISTS mabox_rollouts (\
    rollout_id TEXT PRIMARY KEY,\
    pool TEXT NOT NULL DEFAULT 'default',\
    status TEXT NOT NULL,\
    from_release_id TEXT NOT NULL DEFAULT '',\
    target_release_id TEXT NOT NULL,\
    updated_unix_ms BIGINT NOT NULL,\
    payload JSONB COMPRESSION lz4 NOT NULL\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_rollouts_pool_status \
    ON mabox_rollouts (pool, status);";

const SQLITE_V2_EXPAND_SQL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_releases (\
    release_id TEXT PRIMARY KEY,\
    created_unix_ms INTEGER NOT NULL,\
    payload_json TEXT NOT NULL\
);\
CREATE TABLE IF NOT EXISTS mabox_rollouts (\
    rollout_id TEXT PRIMARY KEY,\
    pool TEXT NOT NULL,\
    status TEXT NOT NULL,\
    updated_unix_ms INTEGER NOT NULL,\
    payload_json TEXT NOT NULL\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_rollouts_pool_status \
    ON mabox_rollouts (pool, status);";

const PG_V3_EXPAND_SQL: &str = "\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS peer_advertise_addr TEXT NOT NULL DEFAULT '';\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS isolation_classes JSONB NOT NULL DEFAULT '[\"micro_vm\"]'::jsonb;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS capabilities JSONB NOT NULL DEFAULT '[\"invoke_http\",\"posix_exec\",\"filesystem_rpc\",\"pty\",\"memory_checkpoint\",\"cross_sandbox_fork\",\"tap_networking\",\"guest_fuse\"]'::jsonb;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS capacity_cpu_millicores BIGINT NOT NULL DEFAULT 0;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS capacity_gpus INTEGER NOT NULL DEFAULT 0;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS gpu_model TEXT;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS gpu_vram_mib INTEGER NOT NULL DEFAULT 0;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS cuda_driver_version TEXT;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS trusted_tenant_scope TEXT;\
ALTER TABLE mabox_templates ADD COLUMN IF NOT EXISTS canonical_rootfs_digest TEXT;\
ALTER TABLE mabox_templates ADD COLUMN IF NOT EXISTS artifacts_by_format_json JSONB NOT NULL DEFAULT '{}'::jsonb;";

const SQLITE_V3_EXPAND_SQL: &str = "\
CREATE INDEX IF NOT EXISTS idx_mabox_nodes_last_heartbeat \
    ON mabox_nodes (last_heartbeat_unix_ms DESC);";

const PG_V4_EXPAND_SQL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_services (\
    tenant TEXT NOT NULL,\
    service_id TEXT NOT NULL,\
    pool TEXT NOT NULL DEFAULT 'default',\
    auth_mode TEXT NOT NULL DEFAULT 'public',\
    traffic_json JSONB NOT NULL DEFAULT '[]'::jsonb,\
    isolation_json JSONB NOT NULL DEFAULT '{}'::jsonb,\
    route_version BIGINT NOT NULL DEFAULT 1,\
    created_at_ms BIGINT NOT NULL,\
    updated_at_ms BIGINT NOT NULL,\
    PRIMARY KEY (tenant, service_id)\
);\
CREATE TABLE IF NOT EXISTS mabox_service_revisions (\
    tenant TEXT NOT NULL,\
    service_id TEXT NOT NULL,\
    revision_id TEXT NOT NULL,\
    template_id TEXT NOT NULL,\
    port INTEGER NOT NULL DEFAULT 8080,\
    spec_json JSONB NOT NULL,\
    policy_json JSONB NOT NULL DEFAULT '{}'::jsonb,\
    scaling_json JSONB NOT NULL DEFAULT '{}'::jsonb,\
    status TEXT NOT NULL DEFAULT 'active',\
    created_at_ms BIGINT NOT NULL,\
    PRIMARY KEY (tenant, service_id, revision_id)\
);\
CREATE TABLE IF NOT EXISTS mabox_service_domains (\
    domain TEXT PRIMARY KEY,\
    tenant TEXT NOT NULL,\
    service_id TEXT NOT NULL,\
    tls_mode TEXT NOT NULL DEFAULT 'auto'\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_service_domains_owner \
    ON mabox_service_domains (tenant, service_id);\
CREATE TABLE IF NOT EXISTS mabox_service_replicas (\
    tenant TEXT NOT NULL,\
    service_id TEXT NOT NULL,\
    revision_id TEXT NOT NULL,\
    sandbox_id TEXT PRIMARY KEY,\
    node_id TEXT,\
    isolation_class TEXT NOT NULL DEFAULT 'micro_vm',\
    health_state TEXT NOT NULL DEFAULT 'starting',\
    created_at_ms BIGINT NOT NULL,\
    last_active_ms BIGINT NOT NULL\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_service_replicas_rev \
    ON mabox_service_replicas (tenant, service_id, revision_id);";

const PG_V5_EXPAND_SQL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_exchanges (\
    tenant_id TEXT NOT NULL,\
    exchange_id TEXT NOT NULL,\
    pool TEXT NOT NULL DEFAULT 'default',\
    durability TEXT NOT NULL DEFAULT 'durable',\
    expires_at_unix_ms BIGINT,\
    updated_unix_ms BIGINT NOT NULL,\
    payload JSONB COMPRESSION lz4 NOT NULL,\
    PRIMARY KEY (tenant_id, exchange_id)\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_exchanges_tenant_updated \
    ON mabox_exchanges (tenant_id, updated_unix_ms DESC);";

const SQLITE_V5_EXPAND_SQL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_exchanges (\
    tenant TEXT NOT NULL,\
    exchange_id TEXT NOT NULL,\
    pool TEXT NOT NULL DEFAULT 'default',\
    updated_unix_ms INTEGER NOT NULL,\
    payload_json TEXT NOT NULL,\
    PRIMARY KEY (tenant, exchange_id)\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_exchanges_tenant_updated \
    ON mabox_exchanges (tenant, updated_unix_ms DESC);";

const PG_V6_EXPAND_SQL: &str = "\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS availability_zone TEXT;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS node_role TEXT NOT NULL DEFAULT 'compute';\
CREATE INDEX IF NOT EXISTS idx_mabox_nodes_pool_az_role \
    ON mabox_nodes (pool, availability_zone, node_role);";

const SQLITE_V6_EXPAND_SQL: &str = "\
CREATE INDEX IF NOT EXISTS idx_mabox_nodes_capacity_cpu \
    ON mabox_nodes (capacity_cpu);";

const PG_V8_EXPAND_SQL: &str = "\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS gpu_arch TEXT;\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS cuda_checkpoint_available BOOLEAN NOT NULL DEFAULT FALSE;";

const SQLITE_V8_EXPAND_SQL: &str = "\
CREATE INDEX IF NOT EXISTS idx_mabox_nodes_capacity \
    ON mabox_nodes (capacity_cpu, capacity_memory_mib);";

const SQLITE_V4_EXPAND_SQL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_services (\
    tenant TEXT NOT NULL,\
    service_id TEXT NOT NULL,\
    pool TEXT NOT NULL DEFAULT 'default',\
    auth_mode TEXT NOT NULL DEFAULT 'public',\
    route_version INTEGER NOT NULL DEFAULT 1,\
    updated_at_ms INTEGER NOT NULL,\
    payload_json TEXT NOT NULL,\
    PRIMARY KEY (tenant, service_id)\
);\
CREATE TABLE IF NOT EXISTS mabox_service_revisions (\
    tenant TEXT NOT NULL,\
    service_id TEXT NOT NULL,\
    revision_id TEXT NOT NULL,\
    created_at_ms INTEGER NOT NULL,\
    payload_json TEXT NOT NULL,\
    PRIMARY KEY (tenant, service_id, revision_id)\
);\
CREATE TABLE IF NOT EXISTS mabox_service_domains (\
    domain TEXT PRIMARY KEY,\
    tenant TEXT NOT NULL,\
    service_id TEXT NOT NULL\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_service_domains_owner \
    ON mabox_service_domains (tenant, service_id);\
CREATE TABLE IF NOT EXISTS mabox_service_replicas (\
    sandbox_id TEXT PRIMARY KEY,\
    tenant TEXT NOT NULL,\
    service_id TEXT NOT NULL,\
    revision_id TEXT NOT NULL,\
    health_state TEXT NOT NULL DEFAULT 'starting',\
    payload_json TEXT NOT NULL\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_service_replicas_rev \
    ON mabox_service_replicas (tenant, service_id, revision_id);";

const PG_V7_EXPAND_SQL: &str = "\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS host_zram JSONB;";

const SQLITE_V7_EXPAND_SQL: &str = "\
CREATE INDEX IF NOT EXISTS idx_mabox_nodes_capacity_mem \
    ON mabox_nodes (capacity_memory_mib DESC);";

const PG_V9_EXPAND_SQL: &str = "\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS mesh_advertise_addr TEXT NOT NULL DEFAULT '';\
CREATE TABLE IF NOT EXISTS mabox_private_networks (\
    tenant_id TEXT NOT NULL,\
    network_id TEXT NOT NULL,\
    environment TEXT,\
    updated_unix_ms BIGINT NOT NULL,\
    payload JSONB COMPRESSION lz4 NOT NULL,\
    PRIMARY KEY (tenant_id, network_id)\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_private_networks_tenant_updated \
    ON mabox_private_networks (tenant_id, updated_unix_ms DESC);";

const SQLITE_V9_EXPAND_SQL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_private_networks (\
    tenant TEXT NOT NULL,\
    network_id TEXT NOT NULL,\
    environment TEXT,\
    updated_unix_ms INTEGER NOT NULL,\
    payload_json TEXT NOT NULL,\
    PRIMARY KEY (tenant, network_id)\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_private_networks_tenant_updated \
    ON mabox_private_networks (tenant, updated_unix_ms DESC);";

const PG_V10_EXPAND_SQL: &str = "\
ALTER TABLE mabox_templates ADD COLUMN IF NOT EXISTS base_template_id TEXT;\
CREATE INDEX IF NOT EXISTS idx_mabox_templates_tenant_base_status \
    ON mabox_templates (tenant_id, base_template_id, status);";

const SQLITE_V10_EXPAND_SQL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_templates (\
    tenant TEXT NOT NULL,\
    template_id TEXT NOT NULL,\
    payload_json TEXT NOT NULL,\
    PRIMARY KEY (tenant, template_id)\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_templates_tenant \
    ON mabox_templates (tenant);";

const PG_V11_EXPAND_SQL: &str = "\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS attestation_public_key JSONB;\
ALTER TABLE mabox_exec_results ADD COLUMN IF NOT EXISTS attestation JSONB;";

const SQLITE_V11_EXPAND_SQL: &str = "\
ALTER TABLE mabox_exec_results ADD COLUMN attestation_json TEXT;";

const PG_V12_EXPAND_SQL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_volumes (\
    tenant_id TEXT NOT NULL,\
    volume_id TEXT NOT NULL,\
    driver TEXT NOT NULL DEFAULT 'block_ublk',\
    status TEXT NOT NULL DEFAULT 'available',\
    epoch BIGINT NOT NULL DEFAULT 0,\
    updated_unix_ms BIGINT NOT NULL,\
    payload JSONB COMPRESSION lz4 NOT NULL,\
    PRIMARY KEY (tenant_id, volume_id)\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_volumes_tenant_updated \
    ON mabox_volumes (tenant_id, updated_unix_ms DESC);";

const SQLITE_V12_EXPAND_SQL: &str = "\
CREATE TABLE IF NOT EXISTS mabox_volumes (\
    tenant TEXT NOT NULL,\
    volume_id TEXT NOT NULL,\
    driver TEXT NOT NULL DEFAULT 'block_ublk',\
    status TEXT NOT NULL DEFAULT 'available',\
    epoch INTEGER NOT NULL DEFAULT 0,\
    updated_unix_ms INTEGER NOT NULL,\
    payload_json TEXT NOT NULL,\
    PRIMARY KEY (tenant, volume_id)\
);\
CREATE INDEX IF NOT EXISTS idx_mabox_volumes_tenant_updated \
    ON mabox_volumes (tenant, updated_unix_ms DESC);";

const PG_V13_EXPAND_SQL: &str = "\
ALTER TABLE mabox_services ADD COLUMN IF NOT EXISTS private_network_id TEXT;\
ALTER TABLE mabox_services ADD COLUMN IF NOT EXISTS default_anti_affinity_json JSONB;\
ALTER TABLE mabox_service_revisions ADD COLUMN IF NOT EXISTS health_check_json JSONB NOT NULL DEFAULT '{\"kind\":\"tcp\",\"port\":8080}'::jsonb;\
ALTER TABLE mabox_service_revisions ADD COLUMN IF NOT EXISTS connection_parking_json JSONB NOT NULL DEFAULT '{}'::jsonb;";

const SQLITE_V13_EXPAND_SQL: &str = "\
CREATE INDEX IF NOT EXISTS idx_mabox_service_replicas_tenant_service \
    ON mabox_service_replicas (tenant, service_id);";

const PG_V14_EXPAND_SQL: &str = "\
ALTER TABLE mabox_nodes ADD COLUMN IF NOT EXISTS surplus_telemetry JSONB;";

const SQLITE_V14_EXPAND_SQL: &str = "\
CREATE INDEX IF NOT EXISTS idx_mabox_nodes_heartbeat \
    ON mabox_nodes (last_heartbeat_unix_ms DESC);";

/// Returns the ordered catalog of all embedded Expand-Contract schema migrations.
#[must_use]
pub fn migration_catalog(
    pg_baseline_sql: &'static str,
    sqlite_baseline_sql: &'static str,
) -> Vec<SchemaMigration> {
    vec![
        SchemaMigration {
            version: 1,
            name: "baseline_control_schema",
            phase: MigrationPhase::Expand,
            pg_sql: pg_baseline_sql,
            sqlite_sql: sqlite_baseline_sql,
        },
        SchemaMigration {
            version: 2,
            name: "native_release_sla_expand",
            phase: MigrationPhase::Expand,
            pg_sql: PG_V2_EXPAND_SQL,
            sqlite_sql: SQLITE_V2_EXPAND_SQL,
        },
        SchemaMigration {
            version: 3,
            name: "abstract_isolation_tiers_expand",
            phase: MigrationPhase::Expand,
            pg_sql: PG_V3_EXPAND_SQL,
            sqlite_sql: SQLITE_V3_EXPAND_SQL,
        },
        SchemaMigration {
            version: 4,
            name: "serverless_services_expand",
            phase: MigrationPhase::Expand,
            pg_sql: PG_V4_EXPAND_SQL,
            sqlite_sql: SQLITE_V4_EXPAND_SQL,
        },
        SchemaMigration {
            version: 5,
            name: "artifact_exchanges_expand",
            phase: MigrationPhase::Expand,
            pg_sql: PG_V5_EXPAND_SQL,
            sqlite_sql: SQLITE_V5_EXPAND_SQL,
        },
        SchemaMigration {
            version: 6,
            name: "az_peer_cas_and_cache_role_expand",
            phase: MigrationPhase::Expand,
            pg_sql: PG_V6_EXPAND_SQL,
            sqlite_sql: SQLITE_V6_EXPAND_SQL,
        },
        SchemaMigration {
            version: 7,
            name: "host_zram_telemetry_expand",
            phase: MigrationPhase::Expand,
            pg_sql: PG_V7_EXPAND_SQL,
            sqlite_sql: SQLITE_V7_EXPAND_SQL,
        },
        SchemaMigration {
            version: 8,
            name: "gpu_checkpoint_compat_expand",
            phase: MigrationPhase::Expand,
            pg_sql: PG_V8_EXPAND_SQL,
            sqlite_sql: SQLITE_V8_EXPAND_SQL,
        },
        SchemaMigration {
            version: 9,
            name: "private_networks_expand",
            phase: MigrationPhase::Expand,
            pg_sql: PG_V9_EXPAND_SQL,
            sqlite_sql: SQLITE_V9_EXPAND_SQL,
        },
        SchemaMigration {
            version: 10,
            name: "incremental_template_lineage_expand",
            phase: MigrationPhase::Expand,
            pg_sql: PG_V10_EXPAND_SQL,
            sqlite_sql: SQLITE_V10_EXPAND_SQL,
        },
        SchemaMigration {
            version: 11,
            name: "execution_attestations_expand",
            phase: MigrationPhase::Expand,
            pg_sql: PG_V11_EXPAND_SQL,
            sqlite_sql: SQLITE_V11_EXPAND_SQL,
        },
        SchemaMigration {
            version: 12,
            name: "persistent_volumes_expand",
            phase: MigrationPhase::Expand,
            pg_sql: PG_V12_EXPAND_SQL,
            sqlite_sql: SQLITE_V12_EXPAND_SQL,
        },
        SchemaMigration {
            version: 13,
            name: "serverless_services_ha_expand",
            phase: MigrationPhase::Expand,
            pg_sql: PG_V13_EXPAND_SQL,
            sqlite_sql: SQLITE_V13_EXPAND_SQL,
        },
        SchemaMigration {
            version: 14,
            name: "host_surplus_telemetry_expand",
            phase: MigrationPhase::Expand,
            pg_sql: PG_V14_EXPAND_SQL,
            sqlite_sql: SQLITE_V14_EXPAND_SQL,
        },
    ]
}

/// Validates static catalog invariants (monotonic versions, no duplicates,
/// non-empty SQL, Expand-Contract compatibility).
///
/// # Errors
///
/// Returns [`StoreError::Backend`] if the static catalog violates invariants.
pub fn validate_migration_catalog(catalog: &[SchemaMigration]) -> Result<(), StoreError> {
    let mut prev = 0_u32;
    let mut seen = HashSet::new();
    for m in catalog {
        if m.version == 0 || m.version <= prev || !seen.insert(m.version) {
            return Err(StoreError::Backend(format!(
                "invalid non-monotonic migration version {}",
                m.version
            )));
        }
        if m.name.trim().is_empty() || m.pg_sql.trim().is_empty() || m.sqlite_sql.trim().is_empty()
        {
            return Err(StoreError::Backend(format!(
                "migration v{} ({}) has empty metadata or SQL",
                m.version, m.name
            )));
        }
        if !validate_expand_migration_sql(m.phase, m.pg_sql, m.sqlite_sql) {
            return Err(StoreError::Backend(format!(
                "Expand migration v{} ({}) must not execute destructive DROP DDL",
                m.version, m.name
            )));
        }
        prev = m.version;
    }
    if prev != CURRENT_SCHEMA_VERSION {
        return Err(StoreError::Backend(format!(
            "migration catalog max version {prev} != CURRENT_SCHEMA_VERSION {CURRENT_SCHEMA_VERSION}"
        )));
    }
    Ok(())
}

/// Validates applied ledger rows against the local catalog and supported
/// `[MIN_SUPPORTED_SCHEMA_VERSION, MAX_SUPPORTED_SCHEMA_VERSION]` window.
fn verify_applied_ledger(
    applied: &[AppliedMigration],
    catalog: &[SchemaMigration],
) -> Result<(u32, Vec<u32>), StoreError> {
    verify_applied_ledger_for_backend(applied, catalog, false)
}

fn verify_applied_ledger_for_backend(
    applied: &[AppliedMigration],
    catalog: &[SchemaMigration],
    is_sqlite: bool,
) -> Result<(u32, Vec<u32>), StoreError> {
    let by_version: BTreeMap<u32, &SchemaMigration> =
        catalog.iter().map(|m| (m.version, m)).collect();
    let mut ledger =
        SchemaLedgerState::new(MIN_SUPPORTED_SCHEMA_VERSION, MAX_SUPPORTED_SCHEMA_VERSION);

    for row in applied {
        let (known_in_catalog, checksum_matches, expected_info) = match by_version.get(&row.version)
        {
            Some(expected) => {
                let expected_sum = if is_sqlite {
                    expected.sqlite_checksum()
                } else {
                    expected.checksum()
                };
                // On SQLite, accept both the decoupled SQLite-only checksum and
                // legacy combined (pg+sqlite) checksums written by older releases.
                let matches = row.checksum == expected_sum
                    || (is_sqlite && row.checksum == expected.checksum());
                (true, matches, Some((expected.name, expected_sum)))
            }
            None => (false, false, None),
        };
        let outcome = SchemaLedgerFsm::step(
            &ledger,
            &SchemaLedgerEvent::ObserveApplied {
                version: row.version,
                known_in_catalog,
                checksum_matches,
            },
        )
        .map_err(|err| match err {
            SchemaLedgerError::UnsupportedFutureVersion {
                version,
                max_supported,
            } => StoreError::Backend(format!(
                "database schema version {version} exceeds binary max_supported_schema_version {max_supported} (refusing to start fail-closed)"
            )),
            SchemaLedgerError::BelowMinSupportedVersion {
                version,
                min_supported,
            } => StoreError::Backend(format!(
                "database schema version {version} is below binary min_supported_schema_version {min_supported}"
            )),
            SchemaLedgerError::UnknownAppliedVersion { version } => StoreError::Backend(format!(
                "database schema ledger contains unknown migration version {version}"
            )),
            SchemaLedgerError::DuplicateAppliedVersion { version } => StoreError::Backend(format!(
                "database schema ledger contains duplicate migration version {version}"
            )),
            SchemaLedgerError::ChecksumMismatch { version } => {
                let (name, expected_sum) = expected_info.unwrap_or(("unknown", String::new()));
                let hint = if is_sqlite {
                    " (hint: for a local dev state DB, remove ~/.mabox/state/control.db* and restart `mabox dev`)"
                } else {
                    ""
                };
                StoreError::Backend(format!(
                    "migration checksum mismatch for v{version} ({name}): db={} binary={expected_sum}{hint}",
                    row.checksum
                ))
            }
            SchemaLedgerError::NonMonotonicApply {
                version,
                max_applied,
            } => StoreError::Backend(format!(
                "non-monotonic migration version {version} <= {max_applied}"
            )),
        })?;
        ledger = outcome.state;
    }

    let catalog_versions: Vec<u32> = catalog.iter().map(|m| m.version).collect();
    let pending = ledger.pending_versions(&catalog_versions);
    Ok((ledger.max_applied, pending))
}

/// Inspects the SQLite migration ledger without applying pending migrations.
///
/// # Errors
///
/// Returns [`StoreError`] on SQLite failure, checksum mismatch, or unsupported
/// future schema version.
pub fn check_sqlite_migrations(
    conn: &Connection,
    pg_baseline_sql: &'static str,
    sqlite_baseline_sql: &'static str,
) -> Result<MigrationStatusReport, StoreError> {
    let catalog = migration_catalog(pg_baseline_sql, sqlite_baseline_sql);
    validate_migration_catalog(&catalog)?;
    conn.execute_batch(SQLITE_LEDGER_DDL)
        .map_err(|e| StoreError::Backend(format!("sqlite migration ledger init failed: {e}")))?;
    let applied = load_sqlite_applied(conn)?;
    let (current_version, pending_versions) =
        verify_applied_ledger_for_backend(&applied, &catalog, true)?;
    Ok(MigrationStatusReport {
        backend: "sqlite".to_owned(),
        current_version,
        target_version: CURRENT_SCHEMA_VERSION,
        min_supported_version: MIN_SUPPORTED_SCHEMA_VERSION,
        max_supported_version: MAX_SUPPORTED_SCHEMA_VERSION,
        compatible: current_version <= MAX_SUPPORTED_SCHEMA_VERSION,
        applied,
        pending_versions,
    })
}

/// Applies all pending Expand-Contract migrations to SQLite inside immediate
/// transactions and records their SHA-256 checksums.
///
/// # Errors
///
/// Returns [`StoreError`] if validation fails, the DB exceeds
/// [`MAX_SUPPORTED_SCHEMA_VERSION`], or DDL execution fails.
pub fn apply_sqlite_migrations(
    conn: &Connection,
    pg_baseline_sql: &'static str,
    sqlite_baseline_sql: &'static str,
    release_id: &str,
) -> Result<MigrationStatusReport, StoreError> {
    let catalog = migration_catalog(pg_baseline_sql, sqlite_baseline_sql);
    validate_migration_catalog(&catalog)?;

    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| StoreError::Backend(format!("sqlite begin migration failed: {e}")))?;

    let apply_res = (|| -> Result<MigrationStatusReport, StoreError> {
        conn.execute_batch(SQLITE_LEDGER_DDL).map_err(|e| {
            StoreError::Backend(format!("sqlite migration ledger init failed: {e}"))
        })?;

        let mut applied_before = load_sqlite_applied(conn)?;
        // Older releases hashed PostgreSQL and SQLite baseline DDL together for
        // v1 (`baseline_control_schema`). Reconcile historical v1 drift safely
        // by re-applying the idempotent `CREATE TABLE IF NOT EXISTS` SQLite
        // baseline and updating v1's ledger checksum to the SQLite-only digest
        // (Issue #289).
        if let Some(m1) = catalog.iter().find(|m| m.version == 1)
            && let Some(row_v1) = applied_before
                .iter_mut()
                .find(|r| r.version == 1 && r.name == m1.name)
        {
            let sqlite_sum = m1.sqlite_checksum();
            if row_v1.checksum != sqlite_sum {
                conn.execute_batch(m1.sqlite_sql).map_err(|e| {
                    StoreError::Backend(format!(
                        "sqlite reconcile baseline migration v1 failed: {e}"
                    ))
                })?;
                conn.execute(
                    "UPDATE mabox_schema_migrations SET checksum = ?1 WHERE version = 1",
                    params![&sqlite_sum],
                )
                .map_err(|e| {
                    StoreError::Backend(format!("sqlite update reconciled v1 checksum failed: {e}"))
                })?;
                row_v1.checksum = sqlite_sum;
            }
        }
        let (_, pending_versions) =
            verify_applied_ledger_for_backend(&applied_before, &catalog, true)?;
        let pending_set: HashSet<u32> = pending_versions.into_iter().collect();

        for migration in &catalog {
            if !pending_set.contains(&migration.version) {
                continue;
            }
            conn.execute_batch(migration.sqlite_sql).map_err(|e| {
                StoreError::Backend(format!(
                    "sqlite migration v{} ({}) failed: {e}",
                    migration.version, migration.name
                ))
            })?;
            let now = i64::try_from(unix_now_ms()).unwrap_or(i64::MAX);
            conn.execute(
                "INSERT INTO mabox_schema_migrations \
                 (version, name, checksum, phase, applied_unix_ms, release_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    i64::from(migration.version),
                    migration.name,
                    migration.sqlite_checksum(),
                    migration.phase.as_str(),
                    now,
                    release_id,
                ],
            )
            .map_err(|e| {
                StoreError::Backend(format!(
                    "sqlite record migration v{} failed: {e}",
                    migration.version
                ))
            })?;
        }

        let applied_after = load_sqlite_applied(conn)?;
        let (current_version, pending_after) =
            verify_applied_ledger_for_backend(&applied_after, &catalog, true)?;
        Ok(MigrationStatusReport {
            backend: "sqlite".to_owned(),
            current_version,
            target_version: CURRENT_SCHEMA_VERSION,
            min_supported_version: MIN_SUPPORTED_SCHEMA_VERSION,
            max_supported_version: MAX_SUPPORTED_SCHEMA_VERSION,
            compatible: current_version <= MAX_SUPPORTED_SCHEMA_VERSION,
            applied: applied_after,
            pending_versions: pending_after,
        })
    })();

    match apply_res {
        Ok(report) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| StoreError::Backend(format!("sqlite commit migration failed: {e}")))?;
            Ok(report)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

fn load_sqlite_applied(conn: &Connection) -> Result<Vec<AppliedMigration>, StoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT version, name, checksum, phase, applied_unix_ms, release_id \
             FROM mabox_schema_migrations ORDER BY version ASC",
        )
        .map_err(|e| StoreError::Backend(format!("sqlite query migrations failed: {e}")))?;
    let rows = stmt
        .query_map([], |row| {
            let v: i64 = row.get(0)?;
            let ts: i64 = row.get(4)?;
            Ok(AppliedMigration {
                version: u32::try_from(v).unwrap_or(0),
                name: row.get(1)?,
                checksum: row.get(2)?,
                phase: row.get(3)?,
                applied_unix_ms: u64::try_from(ts).unwrap_or(0),
                release_id: row.get(5)?,
            })
        })
        .map_err(|e| StoreError::Backend(format!("sqlite read migrations failed: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(
            row.map_err(|e| StoreError::Backend(format!("sqlite decode migration row: {e}")))?,
        );
    }
    Ok(out)
}

/// Inspects the PostgreSQL migration ledger without mutating schema state.
///
/// # Errors
///
/// Returns [`StoreError`] on PostgreSQL failure, checksum mismatch, or
/// unsupported future schema version.
pub async fn check_postgres_migrations(
    client: &PgClient,
    pg_baseline_sql: &'static str,
    sqlite_baseline_sql: &'static str,
) -> Result<MigrationStatusReport, StoreError> {
    let catalog = migration_catalog(pg_baseline_sql, sqlite_baseline_sql);
    validate_migration_catalog(&catalog)?;
    client
        .batch_execute(PG_LEDGER_DDL)
        .await
        .map_err(|e| StoreError::Backend(format!("postgres migration ledger init failed: {e}")))?;
    let applied = load_postgres_applied(client).await?;
    let (current_version, pending_versions) = verify_applied_ledger(&applied, &catalog)?;
    Ok(MigrationStatusReport {
        backend: "postgres-normalized".to_owned(),
        current_version,
        target_version: CURRENT_SCHEMA_VERSION,
        min_supported_version: MIN_SUPPORTED_SCHEMA_VERSION,
        max_supported_version: MAX_SUPPORTED_SCHEMA_VERSION,
        compatible: current_version <= MAX_SUPPORTED_SCHEMA_VERSION,
        applied,
        pending_versions,
    })
}

/// Applies all pending Expand-Contract migrations to PostgreSQL 17 under a
/// serialized advisory lock with bounded `lock_timeout` (`5s`) so multi-replica
/// rollouts never race or block production queries indefinitely.
///
/// # Errors
///
/// Returns [`StoreError`] if validation, locking, or DDL fails.
pub async fn apply_postgres_migrations(
    client: &PgClient,
    pg_baseline_sql: &'static str,
    sqlite_baseline_sql: &'static str,
    release_id: &str,
) -> Result<MigrationStatusReport, StoreError> {
    let catalog = migration_catalog(pg_baseline_sql, sqlite_baseline_sql);
    validate_migration_catalog(&catalog)?;

    client
        .execute(
            "SELECT pg_advisory_lock($1)",
            &[&PG_MIGRATION_ADVISORY_LOCK_KEY],
        )
        .await
        .map_err(|e| {
            StoreError::Backend(format!("postgres migration advisory lock failed: {e}"))
        })?;

    let result = async {
        client
            .batch_execute("SET lock_timeout = '5s';")
            .await
            .map_err(|e| StoreError::Backend(format!("postgres set lock_timeout failed: {e}")))?;
        client.batch_execute(PG_LEDGER_DDL).await.map_err(|e| {
            StoreError::Backend(format!("postgres migration ledger init failed: {e}"))
        })?;
        let applied_before = load_postgres_applied(client).await?;
        let (_, pending_versions) = verify_applied_ledger(&applied_before, &catalog)?;
        let pending_set: HashSet<u32> = pending_versions.into_iter().collect();

        for migration in &catalog {
            if !pending_set.contains(&migration.version) {
                continue;
            }
            client.batch_execute(migration.pg_sql).await.map_err(|e| {
                StoreError::Backend(format!(
                    "postgres migration v{} ({}) failed: {e}",
                    migration.version, migration.name
                ))
            })?;
            let now = i64::try_from(unix_now_ms()).unwrap_or(i64::MAX);
            let version_i32 = i32::try_from(migration.version).unwrap_or(i32::MAX);
            client
                .execute(
                    "INSERT INTO mabox_schema_migrations \
                     (version, name, checksum, phase, applied_unix_ms, release_id) \
                     VALUES ($1, $2, $3, $4, $5, $6) \
                     ON CONFLICT (version) DO NOTHING",
                    &[
                        &version_i32,
                        &migration.name,
                        &migration.checksum(),
                        &migration.phase.as_str(),
                        &now,
                        &release_id,
                    ],
                )
                .await
                .map_err(|e| {
                    StoreError::Backend(format!(
                        "postgres record migration v{} failed: {e}",
                        migration.version
                    ))
                })?;
        }

        let applied_after = load_postgres_applied(client).await?;
        let (current_version, pending_after) = verify_applied_ledger(&applied_after, &catalog)?;
        Ok(MigrationStatusReport {
            backend: "postgres-normalized".to_owned(),
            current_version,
            target_version: CURRENT_SCHEMA_VERSION,
            min_supported_version: MIN_SUPPORTED_SCHEMA_VERSION,
            max_supported_version: MAX_SUPPORTED_SCHEMA_VERSION,
            compatible: current_version <= MAX_SUPPORTED_SCHEMA_VERSION,
            applied: applied_after,
            pending_versions: pending_after,
        })
    }
    .await;

    let _ = client.batch_execute("RESET lock_timeout;").await;
    let _ = client
        .execute(
            "SELECT pg_advisory_unlock($1)",
            &[&PG_MIGRATION_ADVISORY_LOCK_KEY],
        )
        .await;
    result
}

async fn load_postgres_applied(client: &PgClient) -> Result<Vec<AppliedMigration>, StoreError> {
    let rows = client
        .query(
            "SELECT version, name, checksum, phase, applied_unix_ms, release_id \
             FROM mabox_schema_migrations ORDER BY version ASC",
            &[],
        )
        .await
        .map_err(|e| StoreError::Backend(format!("postgres query migrations failed: {e}")))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let v: i32 = row.get(0);
        let ts: i64 = row.get(4);
        out.push(AppliedMigration {
            version: u32::try_from(v).unwrap_or(0),
            name: row.get(1),
            checksum: row.get(2),
            phase: row.get(3),
            applied_unix_ms: u64::try_from(ts).unwrap_or(0),
            release_id: row.get(5),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PG_V1: &str = "CREATE TABLE IF NOT EXISTS t_base (id INT PRIMARY KEY);";
    const TEST_SQLITE_V1: &str = "\
        CREATE TABLE IF NOT EXISTS t_base (id INTEGER PRIMARY KEY, val TEXT NOT NULL);\
        CREATE TABLE IF NOT EXISTS mabox_nodes (\
            id TEXT PRIMARY KEY,\
            order_seq INTEGER NOT NULL,\
            last_heartbeat_unix_ms INTEGER NOT NULL,\
            capacity_cpu INTEGER NOT NULL,\
            capacity_memory_mib INTEGER NOT NULL,\
            payload_json TEXT NOT NULL\
        );\
        CREATE TABLE IF NOT EXISTS mabox_exec_results (\
            operation_id TEXT PRIMARY KEY,\
            order_seq INTEGER NOT NULL,\
            request_id INTEGER NOT NULL,\
            exit_code INTEGER,\
            stdout BLOB NOT NULL,\
            stderr BLOB NOT NULL,\
            error TEXT\
        );";

    #[test]
    fn sqlite_migrations_apply_idempotently_and_reject_tamper_or_future_version() {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");

        let before = check_sqlite_migrations(&conn, TEST_PG_V1, TEST_SQLITE_V1).expect("check");
        assert_eq!(before.current_version, 0);
        assert_eq!(
            before.pending_versions,
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
        );

        let applied = apply_sqlite_migrations(&conn, TEST_PG_V1, TEST_SQLITE_V1, "0.1.0-test")
            .expect("apply");
        assert_eq!(applied.current_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(applied.pending_versions, Vec::<u32>::new());
        assert_eq!(applied.applied.len(), 14);
        assert_eq!(applied.applied[2].name, "abstract_isolation_tiers_expand");
        assert_eq!(applied.applied[2].phase, "expand");
        assert_eq!(applied.applied[3].name, "serverless_services_expand");
        assert_eq!(applied.applied[3].phase, "expand");
        assert_eq!(applied.applied[4].name, "artifact_exchanges_expand");
        assert_eq!(applied.applied[4].phase, "expand");
        assert_eq!(applied.applied[5].name, "az_peer_cas_and_cache_role_expand");
        assert_eq!(applied.applied[5].phase, "expand");
        assert_eq!(applied.applied[6].name, "host_zram_telemetry_expand");
        assert_eq!(applied.applied[6].phase, "expand");
        assert_eq!(applied.applied[7].name, "gpu_checkpoint_compat_expand");
        assert_eq!(applied.applied[7].phase, "expand");
        assert_eq!(applied.applied[8].name, "private_networks_expand");
        assert_eq!(applied.applied[8].phase, "expand");
        assert_eq!(
            applied.applied[9].name,
            "incremental_template_lineage_expand"
        );
        assert_eq!(applied.applied[9].phase, "expand");
        assert_eq!(applied.applied[10].name, "execution_attestations_expand");
        assert_eq!(applied.applied[10].phase, "expand");
        assert_eq!(applied.applied[11].name, "persistent_volumes_expand");
        assert_eq!(applied.applied[11].phase, "expand");
        assert_eq!(applied.applied[12].name, "serverless_services_ha_expand");
        assert_eq!(applied.applied[12].phase, "expand");
        assert_eq!(applied.applied[13].name, "host_surplus_telemetry_expand");
        assert_eq!(applied.applied[13].phase, "expand");

        // Idempotent re-apply succeeds and keeps identical ledger.
        let again = apply_sqlite_migrations(&conn, TEST_PG_V1, TEST_SQLITE_V1, "0.1.0-test")
            .expect("re-apply");
        assert_eq!(again.current_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(again.pending_versions, Vec::<u32>::new());

        // N (v1) queries still succeed against N+1 (v2) expanded database.
        conn.execute("INSERT INTO t_base (id, val) VALUES (1, 'ok')", [])
            .expect("v1 table works after v2 expand");

        // Future schema version (> MAX_SUPPORTED_SCHEMA_VERSION) fails closed.
        conn.execute(
            "INSERT INTO mabox_schema_migrations \
             (version, name, checksum, phase, applied_unix_ms, release_id) \
             VALUES (999, 'future_contract', 'deadbeef', 'contract', 1, '9.9.9')",
            [],
        )
        .expect("insert future row");
        let err = check_sqlite_migrations(&conn, TEST_PG_V1, TEST_SQLITE_V1)
            .expect_err("future schema must fail closed");
        assert!(
            err.to_string()
                .contains("exceeds binary max_supported_schema_version")
        );

        // Remove future row, tamper v2 checksum -> must fail closed.
        conn.execute(
            "DELETE FROM mabox_schema_migrations WHERE version = 999",
            [],
        )
        .expect("cleanup future row");
        conn.execute(
            "UPDATE mabox_schema_migrations SET checksum = 'tampered' WHERE version = 2",
            [],
        )
        .expect("tamper checksum");
        let tamper_err = check_sqlite_migrations(&conn, TEST_PG_V1, TEST_SQLITE_V1)
            .expect_err("tampered checksum must fail closed");
        assert!(tamper_err.to_string().contains("checksum mismatch"));
    }

    #[test]
    fn expand_validation_rejects_sqlite_destructive_drop_ddl_and_zero_ledger_row() {
        // Bug #31 regression: destructive DROP in sqlite_sql must be caught for Expand phase.
        let mut bad_catalog = migration_catalog(TEST_PG_V1, TEST_SQLITE_V1);
        bad_catalog[1].sqlite_sql = "ALTER TABLE mabox_nodes DROP\n  COLUMN legacy;";
        let err = validate_migration_catalog(&bad_catalog)
            .expect_err("Expand migration with SQLite DROP COLUMN must fail");
        assert!(err.to_string().contains("destructive DROP DDL"));

        // Invalid version 0 row in applied ledger must fail closed.
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        let _ = apply_sqlite_migrations(&conn, TEST_PG_V1, TEST_SQLITE_V1, "0.1.0-test")
            .expect("apply");
        conn.execute(
            "INSERT INTO mabox_schema_migrations \
             (version, name, checksum, phase, applied_unix_ms, release_id) \
             VALUES (0, 'bogus', 'abc', 'expand', 1, '0.0.0')",
            [],
        )
        .expect("insert bogus v0 row");
        let v0_err = check_sqlite_migrations(&conn, TEST_PG_V1, TEST_SQLITE_V1)
            .expect_err("version 0 ledger row must fail closed");
        assert!(v0_err.to_string().contains("below binary min_supported"));
    }

    #[test]
    fn sqlite_migrations_ignore_pg_ddl_changes_and_reconcile_legacy_v1_checksum() {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        let applied = apply_sqlite_migrations(&conn, TEST_PG_V1, TEST_SQLITE_V1, "0.1.0-old")
            .expect("initial apply");
        assert_eq!(applied.current_version, CURRENT_SCHEMA_VERSION);

        // 1. Changing PostgreSQL-only baseline DDL must NEVER break SQLite!
        let new_pg_v1 = "CREATE TABLE IF NOT EXISTS t_base (id INT PRIMARY KEY, pg_only TEXT);";
        let checked = check_sqlite_migrations(&conn, new_pg_v1, TEST_SQLITE_V1)
            .expect("SQLite must remain unaffected by PG-only DDL changes");
        assert_eq!(checked.current_version, CURRENT_SCHEMA_VERSION);

        // 2. Legacy DB that recorded an older combined PG+SQLite v1 checksum
        //    reconciles cleanly on `apply_sqlite_migrations` and updates to sqlite_checksum.
        conn.execute(
            "UPDATE mabox_schema_migrations SET checksum = 'legacy-old-pg-combined-sha' WHERE version = 1",
            [],
        )
        .expect("simulate legacy v1 checksum");
        let reconciled = apply_sqlite_migrations(&conn, new_pg_v1, TEST_SQLITE_V1, "0.1.0-new")
            .expect("apply must reconcile legacy v1 baseline checksum");
        assert_eq!(reconciled.current_version, CURRENT_SCHEMA_VERSION);
        let catalog = migration_catalog(new_pg_v1, TEST_SQLITE_V1);
        assert_eq!(reconciled.applied[0].checksum, catalog[0].sqlite_checksum());

        // 3. Tampering v2 still fails closed and includes actionable local reset hint.
        conn.execute(
            "UPDATE mabox_schema_migrations SET checksum = 'tampered-v2' WHERE version = 2",
            [],
        )
        .expect("tamper v2");
        let err = check_sqlite_migrations(&conn, new_pg_v1, TEST_SQLITE_V1)
            .expect_err("tampered v2 must still fail closed");
        let msg = err.to_string();
        assert!(msg.contains("checksum mismatch"), "msg={msg}");
        assert!(
            msg.contains("control.db"),
            "expected reset hint, got: {msg}"
        );
    }

    #[test]
    fn sqlite_checksum_verify_applied_ledger_and_v1_name_guard() {
        let catalog = migration_catalog(TEST_PG_V1, TEST_SQLITE_V1);
        let m1 = &catalog[0];
        let m2 = &catalog[1];

        // 1. `sqlite_checksum` must match the canonical SHA-256 digest of SQLite DDL
        //    (not a constant placeholder) and vary with SQLite DDL changes.
        let expected_input = format!(
            "v={}\nname={}\nphase={}\nsqlite={}",
            m1.version,
            m1.name,
            m1.phase.as_str(),
            m1.sqlite_sql
        );
        let expected_digest = sha256(expected_input.as_bytes());
        let mut expected_hex = String::with_capacity(64);
        for byte in expected_digest {
            let _ = write!(expected_hex, "{byte:02x}");
        }
        let actual_m1 = m1.sqlite_checksum();
        assert_eq!(actual_m1.len(), 64);
        assert_eq!(actual_m1, expected_hex);
        assert_ne!(actual_m1, m2.sqlite_checksum());
        let mut m1_changed = *m1;
        m1_changed.sqlite_sql = "CREATE TABLE IF NOT EXISTS t_other (id INTEGER PRIMARY KEY);";
        assert_ne!(m1_changed.sqlite_checksum(), actual_m1);

        // 2. `verify_applied_ledger` (PostgreSQL backend path) returns exact max_applied
        //    and pending versions for >=2 applied migrations, and rejects sqlite-only
        //    or tampered checksums without the SQLite reset hint.
        let applied_v1_v2 = vec![
            AppliedMigration {
                version: m1.version,
                name: m1.name.to_owned(),
                checksum: m1.checksum(),
                phase: m1.phase.as_str().to_owned(),
                applied_unix_ms: 100,
                release_id: "0.1.0".to_owned(),
            },
            AppliedMigration {
                version: m2.version,
                name: m2.name.to_owned(),
                checksum: m2.checksum(),
                phase: m2.phase.as_str().to_owned(),
                applied_unix_ms: 101,
                release_id: "0.1.0".to_owned(),
            },
        ];
        let (max_applied, pending) =
            verify_applied_ledger(&applied_v1_v2, &catalog).expect("valid v1+v2 ledger");
        assert_eq!(max_applied, 2);
        let expected_pending: Vec<u32> = (3..=CURRENT_SCHEMA_VERSION).collect();
        assert_eq!(pending, expected_pending);

        let sqlite_only_row = vec![AppliedMigration {
            version: m1.version,
            name: m1.name.to_owned(),
            checksum: m1.sqlite_checksum(),
            phase: m1.phase.as_str().to_owned(),
            applied_unix_ms: 100,
            release_id: "0.1.0".to_owned(),
        }];
        let pg_err = verify_applied_ledger(&sqlite_only_row, &catalog)
            .expect_err("PG ledger verifier must reject SQLite-only checksum");
        let pg_err_msg = pg_err.to_string();
        assert!(pg_err_msg.contains("checksum mismatch"), "msg={pg_err_msg}");
        assert!(
            !pg_err_msg.contains("control.db"),
            "PG verifier must not emit SQLite reset hint: {pg_err_msg}"
        );

        // 3. `apply_sqlite_migrations` only auto-reconciles v1 when BOTH version == 1
        //    AND name matches `baseline_control_schema`.
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        let _ = apply_sqlite_migrations(&conn, TEST_PG_V1, TEST_SQLITE_V1, "0.1.0").expect("apply");
        conn.execute(
            "UPDATE mabox_schema_migrations \
             SET name = 'tampered_v1_name', checksum = 'tampered-v1-sum' \
             WHERE version = 1",
            [],
        )
        .expect("corrupt v1 name and checksum");
        let name_guard_err = apply_sqlite_migrations(&conn, TEST_PG_V1, TEST_SQLITE_V1, "0.1.1")
            .expect_err("mismatched v1 name must not be auto-reconciled");
        assert!(
            name_guard_err.to_string().contains("checksum mismatch"),
            "unexpected error: {name_guard_err}"
        );
    }
}
