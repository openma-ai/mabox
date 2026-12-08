//! Declarative wire types for self-bootstrapped HA PostgreSQL (Patroni over
//! `mabox-dcs`), rolling `standby.signal` compaction, instant `CoW` Fork / PITR
//! branching, and linearizable 5-step promotion (Issue #90).
//!
//! Keeps the core sandbox kernel 100% database-agnostic while providing
//! zero-config, strongly validated contracts for Managed PG orchestration.

use serde::{Deserialize, Serialize};

/// Default Patroni heartbeat cadence (10 s) keeping OSS/R2 write volume
/// comfortably inside free-tier limits while preserving sub-second watch wakeups.
pub const DEFAULT_PATRONI_LOOP_WAIT_SECS: u32 = 10;
/// Default Patroni leader lease TTL (30 s) paired with Linux `/dev/watchdog`.
pub const DEFAULT_PATRONI_TTL_SECS: u32 = 30;
/// Default idle autopause TTL for ephemeral `CoW` Fork / PITR preview branches (5 min).
pub const DEFAULT_COW_FORK_AUTOPAUSE_IDLE_MS: u64 = 300_000;
/// Default replica count for a cross-3-AZ Durable HA PostgreSQL cluster.
pub const DEFAULT_DURABLE_PG_REPLICAS: u8 = 3;
/// Default maximum WAL replay polling iterations before rolling back promotion.
pub const DEFAULT_PROMOTION_MAX_REPLAY_POLLS: u32 = 30;

fn default_pool() -> String {
    "default".to_owned()
}

const fn default_durable_replicas() -> u8 {
    DEFAULT_DURABLE_PG_REPLICAS
}

const fn default_cow_autopause_ms() -> u64 {
    DEFAULT_COW_FORK_AUTOPAUSE_IDLE_MS
}

const fn default_max_replay_polls() -> u32 {
    DEFAULT_PROMOTION_MAX_REPLAY_POLLS
}

fn validate_dns_or_id(field: &str, value: &str, max_len: usize) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err(format!("{field} must be 1..={max_len} characters"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "{field} must contain only ASCII [a-zA-Z0-9._-], got {value:?}"
        ));
    }
    Ok(())
}

/// Validates a 64-character lowercase hexadecimal SHA-256 CAS digest.
///
/// # Errors
///
/// Returns an error string when `digest` is not 64 hex characters.
pub fn validate_cas_sha256(field: &str, digest: &str) -> Result<String, String> {
    let trimmed = digest.trim().to_ascii_lowercase();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{field} must be a 64-character hex SHA-256 digest, got {digest:?}"
        ));
    }
    Ok(trimmed)
}

/// Zero-config `WAL-G` continuous archive destination in S3 / Alibaba Cloud OSS / R2.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PgWalArchiveConfig {
    /// Object storage HTTPS/HTTP endpoint URL (e.g. `https://s3.us-east-1.amazonaws.com`).
    pub endpoint: String,
    /// Target bucket name storing `WAL-G` segments and base backups.
    pub bucket: String,
    /// Logical key prefix isolating this cluster's WAL timeline (e.g. `walg/pg-prod`).
    pub prefix: String,
    /// Optional explicit region override for custom VPC `SigV4` gateways (omitted by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

impl PgWalArchiveConfig {
    /// Returns the canonical `WALG_S3_PREFIX` (`s3://{bucket}/{prefix}`).
    #[must_use]
    pub fn walg_s3_prefix(&self) -> String {
        let bucket = self.bucket.trim().trim_matches('/');
        let prefix = self.prefix.trim().trim_matches('/');
        if prefix.is_empty() {
            format!("s3://{bucket}")
        } else {
            format!("s3://{bucket}/{prefix}")
        }
    }

    /// Validates archive endpoint, bucket, and prefix fields.
    ///
    /// # Errors
    ///
    /// Returns an error description if any required field is empty or malformed.
    pub fn validate(&self) -> Result<(), String> {
        let ep = self.endpoint.trim();
        if !(ep.starts_with("https://") || ep.starts_with("http://"))
            || ep
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(format!(
                "wal_archive.endpoint must be a clean http(s):// URL, got {:?}",
                self.endpoint
            ));
        }
        let bucket = self.bucket.trim();
        if bucket.is_empty()
            || bucket.contains('/')
            || bucket
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err("wal_archive.bucket must be a non-empty bucket name without '/'".into());
        }
        let prefix = self.prefix.trim();
        if prefix.contains("..")
            || prefix
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err("wal_archive.prefix must not contain '..' or whitespace".into());
        }
        Ok(())
    }
}

/// Immutable CAS baseline (`Base_N`) produced by the rolling `standby.signal`
/// compactor as a compact lazy-chunked `DiskDeltaRef` rootfs image.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PgBaselineRef {
    /// Monotonic human-readable baseline identifier (e.g. `"base-0001"`).
    pub base_id: String,
    /// 64-char hex SHA-256 CAS digest of the immutable `Base_N` disk baseline.
    pub cas_digest: String,
    /// PostgreSQL timeline ID (`>= 1`) preserved by the archive-standby compactor.
    pub timeline_id: u32,
    /// Clean restartpoint WAL LSN flushed during archive-standby shutdown (`> 0`).
    pub restartpoint_lsn: u64,
    /// Creation timestamp (Unix ms).
    pub created_unix_ms: u64,
}

impl PgBaselineRef {
    /// Returns the `mabox` lazy-chunked CAS rootfs image reference (`cas://<sha256>`).
    #[must_use]
    pub fn cas_image_ref(&self) -> String {
        format!("cas://{}", self.cas_digest.trim().to_ascii_lowercase())
    }

    /// Validates baseline identity, CAS digest, timeline, and restartpoint LSN.
    ///
    /// # Errors
    ///
    /// Returns an error description if any invariant is violated.
    pub fn validate(&self) -> Result<(), String> {
        validate_dns_or_id("base_id", &self.base_id, 64)?;
        let _ = validate_cas_sha256("cas_digest", &self.cas_digest)?;
        if self.timeline_id == 0 {
            return Err("timeline_id must be >= 1".into());
        }
        if self.restartpoint_lsn == 0 {
            return Err("restartpoint_lsn must be > 0".into());
        }
        Ok(())
    }
}

/// Point-in-Time Recovery (PITR) replay boundary for an instant `CoW` Fork branch.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PgPitrTarget {
    /// Replay all archived `WAL-G` segments up to the latest committed transaction.
    #[default]
    Latest,
    /// Replay archived `WAL-G` segments up to an exact RFC 3339 / ISO-8601 timestamp.
    TimestampIso8601 { timestamp: String },
    /// Replay archived `WAL-G` segments up to a specific numeric WAL LSN (`> 0`).
    TargetLsn { lsn: u64 },
}

impl PgPitrTarget {
    /// Validates target bounds.
    ///
    /// # Errors
    ///
    /// Returns an error when a timestamp is blank/malformed or a target LSN is zero.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Latest => Ok(()),
            Self::TimestampIso8601 { timestamp } => {
                let ts = timestamp.trim();
                if ts.len() < 10
                    || ts.len() > 64
                    || ts.bytes().any(|b| b.is_ascii_control() || b == b'\'')
                {
                    return Err(format!(
                        "pitr_target.timestamp must be a clean ISO-8601 timestamp, got {timestamp:?}"
                    ));
                }
                Ok(())
            }
            Self::TargetLsn { lsn } => {
                if *lsn == 0 {
                    return Err("pitr_target.lsn must be > 0".into());
                }
                Ok(())
            }
        }
    }
}

/// Declarative specification for a cross-AZ Durable Managed PostgreSQL cluster
/// running Patroni (`failsafe_mode: true`, `synchronous_mode: true`, `use_pg_rewind: true`)
/// over `mabox-dcs`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PgDurableClusterSpec {
    pub tenant: String,
    pub cluster_id: String,
    pub image_ref: String,
    #[serde(default = "default_pool")]
    pub pool: String,
    #[serde(default = "default_durable_replicas")]
    pub replica_count: u8,
    pub vcpu_count: u8,
    pub memory_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_size_mib: Option<u32>,
    pub dcs_endpoints: Vec<String>,
    pub wal_archive: PgWalArchiveConfig,
    /// Optional explicit anti-affinity key override (defaults to `pg-cluster:{cluster_id}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anti_affinity_key: Option<String>,
}

impl PgDurableClusterSpec {
    /// Resolves the canonical anti-affinity group key for this cluster.
    #[must_use]
    pub fn effective_anti_affinity_key(&self) -> String {
        self.anti_affinity_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || format!("pg-cluster:{}", self.cluster_id.trim()),
                str::to_owned,
            )
    }

    /// Validates cluster shape, endpoints, and WAL archive configuration.
    ///
    /// # Errors
    ///
    /// Returns an error string on invalid inputs.
    pub fn validate(&self) -> Result<(), String> {
        validate_dns_or_id("tenant", &self.tenant, 64)?;
        validate_dns_or_id("cluster_id", &self.cluster_id, 48)?;
        if self.image_ref.trim().is_empty() {
            return Err("image_ref must not be empty".into());
        }
        if self.replica_count == 0 {
            return Err("replica_count must be >= 1".into());
        }
        if self.vcpu_count == 0 || self.memory_mib < 256 {
            return Err("vcpu_count must be >= 1 and memory_mib >= 256".into());
        }
        if self.dcs_endpoints.is_empty() {
            return Err("dcs_endpoints must contain at least one mabox-dcs URL".into());
        }
        for ep in &self.dcs_endpoints {
            let trimmed = ep.trim();
            if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
                return Err(format!("invalid mabox-dcs endpoint URL: {ep:?}"));
            }
        }
        self.wal_archive.validate()
    }
}

/// Declarative specification for one rolling `standby.signal` Compactor round
/// advancing `Base_{N-1} + recent WAL-G -> Base_N` with zero primary I/O impact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PgCompactorSpec {
    pub tenant: String,
    pub cluster_id: String,
    pub next_base_id: String,
    pub previous_base: PgBaselineRef,
    pub wal_archive: PgWalArchiveConfig,
    #[serde(default = "default_pool")]
    pub pool: String,
    pub vcpu_count: u8,
    pub memory_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_size_mib: Option<u32>,
}

impl PgCompactorSpec {
    /// Validates compactor spec invariants.
    ///
    /// # Errors
    ///
    /// Returns an error if identifiers, base ref, compute shape, or WAL archive are invalid.
    pub fn validate(&self) -> Result<(), String> {
        validate_dns_or_id("tenant", &self.tenant, 64)?;
        validate_dns_or_id("cluster_id", &self.cluster_id, 48)?;
        validate_dns_or_id("next_base_id", &self.next_base_id, 64)?;
        if self.next_base_id.trim() == self.previous_base.base_id.trim() {
            return Err("next_base_id must differ from previous_base.base_id".into());
        }
        self.previous_base.validate()?;
        self.wal_archive.validate()?;
        if self.vcpu_count == 0 || self.memory_mib < 256 {
            return Err("compactor vcpu_count must be >= 1 and memory_mib >= 256".into());
        }
        Ok(())
    }
}

/// Declarative specification for an instant zero-copy `CoW` Fork / PITR Time Machine
/// sandbox booted lazily from `Base_N` + tail `WAL-G` replay with idle `autopause`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PgCowForkSpec {
    pub tenant: String,
    pub source_cluster_id: String,
    pub branch_id: String,
    pub base: PgBaselineRef,
    pub wal_archive: PgWalArchiveConfig,
    #[serde(default)]
    pub pitr_target: PgPitrTarget,
    #[serde(default = "default_cow_autopause_ms")]
    pub autopause_idle_ttl_ms: u64,
    #[serde(default = "default_pool")]
    pub pool: String,
    pub vcpu_count: u8,
    pub memory_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_size_mib: Option<u32>,
}

impl PgCowForkSpec {
    /// Validates `CoW` fork / PITR branch inputs.
    ///
    /// # Errors
    ///
    /// Returns an error if branch identity, base ref, PITR target, or autopause TTL are invalid.
    pub fn validate(&self) -> Result<(), String> {
        validate_dns_or_id("tenant", &self.tenant, 64)?;
        validate_dns_or_id("source_cluster_id", &self.source_cluster_id, 48)?;
        validate_dns_or_id("branch_id", &self.branch_id, 48)?;
        self.base.validate()?;
        self.wal_archive.validate()?;
        self.pitr_target.validate()?;
        if self.autopause_idle_ttl_ms == 0 {
            return Err("autopause_idle_ttl_ms must be > 0 for CoW fork branches".into());
        }
        if self.vcpu_count == 0 || self.memory_mib < 256 {
            return Err("branch vcpu_count must be >= 1 and memory_mib >= 256".into());
        }
        Ok(())
    }
}

/// Plan input for linearizable 5-step Branch-to-Production Promotion / Planned Switchover.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PgPromotionPlan {
    pub tenant: String,
    pub source_branch_sandbox: String,
    pub target_cluster_id: String,
    pub target_replica_sandbox: String,
    pub base_route_generation: u64,
    #[serde(default = "default_max_replay_polls")]
    pub max_replay_polls: u32,
}

impl PgPromotionPlan {
    /// Validates promotion plan inputs.
    ///
    /// # Errors
    ///
    /// Returns an error if identifiers are invalid or `max_replay_polls == 0`.
    pub fn validate(&self) -> Result<(), String> {
        validate_dns_or_id("tenant", &self.tenant, 64)?;
        validate_dns_or_id("source_branch_sandbox", &self.source_branch_sandbox, 64)?;
        validate_dns_or_id("target_cluster_id", &self.target_cluster_id, 48)?;
        validate_dns_or_id("target_replica_sandbox", &self.target_replica_sandbox, 64)?;
        if self.source_branch_sandbox.trim() == self.target_replica_sandbox.trim() {
            return Err("source_branch_sandbox and target_replica_sandbox must differ".into());
        }
        if self.max_replay_polls == 0 {
            return Err("max_replay_polls must be >= 1".into());
        }
        Ok(())
    }
}

/// Structured terminal outcome returned after executing a 5-step promotion plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum PgPromotionReceipt {
    Resumed {
        final_lsn: u64,
        replayed_lsn: u64,
        route_generation: u64,
    },
    RolledBack {
        reason: String,
        route_generation: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_archive() -> PgWalArchiveConfig {
        PgWalArchiveConfig {
            endpoint: "https://s3.us-east-1.amazonaws.com".to_owned(),
            bucket: "mabox-pg-wal".to_owned(),
            prefix: "/walg/pg-prod/".to_owned(),
            region: None,
        }
    }

    fn sample_base() -> PgBaselineRef {
        PgBaselineRef {
            base_id: "base-0001".to_owned(),
            cas_digest: "a".repeat(64),
            timeline_id: 1,
            restartpoint_lsn: 16_384,
            created_unix_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn wal_archive_and_baseline_validation_round_trips() {
        let arch = sample_archive();
        assert_eq!(arch.validate(), Ok(()));
        assert_eq!(arch.walg_s3_prefix(), "s3://mabox-pg-wal/walg/pg-prod");

        let base = sample_base();
        assert_eq!(base.validate(), Ok(()));
        assert_eq!(base.cas_image_ref(), format!("cas://{}", "a".repeat(64)));

        assert!(
            PgBaselineRef {
                cas_digest: "not-hex".to_owned(),
                ..base.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            PgBaselineRef {
                timeline_id: 0,
                ..base
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn pitr_and_cluster_specs_validate_cleanly() {
        let cluster = PgDurableClusterSpec {
            tenant: "acme".to_owned(),
            cluster_id: "orders-db".to_owned(),
            image_ref: "oci://ghcr.io/openma-ai/mabox-postgres:17".to_owned(),
            pool: "default".to_owned(),
            replica_count: 3,
            vcpu_count: 2,
            memory_mib: 2048,
            disk_size_mib: Some(20_480),
            dcs_endpoints: vec![
                "http://10.0.1.10:2379".to_owned(),
                "http://10.0.2.10:2379".to_owned(),
            ],
            wal_archive: sample_archive(),
            anti_affinity_key: None,
        };
        assert_eq!(cluster.validate(), Ok(()));
        assert_eq!(
            cluster.effective_anti_affinity_key(),
            "pg-cluster:orders-db"
        );

        let pitr = PgPitrTarget::TimestampIso8601 {
            timestamp: "2026-12-08T12:00:00Z".to_owned(),
        };
        assert_eq!(pitr.validate(), Ok(()));
        assert!(PgPitrTarget::TargetLsn { lsn: 0 }.validate().is_err());
    }
}
