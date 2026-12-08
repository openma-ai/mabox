//! Portable wire types for cross-sandbox coalesced artifact exchanges and
//! Range-based Peer CAS directory queries (Issue #84).
//!
//! Shared across `mabox-control`, `mabox-vfs`, and `mabox-node` with zero
//! extra crate dependencies and strict `#[serde(default)]` backward
//! compatibility.

use serde::{Deserialize, Serialize};

/// Default pool name used when an exchange omits an explicit `pool`.
pub const DEFAULT_EXCHANGE_POOL: &str = "default";

fn default_exchange_pool() -> String {
    DEFAULT_EXCHANGE_POOL.to_owned()
}

fn is_default_exchange_pool(pool: &str) -> bool {
    pool == DEFAULT_EXCHANGE_POOL
}

/// Durability tier for a coalesced artifact exchange.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExchangeDurabilityMode {
    /// Local CAS commit + asynchronous `upload_queue` remote OSS publication.
    /// Downstream peers can immediately pull via Peer HTTP `206 Range` before
    /// remote OSS upload finishes, with automatic failover to OSS on `429` or
    /// host loss.
    #[default]
    Durable,
    /// Stays strictly on host `NVMe` (`LocalOnly`) with zero remote OSS `PUT`s,
    /// reclaimed via reference-derived GC after explicit drop or TTL expiry.
    #[serde(alias = "local_only")]
    Ephemeral,
}

impl ExchangeDurabilityMode {
    /// Returns the canonical wire label (`"durable"` or `"ephemeral"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Durable => "durable",
            Self::Ephemeral => "ephemeral",
        }
    }
}

/// Optional declarative partitioning metadata attached to an exchange.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExchangePartitionScheme {
    /// Partitioning strategy label (e.g. `"hash"`, `"key"`, `"range"`).
    #[serde(default)]
    pub strategy: String,
    /// Optional expected partition count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_count: Option<u32>,
    /// Optional logical key field name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_field: Option<String>,
}

/// Contiguous byte span of one `partition_key` inside a sealed CAS Pack Blob.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExchangePackPartition {
    pub partition_key: String,
    pub offset: u64,
    pub len: u64,
    pub item_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_sha256: Option<String>,
}

/// Byte-range metadata for one immutable item inside a sealed CAS Pack Blob.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExchangePackItem {
    pub partition_key: String,
    pub item_key: String,
    pub offset: u64,
    pub len: u64,
    pub item_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_sandbox: Option<String>,
}

/// Sealed pack blob metadata registered under a tenant-scoped exchange.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExchangePackRecord {
    pub pack_id: String,
    pub pack_digest: String,
    pub total_bytes: u64,
    #[serde(default)]
    pub writer_fence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub barrier_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_node_id: Option<String>,
    #[serde(default)]
    pub partitions: Vec<ExchangePackPartition>,
    #[serde(default)]
    pub items: Vec<ExchangePackItem>,
    pub sealed_at_unix_ms: u64,
}

/// Tenant-scoped control-plane exchange directory record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExchangeRecord {
    pub tenant: String,
    pub exchange_id: String,
    #[serde(
        default = "default_exchange_pool",
        skip_serializing_if = "is_default_exchange_pool"
    )]
    pub pool: String,
    #[serde(default)]
    pub durability: ExchangeDurabilityMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_scheme: Option<ExchangePartitionScheme>,
    #[serde(default)]
    pub writer_fence: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub committed_barriers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packs: Vec<ExchangePackRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

impl ExchangeRecord {
    /// Returns `true` when this exchange has a TTL that has expired at `now_unix_ms`.
    #[must_use]
    pub const fn is_expired_at(&self, now_unix_ms: u64) -> bool {
        match self.expires_at_unix_ms {
            Some(expires) => now_unix_ms >= expires,
            None => false,
        }
    }
}

/// Request to create a tenant-scoped artifact exchange.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateExchangeRequest {
    pub tenant: String,
    pub exchange_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    #[serde(default)]
    pub durability: ExchangeDurabilityMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_scheme: Option<ExchangePartitionScheme>,
    #[serde(default)]
    pub initial_writer_fence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub now_unix_ms: u64,
}

/// Request to register one sealed CAS Pack Blob on an exchange.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SealPackRequest {
    pub tenant: String,
    pub exchange_id: String,
    pub pack_id: String,
    pub pack_digest: String,
    pub total_bytes: u64,
    #[serde(default)]
    pub writer_fence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub barrier_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_node_id: Option<String>,
    #[serde(default)]
    pub partitions: Vec<ExchangePackPartition>,
    #[serde(default)]
    pub items: Vec<ExchangePackItem>,
    #[serde(default)]
    pub now_unix_ms: u64,
}

/// Request to commit a fenced exchange barrier (optionally registering a final pack).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CommitBarrierRequest {
    pub tenant: String,
    pub exchange_id: String,
    pub barrier_id: String,
    #[serde(default)]
    pub writer_fence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_pack: Option<SealPackRequest>,
    #[serde(default)]
    pub now_unix_ms: u64,
}

/// Filter parameters for `list_exchange_ranges`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExchangeRangeQuery {
    pub tenant: String,
    pub exchange_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_zone: Option<String>,
    #[serde(default)]
    pub now_unix_ms: u64,
    #[serde(default)]
    pub max_heartbeat_age_ms: u64,
}

/// One item range descriptor returned by `list_exchange_ranges`, annotated with
/// live intra-cluster `peer_hints` from node heartbeats.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExchangeRangeEntry {
    pub pack_id: String,
    pub pack_digest: String,
    pub partition_key: String,
    pub item_key: String,
    pub offset: u64,
    pub len: u64,
    pub item_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_sandbox: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_hints: Vec<String>,
}

/// One whole-partition contiguous range descriptor returned alongside item
/// ranges so batch readers can pull an entire partition in 1 HTTP `206 Range`
/// request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExchangePartitionRangeEntry {
    pub pack_id: String,
    pub pack_digest: String,
    pub partition_key: String,
    pub offset: u64,
    pub len: u64,
    pub item_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_hints: Vec<String>,
}

/// Response returned by `list_exchange_ranges` (`GET /v1/exchanges/{id}/ranges`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExchangeRangesResponse {
    pub tenant: String,
    pub exchange_id: String,
    #[serde(default)]
    pub durability: ExchangeDurabilityMode,
    #[serde(default)]
    pub writer_fence: u64,
    #[serde(default)]
    pub ranges: Vec<ExchangeRangeEntry>,
    #[serde(default)]
    pub partitions: Vec<ExchangePartitionRangeEntry>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durability_mode_accepts_ephemeral_and_local_only_aliases() {
        let ep: ExchangeDurabilityMode = serde_json::from_str("\"ephemeral\"").unwrap();
        let lo: ExchangeDurabilityMode = serde_json::from_str("\"local_only\"").unwrap();
        let dur: ExchangeDurabilityMode = serde_json::from_str("\"durable\"").unwrap();
        assert_eq!(ep, ExchangeDurabilityMode::Ephemeral);
        assert_eq!(lo, ExchangeDurabilityMode::Ephemeral);
        assert_eq!(dur, ExchangeDurabilityMode::Durable);
    }

    #[test]
    fn exchange_record_round_trips_and_evaluates_expiry() {
        let rec = ExchangeRecord {
            tenant: "acme".to_owned(),
            exchange_id: "ex-1".to_owned(),
            pool: DEFAULT_EXCHANGE_POOL.to_owned(),
            durability: ExchangeDurabilityMode::Ephemeral,
            ttl_ms: Some(1_000),
            expires_at_unix_ms: Some(5_000),
            partition_scheme: Some(ExchangePartitionScheme {
                strategy: "hash".to_owned(),
                partition_count: Some(8),
                key_field: Some("bucket".to_owned()),
            }),
            writer_fence: 2,
            committed_barriers: vec!["b1".to_owned()],
            packs: Vec::new(),
            idempotency_key: Some("idem-1".to_owned()),
            created_at_unix_ms: 4_000,
            updated_at_unix_ms: 4_000,
        };
        assert!(!rec.is_expired_at(4_999));
        assert!(rec.is_expired_at(5_000));
        let json = serde_json::to_string(&rec).unwrap();
        let decoded: ExchangeRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, rec);
    }
}
