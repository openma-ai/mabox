//! Host-side cross-sandbox coalesced artifact packing & Range-based Peer CAS
//! exchange (`CoalescedPackSink`, `PackManifest`, `PackIndex`; Issue #84).
//!
//! Coalesces small immutable outputs from multiple concurrent sandboxes on one
//! host into standard immutable SHA-256 CAS blobs (`objects/sha256/...`) laid
//! out **contiguously by `partition_key`**, so downstream consumers can execute:
//! - Single-item point reads (`offset..offset+len`) in 1 HTTP `206 Range` GET, or
//! - Whole-partition batch reads (`partition_offset..partition_end`) in 1
//!   contiguous HTTP `206 Range` GET.
//!
//! Built directly over the existing `LayerStore` + `peer_server.rs` +
//! `PeerFallbackBackend::fetch_blob_range_verified` + `upload_queue.rs` data
//! plane with zero new P2P protocols.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_core::fsm::checkpoint::{
    ExchangePackError, PackStageDecision, evaluate_exchange_writer_fence,
    evaluate_pack_stage_admission,
};
use serde::{Deserialize, Serialize};

use crate::{
    ArtifactBackend, BlobRef, CheckpointUploadManager, DEFAULT_BDP_MIN_TTFB_SAMPLES, Digest,
    LayerStore, OssBdpPolicy, OssBdpSnapshot, OssBdpTelemetry, PendingRemoteUpload, Sha256,
    StorageError, hex_encode,
};

/// Current schema version for [`PackManifest`].
pub const PACK_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Default maximum bytes coalesced into one sealed Pack Blob (`64 MiB`).
pub const DEFAULT_PACK_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum items coalesced into one sealed Pack Blob.
pub const DEFAULT_PACK_MAX_ITEMS: usize = 4096;
/// Default maximum concurrent open exchanges buffered on one host.
pub const DEFAULT_PACK_MAX_OPEN_EXCHANGES: usize = 64;
/// Default host-wide ceiling across all open exchange staging streams (`512 MiB`).
pub const DEFAULT_PACK_MAX_TOTAL_STAGED_BYTES: u64 = 512 * 1024 * 1024;
/// Default flush window before an open exchange is eligible for periodic sealing.
pub const DEFAULT_PACK_FLUSH_WINDOW: Duration = Duration::from_secs(5);
/// Default minimum item size (`4 KiB`) eligible for cross-pack item-SHA256 dedup (`ADR-021`).
pub const DEFAULT_PACK_DEDUP_MIN_ITEM_BYTES: u64 = 4 * 1024;
/// Default maximum live-byte ratio (`0.35`) below which Range-only pack compaction
/// is Pareto-improving (rewrite amplification `<= 0.54x`; `ADR-021`).
pub const DEFAULT_PACK_COMPACTION_MAX_LIVE_RATIO: f64 = 0.35;
/// Default minimum dead bytes (`4 MiB`) required before paying one compaction `PUT` (`ADR-021`).
pub const DEFAULT_PACK_COMPACTION_MIN_DEAD_BYTES: u64 = 4 * 1024 * 1024;

static PACK_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generational lifecycle cohort for coalesced Pack Blobs (`ADR-021`).
///
/// Separating short-lived artifacts from long-lived artifacts prevents
/// ephemeral items from pinning durable packs and enables `$O(1)` cloud bucket
/// lifecycle expiration per cohort prefix.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PackTtlCohort {
    /// Short-lived artifacts (`<= 1 hour`, e.g. RL trajectories / scratch).
    Ephemeral1h,
    /// Session-scoped artifacts (`> 1 hour` and `<= 24 hours`).
    Session24h,
    /// Long-lived / no-TTL artifacts (`> 24 hours` or `None`).
    #[default]
    LongLived,
}

impl PackTtlCohort {
    /// Upper TTL boundary for [`Self::Ephemeral1h`] (`1 hour` in milliseconds).
    pub const ONE_HOUR_MS: u64 = 3_600_000;
    /// Upper TTL boundary for [`Self::Session24h`] (`24 hours` in milliseconds).
    pub const TWENTY_FOUR_HOURS_MS: u64 = 86_400_000;

    /// Classifies an optional exchange TTL into its generational cohort.
    #[must_use]
    pub const fn from_ttl_ms(ttl_ms: Option<u64>) -> Self {
        match ttl_ms {
            Some(ms) if ms <= Self::ONE_HOUR_MS => Self::Ephemeral1h,
            Some(ms) if ms <= Self::TWENTY_FOUR_HOURS_MS => Self::Session24h,
            _ => Self::LongLived,
        }
    }

    /// Returns the cloud bucket lifecycle prefix associated with this cohort.
    #[must_use]
    pub const fn storage_prefix(self) -> &'static str {
        match self {
            Self::Ephemeral1h => "ephemeral",
            Self::Session24h => "session",
            Self::LongLived => "long-lived",
        }
    }
}

/// Content-addressed cross-pack Range pointer for deduplicated items (`ADR-021`).
///
/// When a staged item's `item_sha256` already exists in a previously sealed
/// pack within the **same `(tenant_id, ttl_cohort)`**, the new pack omits
/// duplicating the payload bytes and records this verified byte-range pointer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExternalItemRef {
    pub pack_digest: Digest,
    pub offset: u64,
    pub len: u64,
}

type DedupMap = BTreeMap<(String, PackTtlCohort, Digest), ExternalItemRef>;

/// Shared handle receiving `(partition_key, partition_sha256, partition_bytes)`
/// entries as [`ChainedPartitionReader`] finishes each partition segment.
pub type CompletedPartitionDigests = Arc<Mutex<Vec<(String, Digest, u64)>>>;

/// Process-local, tenant- and cohort-isolated item-SHA256 deduplication index (`ADR-021`).
///
/// Entries are strictly keyed by `(tenant_id, ttl_cohort, item_sha256)` so:
/// 1. Tenants can never observe or share each other's artifact bytes, and
/// 2. Long-lived packs can never hold dangling pointers into short-lived
///    ephemeral packs.
#[derive(Clone, Debug, Default)]
pub struct PackItemDedupIndex {
    inner: Arc<Mutex<DedupMap>>,
}

impl PackItemDedupIndex {
    /// Creates an empty [`PackItemDedupIndex`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Looks up an existing verified Range pointer for `(tenant_id, ttl_cohort, item_sha256)`.
    #[must_use]
    pub fn lookup(
        &self,
        tenant_id: &str,
        ttl_cohort: PackTtlCohort,
        item_sha256: &Digest,
    ) -> Option<ExternalItemRef> {
        let key = (tenant_id.to_owned(), ttl_cohort, item_sha256.clone());
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned()
    }

    /// Records every inline item from a sealed [`PackManifest`] under its
    /// `(tenant_id, ttl_cohort)` scope.
    pub fn record_manifest(&self, manifest: &PackManifest) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        for item in &manifest.items {
            if item.external_ref.is_some() || item.len == 0 {
                continue;
            }
            let key = (
                manifest.tenant_id.clone(),
                manifest.ttl_cohort,
                item.item_sha256.clone(),
            );
            guard.entry(key).or_insert_with(|| ExternalItemRef {
                pack_digest: manifest.pack_digest.clone(),
                offset: item.offset,
                len: item.len,
            });
        }
    }

    /// Removes all index pointers referencing `pack_digest` (for example after
    /// compaction or GC retires an old pack).
    pub fn evict_pack(&self, pack_digest: &Digest) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let before = guard.len();
        guard.retain(|_, ext| ext.pack_digest != *pack_digest);
        before.saturating_sub(guard.len())
    }

    /// Returns the number of indexed deduplication entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Returns `true` when the deduplication index is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

struct ActivePartitionSegment {
    file: File,
    hasher: Sha256,
    bytes_read: u64,
}

enum ChainedPartitionState {
    Idle,
    Open(Box<ActivePartitionSegment>),
    Failed,
}

/// Zero-copy sequential reader chaining ordered per-partition staging files
/// into one contiguous byte stream while computing per-partition SHA-256
/// digests on the fly (`ADR-021`).
///
/// Eliminates the double-copy local `.pack-seal-*.blob` temporary file when
/// sealing packs into local CAS or streaming directly to `ObjectStore::put_reader`.
pub struct ChainedPartitionReader {
    segments: Vec<(String, PathBuf, u64)>,
    current_idx: usize,
    state: ChainedPartitionState,
    completed: CompletedPartitionDigests,
}

impl std::fmt::Debug for ChainedPartitionReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let current_bytes_read = match &self.state {
            ChainedPartitionState::Open(active) => active.bytes_read,
            ChainedPartitionState::Idle | ChainedPartitionState::Failed => 0,
        };
        f.debug_struct("ChainedPartitionReader")
            .field("segment_count", &self.segments.len())
            .field("current_idx", &self.current_idx)
            .field("current_bytes_read", &current_bytes_read)
            .finish_non_exhaustive()
    }
}

impl ChainedPartitionReader {
    /// Creates a chained reader over `(partition_key, staging_path, expected_bytes)`
    /// tuples together with a handle receiving verified per-partition SHA-256 digests
    /// as each segment completes.
    #[must_use]
    pub fn new(segments: Vec<(String, PathBuf, u64)>) -> (Self, CompletedPartitionDigests) {
        let completed = Arc::new(Mutex::new(Vec::with_capacity(segments.len())));
        (
            Self {
                segments,
                current_idx: 0,
                state: ChainedPartitionState::Idle,
                completed: Arc::clone(&completed),
            },
            completed,
        )
    }

    #[cfg(test)]
    fn has_active_segment(&self) -> bool {
        matches!(self.state, ChainedPartitionState::Open(_))
    }

    fn record_completed_segment(&mut self, part_key: String, hasher: Sha256, bytes_read: u64) {
        let digest = Digest(hex_encode(&hasher.finalize()));
        self.completed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((part_key, digest, bytes_read));
        self.current_idx += 1;
    }

    fn finish_open_segment(&mut self, active: ActivePartitionSegment) -> io::Result<()> {
        let (part_key, _, expected) = &self.segments[self.current_idx];
        if active.bytes_read != *expected {
            self.state = ChainedPartitionState::Failed;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "partition {part_key:?} staged file size mismatch: read {} != expected {expected}",
                    active.bytes_read
                ),
            ));
        }
        let part_key = part_key.clone();
        self.record_completed_segment(part_key, active.hasher, active.bytes_read);
        Ok(())
    }
}

impl Read for ChainedPartitionReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if matches!(self.state, ChainedPartitionState::Failed) {
            return Err(io::Error::other(
                "chained partition reader failed on an earlier segment error",
            ));
        }
        loop {
            if self.current_idx >= self.segments.len() {
                return Ok(0);
            }
            if matches!(self.state, ChainedPartitionState::Idle) {
                let (part_key, path, expected) = &self.segments[self.current_idx];
                if *expected == 0 {
                    let part_key = part_key.clone();
                    self.record_completed_segment(part_key, Sha256::new(), 0);
                    continue;
                }
                let file = File::open(path)?;
                self.state = ChainedPartitionState::Open(Box::new(ActivePartitionSegment {
                    file,
                    hasher: Sha256::new(),
                    bytes_read: 0,
                }));
            }
            let read_res = match &mut self.state {
                ChainedPartitionState::Open(active) => active.file.read(buf),
                ChainedPartitionState::Idle => Ok(0),
                ChainedPartitionState::Failed => {
                    return Err(io::Error::other(
                        "chained partition reader failed on an earlier segment error",
                    ));
                }
            };
            match read_res {
                Ok(0) => {
                    if let ChainedPartitionState::Open(active) =
                        std::mem::replace(&mut self.state, ChainedPartitionState::Idle)
                    {
                        self.finish_open_segment(*active)?;
                    }
                }
                Ok(n) => {
                    if let ChainedPartitionState::Open(active) = &mut self.state {
                        active.hasher.update(&buf[..n]);
                        active.bytes_read = active.bytes_read.saturating_add(n as u64);
                    }
                    return Ok(n);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => return Err(err),
                Err(err) => {
                    self.state = ChainedPartitionState::Failed;
                    return Err(err);
                }
            }
        }
    }
}

/// Durability mode for a coalesced artifact pack exchange.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackDurabilityMode {
    /// Local immutable CAS commit + async `upload_queue.rs` remote publication.
    /// Immediately servable over Peer CAS before remote OSS upload completes.
    #[default]
    Durable,
    /// Stays strictly on local host `NVMe` (`LocalOnly`) with zero remote OSS
    /// `PUT`s, reclaimed via reference-derived GC pins on explicit drop or TTL.
    #[serde(alias = "local_only")]
    Ephemeral,
}

/// Contiguous byte span of one `partition_key` inside a sealed CAS Pack Blob.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackPartitionSpan {
    pub partition_key: String,
    pub offset: u64,
    pub len: u64,
    pub item_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition_sha256: Option<Digest>,
}

/// Offset and integrity metadata for one immutable item inside a Pack Blob.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackItemEntry {
    pub partition_key: String,
    pub item_key: String,
    pub offset: u64,
    pub len: u64,
    pub item_sha256: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_sandbox: Option<String>,
    /// Present when this item's payload is deduplicated against an existing
    /// sealed pack in the same `(tenant_id, ttl_cohort)` (`ADR-021`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<ExternalItemRef>,
}

impl PackItemEntry {
    /// Returns the logical item byte length, whether stored inline in this pack
    /// or referenced via [`ExternalItemRef`].
    #[must_use]
    pub fn logical_len(&self) -> u64 {
        self.external_ref.as_ref().map_or(self.len, |ext| ext.len)
    }
}

/// Compact offset index for a single immutable CAS Pack Blob.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackIndex {
    pub pack_digest: Digest,
    pub total_bytes: u64,
    #[serde(default)]
    pub partitions: BTreeMap<String, PackPartitionSpan>,
    #[serde(default)]
    pub items: Vec<PackItemEntry>,
}

/// Full immutable manifest describing a sealed coalesced Pack Blob.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackManifest {
    #[serde(default = "default_pack_schema_version")]
    pub schema_version: u32,
    pub tenant_id: String,
    pub exchange_id: String,
    pub pack_id: String,
    #[serde(default)]
    pub writer_fence: u64,
    #[serde(default)]
    pub durability: PackDurabilityMode,
    /// Generational lifecycle cohort derived from exchange TTL (`ADR-021`).
    #[serde(default)]
    pub ttl_cohort: PackTtlCohort,
    pub pack_digest: Digest,
    pub total_bytes: u64,
    /// Partition byte spans keyed by `partition_key` (`offset..offset+len` is
    /// strictly contiguous inside the CAS blob).
    #[serde(default)]
    pub partitions: BTreeMap<String, PackPartitionSpan>,
    /// Per-item byte ranges grouped contiguously by `partition_key`.
    #[serde(default)]
    pub items: Vec<PackItemEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    pub created_at_unix_ms: u64,
}

const fn default_pack_schema_version() -> u32 {
    PACK_MANIFEST_SCHEMA_VERSION
}

impl PackManifest {
    /// Extracts the compact [`PackIndex`] view for this manifest.
    #[must_use]
    pub fn to_index(&self) -> PackIndex {
        PackIndex {
            pack_digest: self.pack_digest.clone(),
            total_bytes: self.total_bytes,
            partitions: self.partitions.clone(),
            items: self.items.clone(),
        }
    }

    /// Looks up the contiguous partition span for `partition_key`.
    #[must_use]
    pub fn partition_span(&self, partition_key: &str) -> Option<&PackPartitionSpan> {
        self.partitions.get(partition_key)
    }

    /// Looks up one item entry by `(partition_key, item_key)`.
    #[must_use]
    pub fn find_item(&self, partition_key: &str, item_key: &str) -> Option<&PackItemEntry> {
        self.items
            .iter()
            .find(|item| item.partition_key == partition_key && item.item_key == item_key)
    }

    /// Returns all items belonging to `partition_key` in pack offset order.
    #[must_use]
    pub fn partition_items(&self, partition_key: &str) -> Vec<&PackItemEntry> {
        self.items
            .iter()
            .filter(|item| item.partition_key == partition_key)
            .collect()
    }

    /// Validates pack span contiguity, bounds, and partition/item consistency.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Backend`] when any span or item range is invalid.
    pub fn validate(&self) -> Result<(), StorageError> {
        validate_pack_manifest(self)
    }
}

/// Validates that every partition span and item entry in `manifest` is bounded
/// by `manifest.total_bytes`, non-overlapping, and contiguously laid out by
/// `partition_key`.
///
/// # Errors
///
/// Returns [`StorageError::Backend`] on any structural violation.
#[allow(clippy::too_many_lines)]
pub fn validate_pack_manifest(manifest: &PackManifest) -> Result<(), StorageError> {
    if manifest.schema_version != PACK_MANIFEST_SCHEMA_VERSION {
        return Err(StorageError::Backend(format!(
            "unsupported pack manifest schema_version {}",
            manifest.schema_version
        )));
    }
    if manifest.tenant_id.trim().is_empty()
        || manifest.exchange_id.trim().is_empty()
        || manifest.pack_id.trim().is_empty()
    {
        return Err(StorageError::Backend(
            "pack manifest tenant_id, exchange_id, and pack_id must be non-empty".into(),
        ));
    }

    let mut spans: Vec<&PackPartitionSpan> = manifest.partitions.values().collect();
    spans.sort_by_key(|span| span.offset);
    let mut prev_end = 0_u64;
    for span in &spans {
        if span.offset < prev_end {
            return Err(StorageError::Backend(format!(
                "overlapping partition span {:?} at offset {} < {}",
                span.partition_key, span.offset, prev_end
            )));
        }
        let end = span.offset.checked_add(span.len).ok_or_else(|| {
            StorageError::Backend(format!(
                "partition span {:?} offset overflow",
                span.partition_key
            ))
        })?;
        if end > manifest.total_bytes {
            return Err(StorageError::Backend(format!(
                "partition span {:?} [{}, {}) exceeds total_bytes {}",
                span.partition_key, span.offset, end, manifest.total_bytes
            )));
        }
        prev_end = end;
    }

    let mut counts: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    for item in &manifest.items {
        let span = manifest
            .partitions
            .get(&item.partition_key)
            .ok_or_else(|| {
                StorageError::Backend(format!(
                    "item {:?} references undeclared partition {:?}",
                    item.item_key, item.partition_key
                ))
            })?;
        let span_end = span.offset + span.len;
        if let Some(ext) = &item.external_ref {
            if item.len != 0 {
                return Err(StorageError::Backend(format!(
                    "deduplicated item {:?} with external_ref must have inline len == 0, got {}",
                    item.item_key, item.len
                )));
            }
            if ext.len == 0 {
                return Err(StorageError::Backend(format!(
                    "deduplicated item {:?} external_ref must have len > 0",
                    item.item_key
                )));
            }
            if ext.offset.checked_add(ext.len).is_none() {
                return Err(StorageError::Backend(format!(
                    "deduplicated item {:?} external_ref range overflow",
                    item.item_key
                )));
            }
        }
        let item_end = item.offset.checked_add(item.len).ok_or_else(|| {
            StorageError::Backend(format!("item {:?} offset overflow", item.item_key))
        })?;
        if item.offset < span.offset || item_end > span_end {
            return Err(StorageError::Backend(format!(
                "item {:?} [{}, {}) falls outside partition {:?} [{}, {})",
                item.item_key, item.offset, item_end, item.partition_key, span.offset, span_end
            )));
        }
        let entry = counts
            .entry(item.partition_key.as_str())
            .or_insert((0_u64, span.offset));
        if item.offset < entry.1 {
            return Err(StorageError::Backend(format!(
                "items in partition {:?} overlap or are out of order at {:?}",
                item.partition_key, item.item_key
            )));
        }
        entry.0 = entry.0.saturating_add(1);
        entry.1 = item_end;
    }

    for (key, span) in &manifest.partitions {
        let actual_count = counts.get(key.as_str()).map_or(0, |(c, _)| *c);
        if actual_count != span.item_count {
            return Err(StorageError::Backend(format!(
                "partition {key:?} declares item_count={} but contains {actual_count} items",
                span.item_count
            )));
        }
    }

    Ok(())
}

/// Bounded host-local staging quotas and flush window for [`CoalescedPackSink`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoalescedPackSinkConfig {
    /// Hard maximum byte size per sealed Pack Blob (triggers auto-seal before overflow).
    pub max_pack_bytes: u64,
    /// Hard maximum item count per sealed Pack Blob (triggers auto-seal before overflow).
    pub max_pack_items: usize,
    /// Hard maximum concurrent open exchanges on this host.
    pub max_open_exchanges: usize,
    /// Hard host-wide ceiling on staged uncommitted bytes across all exchanges (`0` = disabled).
    pub max_total_staged_bytes: u64,
    /// Periodic flush window after which an open non-empty exchange is eligible for sealing.
    pub flush_window: Duration,
    /// Optional explicit directory for per-partition `NVMe` staging files
    /// (defaults to `<layer_store.root()>/pack_staging`).
    pub staging_root: Option<PathBuf>,
}

impl Default for CoalescedPackSinkConfig {
    fn default() -> Self {
        Self {
            max_pack_bytes: DEFAULT_PACK_MAX_BYTES,
            max_pack_items: DEFAULT_PACK_MAX_ITEMS,
            max_open_exchanges: DEFAULT_PACK_MAX_OPEN_EXCHANGES,
            max_total_staged_bytes: DEFAULT_PACK_MAX_TOTAL_STAGED_BYTES,
            flush_window: DEFAULT_PACK_FLUSH_WINDOW,
            staging_root: None,
        }
    }
}

/// Initialization options for opening one tenant-scoped exchange on a host sink.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExchangeSinkOptions {
    pub tenant_id: String,
    pub exchange_id: String,
    pub durability: PackDurabilityMode,
    pub writer_fence: u64,
    /// Optional TTL in milliseconds (primarily for `Ephemeral` exchanges).
    pub ttl_ms: Option<u64>,
}

/// Result of sealing one immutable Pack Blob.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedPack {
    pub manifest: PackManifest,
    pub blob: BlobRef,
    /// Present when `durability == PackDurabilityMode::Durable` and an async
    /// [`CheckpointUploadManager`] queued background raw remote upload.
    pub pending_upload: Option<PendingRemoteUpload>,
}

/// Result of staging one item into [`CoalescedPackSink`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StageItemOutcome {
    pub staged_bytes: u64,
    pub staged_items: usize,
    /// Present when adding this item crossed `max_pack_bytes` or `max_pack_items`
    /// and triggered an automatic seal of the prior batch before staging.
    pub auto_sealed: Option<SealedPack>,
}

/// Telemetry counters exposed by [`CoalescedPackSink`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoalescedPackSinkStats {
    pub open_exchanges: usize,
    pub total_staged_bytes: u64,
    pub total_staged_items: usize,
    pub sealed_packs_total: u64,
    pub sealed_items_total: u64,
    pub sealed_bytes_total: u64,
    /// Items whose payload bytes were deduplicated via `PackItemDedupIndex`.
    pub dedup_hit_items_total: u64,
    /// Payload bytes avoided locally and remotely via item-SHA256 deduplication.
    pub dedup_saved_bytes_total: u64,
}

#[derive(Clone, Debug)]
struct StagedItemMeta {
    item_key: String,
    local_offset: u64,
    len: u64,
    item_sha256: Digest,
    producer_sandbox: Option<String>,
    external_ref: Option<ExternalItemRef>,
}

#[derive(Debug)]
struct PartitionStageBuffer {
    path: PathBuf,
    bytes: u64,
    items: Vec<StagedItemMeta>,
}

#[derive(Debug)]
struct OpenExchangeState {
    tenant_id: String,
    exchange_id: String,
    durability: PackDurabilityMode,
    ttl_cohort: PackTtlCohort,
    writer_fence: u64,
    ttl_ms: Option<u64>,
    expires_at_unix_ms: Option<u64>,
    opened_at: Instant,
    next_pack_seq: u64,
    staged_bytes: u64,
    staged_items: usize,
    partitions: BTreeMap<String, PartitionStageBuffer>,
    sealed_manifests: Vec<PackManifest>,
}

#[derive(Debug, Default)]
struct SinkInnerState {
    /// Keyed strictly by `(tenant_id, exchange_id)` so artifacts from distinct
    /// tenants can NEVER mix in staging or sealed packs.
    exchanges: BTreeMap<(String, String), OpenExchangeState>,
    total_staged_bytes: u64,
    total_staged_items: usize,
    sealed_packs_total: u64,
    sealed_items_total: u64,
    sealed_bytes_total: u64,
    dedup_hit_items_total: u64,
    dedup_saved_bytes_total: u64,
}

struct DetachedBatch {
    tenant_id: String,
    exchange_id: String,
    durability: PackDurabilityMode,
    ttl_cohort: PackTtlCohort,
    writer_fence: u64,
    expires_at_unix_ms: Option<u64>,
    pack_seq: u64,
    partitions: BTreeMap<String, PartitionStageBuffer>,
}

/// Host-local, quota-enforced cross-sandbox coalesced artifact packer backed by
/// [`LayerStore`] local `NVMe` staging and optional [`CheckpointUploadManager`]
/// async remote upload.
#[derive(Clone)]
pub struct CoalescedPackSink {
    store: LayerStore,
    upload_manager: Option<Arc<CheckpointUploadManager>>,
    config: CoalescedPackSinkConfig,
    staging_root: PathBuf,
    state: Arc<Mutex<SinkInnerState>>,
    bdp: Option<Arc<OssBdpTelemetry>>,
    bdp_policy: OssBdpPolicy,
    dedup_index: Option<Arc<PackItemDedupIndex>>,
    dedup_min_item_bytes: u64,
}

impl std::fmt::Debug for CoalescedPackSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoalescedPackSink")
            .field("config", &self.config)
            .field("staging_root", &self.staging_root)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl CoalescedPackSink {
    /// Creates a new host-local [`CoalescedPackSink`] backed by `store`.
    #[must_use]
    pub fn new(
        store: LayerStore,
        upload_manager: Option<Arc<CheckpointUploadManager>>,
        config: CoalescedPackSinkConfig,
    ) -> Self {
        let staging_root = config
            .staging_root
            .clone()
            .unwrap_or_else(|| store.root().join("pack_staging"));
        Self {
            store,
            upload_manager,
            config,
            staging_root,
            state: Arc::new(Mutex::new(SinkInnerState::default())),
            bdp: None,
            bdp_policy: OssBdpPolicy::default(),
            dedup_index: None,
            dedup_min_item_bytes: DEFAULT_PACK_DEDUP_MIN_ITEM_BYTES,
        }
    }

    /// Attaches live OSS BDP telemetry so the sink dynamically tunes its
    /// effective auto-seal byte target (`ADR-021`) without static presets.
    #[must_use]
    pub fn with_bdp_telemetry(mut self, bdp: Arc<OssBdpTelemetry>) -> Self {
        self.bdp = Some(bdp);
        self
    }

    /// Configures the bounded [`OssBdpPolicy`] governing adaptive pack target
    /// sizing (pass [`OssBdpPolicy::disabled`] to lock to `config.max_pack_bytes`).
    #[must_use]
    pub fn with_bdp_policy(mut self, policy: OssBdpPolicy) -> Self {
        self.bdp_policy = policy.sanitized();
        self
    }

    /// Returns the active sanitized [`OssBdpPolicy`] for this sink.
    #[must_use]
    pub const fn bdp_policy(&self) -> OssBdpPolicy {
        self.bdp_policy
    }

    /// Attaches a tenant- and cohort-scoped [`PackItemDedupIndex`] so duplicate
    /// items of at least `min_item_bytes` store compact [`ExternalItemRef`]
    /// Range pointers instead of duplicating bytes across packs (`ADR-021`).
    #[must_use]
    pub fn with_item_dedup(mut self, dedup: Arc<PackItemDedupIndex>, min_item_bytes: u64) -> Self {
        self.dedup_index = Some(dedup);
        self.dedup_min_item_bytes = min_item_bytes;
        self
    }

    /// Returns the effective auto-seal byte target, adapting smoothly to
    /// calibrated OSS Bandwidth-Delay Product when `bdp_policy.auto_bdp` is
    /// enabled and always staying bounded by `config.max_pack_bytes`.
    #[must_use]
    pub fn effective_max_pack_bytes(&self) -> u64 {
        let hard_cap = self.config.max_pack_bytes;
        let Some(bdp) = &self.bdp else {
            return hard_cap;
        };
        let snap = bdp.snapshot();
        self.bdp_policy.effective_pack_target_bytes(&snap, hard_cap)
    }

    /// Returns the underlying [`LayerStore`].
    #[must_use]
    pub const fn store(&self) -> &LayerStore {
        &self.store
    }

    /// Returns the configured sink quotas and flush policy.
    #[must_use]
    pub const fn config(&self) -> &CoalescedPackSinkConfig {
        &self.config
    }

    /// Returns a snapshot of live sink staging and sealing counters.
    #[must_use]
    pub fn stats(&self) -> CoalescedPackSinkStats {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        CoalescedPackSinkStats {
            open_exchanges: guard.exchanges.len(),
            total_staged_bytes: guard.total_staged_bytes,
            total_staged_items: guard.total_staged_items,
            sealed_packs_total: guard.sealed_packs_total,
            sealed_items_total: guard.sealed_items_total,
            sealed_bytes_total: guard.sealed_bytes_total,
            dedup_hit_items_total: guard.dedup_hit_items_total,
            dedup_saved_bytes_total: guard.dedup_saved_bytes_total,
        }
    }

    /// Opens (or idempotently verifies) a tenant-scoped exchange on this host.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if identifiers are invalid, `max_open_exchanges`
    /// is exceeded, or an existing exchange has conflicting durability / stale fence.
    pub fn open_exchange(&self, opts: ExchangeSinkOptions) -> Result<(), StorageError> {
        validate_exchange_ident(&opts.tenant_id, "tenant_id")?;
        validate_exchange_ident(&opts.exchange_id, "exchange_id")?;
        let key = (opts.tenant_id.clone(), opts.exchange_id.clone());
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.exchanges.get_mut(&key) {
            if existing.durability != opts.durability {
                return Err(StorageError::Backend(format!(
                    "exchange {}/{} already open with durability {:?}, cannot reopen as {:?}",
                    opts.tenant_id, opts.exchange_id, existing.durability, opts.durability
                )));
            }
            let next_fence =
                evaluate_exchange_writer_fence(existing.writer_fence, opts.writer_fence)
                    .map_err(map_fsm_err)?;
            existing.writer_fence = next_fence;
            return Ok(());
        }
        if guard.exchanges.len() >= self.config.max_open_exchanges {
            return Err(map_fsm_err(ExchangePackError::MaxOpenExchangesExceeded));
        }
        let now_ms = unix_now_ms();
        let expires_at_unix_ms = opts.ttl_ms.map(|ttl| now_ms.saturating_add(ttl));
        let ttl_cohort = PackTtlCohort::from_ttl_ms(opts.ttl_ms);
        guard.exchanges.insert(
            key,
            OpenExchangeState {
                tenant_id: opts.tenant_id,
                exchange_id: opts.exchange_id,
                durability: opts.durability,
                ttl_cohort,
                writer_fence: opts.writer_fence,
                ttl_ms: opts.ttl_ms,
                expires_at_unix_ms,
                opened_at: Instant::now(),
                next_pack_seq: 1,
                staged_bytes: 0,
                staged_items: 0,
                partitions: BTreeMap::new(),
                sealed_manifests: Vec::new(),
            },
        );
        Ok(())
    }

    /// Stages one sequential immutable artifact item from a sandbox into the
    /// host-local per-partition `NVMe` staging stream for `(tenant_id, exchange_id)`.
    ///
    /// Enforces strict tenant isolation, monotonic `writer_fence`, and bounded
    /// staging quotas via the pure FVDD kernel (`evaluate_exchange_writer_fence`
    /// and `evaluate_pack_stage_admission`). If adding `data` would exceed
    /// `max_pack_bytes` or `max_pack_items`, the currently buffered batch is
    /// automatically sealed into an immutable CAS Pack Blob before staging.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on invalid keys, stale writer fence, quota
    /// overflow, or local `NVMe` I/O failure.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn stage_item(
        &self,
        tenant_id: &str,
        exchange_id: &str,
        writer_fence: u64,
        partition_key: &str,
        item_key: &str,
        data: &[u8],
        producer_sandbox: Option<&str>,
    ) -> Result<StageItemOutcome, StorageError> {
        validate_exchange_ident(tenant_id, "tenant_id")?;
        validate_exchange_ident(exchange_id, "exchange_id")?;
        validate_partition_or_item_key(partition_key, "partition_key", true)?;
        validate_partition_or_item_key(item_key, "item_key", false)?;

        // Compute item SHA-256 lock-free before entering the sink critical section.
        let item_sha256 = Digest::from_bytes(data);
        let item_len = u64::try_from(data.len())
            .map_err(|_| StorageError::Backend("staged item length overflow".into()))?;
        let key = (tenant_id.to_owned(), exchange_id.to_owned());

        let effective_max_pack_bytes = self.effective_max_pack_bytes();

        let detached_for_autoseal = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let exchange_exists = guard.exchanges.contains_key(&key);
            let (cur_bytes, cur_items, cur_fence, ttl_cohort) = match guard.exchanges.get(&key) {
                Some(ex) => (
                    ex.staged_bytes,
                    ex.staged_items,
                    ex.writer_fence,
                    ex.ttl_cohort,
                ),
                None => (0, 0, 0, PackTtlCohort::LongLived),
            };
            let dedup_hit = self
                .dedup_index
                .as_ref()
                .filter(|_| item_len > 0 && item_len >= self.dedup_min_item_bytes)
                .and_then(|idx| idx.lookup(tenant_id, ttl_cohort, &item_sha256));
            let staged_delta_bytes = if dedup_hit.is_some() { 0 } else { item_len };
            let next_fence =
                evaluate_exchange_writer_fence(cur_fence, writer_fence).map_err(map_fsm_err)?;
            let decision = evaluate_pack_stage_admission(
                guard.exchanges.len(),
                self.config.max_open_exchanges,
                exchange_exists,
                cur_bytes,
                cur_items,
                staged_delta_bytes,
                effective_max_pack_bytes,
                self.config.max_pack_items,
                guard.total_staged_bytes,
                self.config.max_total_staged_bytes,
            )
            .map_err(map_fsm_err)?;

            if !exchange_exists {
                guard.exchanges.insert(
                    key.clone(),
                    OpenExchangeState {
                        tenant_id: tenant_id.to_owned(),
                        exchange_id: exchange_id.to_owned(),
                        durability: PackDurabilityMode::Durable,
                        ttl_cohort: PackTtlCohort::LongLived,
                        writer_fence: next_fence,
                        ttl_ms: None,
                        expires_at_unix_ms: None,
                        opened_at: Instant::now(),
                        next_pack_seq: 1,
                        staged_bytes: 0,
                        staged_items: 0,
                        partitions: BTreeMap::new(),
                        sealed_manifests: Vec::new(),
                    },
                );
            }

            if decision == PackStageDecision::AutoSealThenStage {
                let Some(detached) = detach_exchange_batch(&mut guard, &key, next_fence) else {
                    return Err(StorageError::Backend(
                        "exchange vanished during auto-seal detach".into(),
                    ));
                };
                Some(detached)
            } else {
                if let Some(ex) = guard.exchanges.get_mut(&key) {
                    ex.writer_fence = next_fence;
                }
                None
            }
        };

        let auto_sealed = if let Some(batch) = detached_for_autoseal {
            let sealed = self.finalize_detached_batch(&batch)?;
            self.record_sealed_manifest(&key, &sealed.manifest);
            Some(sealed)
        } else {
            None
        };

        // Append item bytes sequentially to the per-partition NVMe staging file
        // (or record a zero-byte ExternalItemRef pointer on a same-tenant,
        // same-cohort item-SHA256 dedup hit).
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // Re-check quota after dropping lock for auto-seal in case concurrent writers raced.
        let (cur_bytes, cur_items, cur_fence, ttl_cohort) = guard
            .exchanges
            .get(&key)
            .map(|ex| {
                (
                    ex.staged_bytes,
                    ex.staged_items,
                    ex.writer_fence,
                    ex.ttl_cohort,
                )
            })
            .ok_or_else(|| {
                StorageError::Backend(format!(
                    "exchange {tenant_id}/{exchange_id} was dropped during write"
                ))
            })?;
        let dedup_ref = self
            .dedup_index
            .as_ref()
            .filter(|_| item_len > 0 && item_len >= self.dedup_min_item_bytes)
            .and_then(|idx| idx.lookup(tenant_id, ttl_cohort, &item_sha256));
        let staged_delta_bytes = if dedup_ref.is_some() { 0 } else { item_len };
        let next_fence =
            evaluate_exchange_writer_fence(cur_fence, writer_fence).map_err(map_fsm_err)?;
        let recheck = evaluate_pack_stage_admission(
            guard.exchanges.len(),
            self.config.max_open_exchanges,
            true,
            cur_bytes,
            cur_items,
            staged_delta_bytes,
            effective_max_pack_bytes,
            self.config.max_pack_items,
            guard.total_staged_bytes,
            self.config.max_total_staged_bytes,
        )
        .map_err(map_fsm_err)?;
        if recheck == PackStageDecision::AutoSealThenStage {
            // Another concurrent writer filled the freshly rotated pack; seal again cleanly.
            let detached =
                detach_exchange_batch(&mut guard, &key, next_fence).ok_or_else(|| {
                    StorageError::Backend("exchange vanished during concurrent auto-seal".into())
                })?;
            drop(guard);
            let sealed = self.finalize_detached_batch(&detached)?;
            self.record_sealed_manifest(&key, &sealed.manifest);
            let outcome = self.stage_item(
                tenant_id,
                exchange_id,
                writer_fence,
                partition_key,
                item_key,
                data,
                producer_sandbox,
            )?;
            return Ok(StageItemOutcome {
                staged_bytes: outcome.staged_bytes,
                staged_items: outcome.staged_items,
                auto_sealed: outcome.auto_sealed.or(Some(sealed)),
            });
        }

        let staging_dir = self.exchange_staging_dir(tenant_id, exchange_id);
        fs::create_dir_all(&staging_dir).map_err(StorageError::Io)?;

        let part_path = partition_stage_path(&staging_dir, partition_key);
        let ex = guard
            .exchanges
            .get_mut(&key)
            .ok_or_else(|| StorageError::Backend("exchange missing".into()))?;
        ex.writer_fence = next_fence;
        if ex.staged_items == 0 {
            ex.opened_at = Instant::now();
        }
        let part_buf = ex
            .partitions
            .entry(partition_key.to_owned())
            .or_insert_with(|| PartitionStageBuffer {
                path: part_path,
                bytes: 0,
                items: Vec::new(),
            });

        let local_offset = part_buf.bytes;
        let is_dedup_hit = dedup_ref.is_some();
        if !is_dedup_hit {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&part_buf.path)
                .map_err(StorageError::Io)?;
            file.write_all(data).map_err(StorageError::Io)?;
            part_buf.bytes = part_buf.bytes.saturating_add(item_len);
        }

        part_buf.items.push(StagedItemMeta {
            item_key: item_key.to_owned(),
            local_offset,
            len: staged_delta_bytes,
            item_sha256,
            producer_sandbox: producer_sandbox.map(ToOwned::to_owned),
            external_ref: dedup_ref,
        });

        ex.staged_bytes = ex.staged_bytes.saturating_add(staged_delta_bytes);
        ex.staged_items = ex.staged_items.saturating_add(1);
        let staged_bytes = ex.staged_bytes;
        let staged_items = ex.staged_items;
        guard.total_staged_bytes = guard.total_staged_bytes.saturating_add(staged_delta_bytes);
        guard.total_staged_items = guard.total_staged_items.saturating_add(1);
        if is_dedup_hit {
            guard.dedup_hit_items_total = guard.dedup_hit_items_total.saturating_add(1);
            guard.dedup_saved_bytes_total = guard.dedup_saved_bytes_total.saturating_add(item_len);
        }

        Ok(StageItemOutcome {
            staged_bytes,
            staged_items,
            auto_sealed,
        })
    }

    /// Explicitly seals all currently staged items for `(tenant_id, exchange_id)`
    /// into one immutable CAS Pack Blob (barrier commit).
    ///
    /// Returns `Ok(None)` when the exchange has zero staged items.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on stale writer fence, missing exchange, or I/O error.
    pub fn seal_exchange(
        &self,
        tenant_id: &str,
        exchange_id: &str,
        writer_fence: u64,
    ) -> Result<Option<SealedPack>, StorageError> {
        validate_exchange_ident(tenant_id, "tenant_id")?;
        validate_exchange_ident(exchange_id, "exchange_id")?;
        let key = (tenant_id.to_owned(), exchange_id.to_owned());

        let detached = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(ex) = guard.exchanges.get_mut(&key) else {
                return Ok(None);
            };
            let next_fence = evaluate_exchange_writer_fence(ex.writer_fence, writer_fence)
                .map_err(map_fsm_err)?;
            ex.writer_fence = next_fence;
            if ex.staged_items == 0 {
                return Ok(None);
            }
            detach_exchange_batch(&mut guard, &key, next_fence)
        };

        let Some(batch) = detached else {
            return Ok(None);
        };
        let sealed = self.finalize_detached_batch(&batch)?;
        self.record_sealed_manifest(&key, &sealed.manifest);
        Ok(Some(sealed))
    }

    /// Seals every open non-empty exchange whose oldest staged item has reached
    /// `config.flush_window`.
    ///
    /// # Errors
    ///
    /// Returns the first [`StorageError`] encountered while sealing due batches.
    pub fn seal_due_exchanges(&self) -> Result<Vec<SealedPack>, StorageError> {
        let due_batches: Vec<((String, String), DetachedBatch)> = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let due_keys: Vec<(String, String)> = guard
                .exchanges
                .iter()
                .filter(|(_, ex)| {
                    ex.staged_items > 0 && ex.opened_at.elapsed() >= self.config.flush_window
                })
                .map(|(k, _)| k.clone())
                .collect();
            let mut out = Vec::with_capacity(due_keys.len());
            for key in due_keys {
                let fence = guard.exchanges.get(&key).map_or(0, |ex| ex.writer_fence);
                if let Some(batch) = detach_exchange_batch(&mut guard, &key, fence) {
                    out.push((key, batch));
                }
            }
            out
        };

        let mut sealed = Vec::with_capacity(due_batches.len());
        for (key, batch) in due_batches {
            let pack = self.finalize_detached_batch(&batch)?;
            self.record_sealed_manifest(&key, &pack.manifest);
            sealed.push(pack);
        }
        Ok(sealed)
    }

    /// Returns all [`PackManifest`] records sealed on this host for
    /// `(tenant_id, exchange_id)` (never returns another tenant's packs).
    #[must_use]
    pub fn sealed_manifests(&self, tenant_id: &str, exchange_id: &str) -> Vec<PackManifest> {
        let key = (tenant_id.to_owned(), exchange_id.to_owned());
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .exchanges
            .get(&key)
            .map_or_else(Vec::new, |ex| ex.sealed_manifests.clone())
    }

    /// Drops `(tenant_id, exchange_id)` on this host, removing uncommitted `NVMe`
    /// staging files and releasing the exchange's `LayerStore` GC pin so
    /// unreferenced `Ephemeral` pack blobs are cleanly reclaimed by `LayerStore::gc`.
    ///
    /// Returns the number of sealed pack manifests previously tracked for this exchange.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if unpinning fails.
    pub fn drop_exchange(&self, tenant_id: &str, exchange_id: &str) -> Result<usize, StorageError> {
        validate_exchange_ident(tenant_id, "tenant_id")?;
        validate_exchange_ident(exchange_id, "exchange_id")?;
        let key = (tenant_id.to_owned(), exchange_id.to_owned());
        let removed = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let removed = guard.exchanges.remove(&key);
            if let Some(ex) = &removed {
                guard.total_staged_bytes = guard.total_staged_bytes.saturating_sub(ex.staged_bytes);
                guard.total_staged_items = guard.total_staged_items.saturating_sub(ex.staged_items);
            }
            removed
        };
        let staging_dir = self.exchange_staging_dir(tenant_id, exchange_id);
        let _ = fs::remove_dir_all(&staging_dir);
        let pin_id = exchange_pin_id(tenant_id, exchange_id);
        self.store.unpin_exchange_pack(&pin_id)?;
        Ok(removed.map_or(0, |ex| ex.sealed_manifests.len()))
    }

    fn record_sealed_manifest(&self, key: &(String, String), manifest: &PackManifest) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.sealed_packs_total = guard.sealed_packs_total.saturating_add(1);
        guard.sealed_items_total = guard
            .sealed_items_total
            .saturating_add(u64::try_from(manifest.items.len()).unwrap_or(u64::MAX));
        guard.sealed_bytes_total = guard
            .sealed_bytes_total
            .saturating_add(manifest.total_bytes);
        if let Some(ex) = guard.exchanges.get_mut(key) {
            if let Some(ttl_ms) = ex.ttl_ms {
                ex.expires_at_unix_ms = Some(unix_now_ms().saturating_add(ttl_ms));
            }
            ex.sealed_manifests.push(manifest.clone());
        }
    }

    fn exchange_staging_dir(&self, tenant_id: &str, exchange_id: &str) -> PathBuf {
        let mut hasher = Sha256::new();
        hasher.update(tenant_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(exchange_id.as_bytes());
        let sum = hex_encode(&hasher.finalize());
        self.staging_root.join(sum)
    }

    #[allow(clippy::too_many_lines)]
    fn finalize_detached_batch(&self, batch: &DetachedBatch) -> Result<SealedPack, StorageError> {
        let build_result = (|| -> Result<(PackManifest, BlobRef), StorageError> {
            // Zero-copy single-pass seal (ADR-021): chain ordered per-partition
            // staging files directly into `LayerStore::put_stream_local_only`
            // while computing per-partition SHA-256 digests on the fly — zero
            // merged `.pack-seal-*.blob` temporary copy and zero second hash pass!
            let segments: Vec<(String, PathBuf, u64)> = batch
                .partitions
                .iter()
                .map(|(part_key, part_buf)| {
                    (part_key.clone(), part_buf.path.clone(), part_buf.bytes)
                })
                .collect();
            let (mut reader, completed_digests) = ChainedPartitionReader::new(segments);
            let blob = self.store.put_stream_local_only(&mut reader)?;

            let part_digests: BTreeMap<String, (Digest, u64)> = completed_digests
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .map(|(k, d, len)| (k.clone(), (d.clone(), *len)))
                .collect();

            let mut cursor = 0_u64;
            let mut partitions_map = BTreeMap::new();
            let mut all_items = Vec::new();
            for (partition_key, part_buf) in &batch.partitions {
                let part_start = cursor;
                let (part_digest, copied) = part_digests
                    .get(partition_key)
                    .cloned()
                    .unwrap_or_else(|| (Digest::from_bytes(&[]), 0_u64));
                if copied != part_buf.bytes {
                    return Err(StorageError::Backend(format!(
                        "partition {partition_key:?} streamed size mismatch: {copied} != expected {}",
                        part_buf.bytes
                    )));
                }
                cursor = cursor
                    .checked_add(copied)
                    .ok_or_else(|| StorageError::Backend("pack total_bytes overflow".into()))?;

                for item in &part_buf.items {
                    all_items.push(PackItemEntry {
                        partition_key: partition_key.clone(),
                        item_key: item.item_key.clone(),
                        offset: part_start.saturating_add(item.local_offset),
                        len: item.len,
                        item_sha256: item.item_sha256.clone(),
                        producer_sandbox: item.producer_sandbox.clone(),
                        external_ref: item.external_ref.clone(),
                    });
                }

                partitions_map.insert(
                    partition_key.clone(),
                    PackPartitionSpan {
                        partition_key: partition_key.clone(),
                        offset: part_start,
                        len: copied,
                        item_count: u64::try_from(part_buf.items.len()).unwrap_or(u64::MAX),
                        partition_sha256: Some(part_digest),
                    },
                );
            }

            if cursor != blob.bytes {
                return Err(StorageError::Backend(format!(
                    "pack streamed total_bytes mismatch: cursor {cursor} != blob.bytes {}",
                    blob.bytes
                )));
            }

            let short = &blob.digest.as_str()[..12];
            let pack_id = format!("pack-{:04}-{short}", batch.pack_seq);
            let manifest = PackManifest {
                schema_version: PACK_MANIFEST_SCHEMA_VERSION,
                tenant_id: batch.tenant_id.clone(),
                exchange_id: batch.exchange_id.clone(),
                pack_id,
                writer_fence: batch.writer_fence,
                durability: batch.durability,
                ttl_cohort: batch.ttl_cohort,
                pack_digest: blob.digest.clone(),
                total_bytes: cursor,
                partitions: partitions_map,
                items: all_items,
                expires_at_unix_ms: batch.expires_at_unix_ms,
                created_at_unix_ms: unix_now_ms(),
            };
            validate_pack_manifest(&manifest)?;
            Ok((manifest, blob))
        })();

        // Always remove consumed partition staging files.
        for part_buf in batch.partitions.values() {
            let _ = fs::remove_file(&part_buf.path);
        }

        let (manifest, blob) = build_result?;

        // Pin the sealed pack digest AND any referenced external dedup base pack
        // digests under this exchange's GC pin so referenced packs stay live.
        let mut pin_digests = BTreeSet::new();
        pin_digests.insert(blob.digest.clone());
        for item in &manifest.items {
            if let Some(ext) = &item.external_ref {
                pin_digests.insert(ext.pack_digest.clone());
            }
        }
        let pin_vec: Vec<Digest> = pin_digests.into_iter().collect();
        let pin_id = exchange_pin_id(&manifest.tenant_id, &manifest.exchange_id);
        self.store
            .pin_exchange_pack(&pin_id, &pin_vec, manifest.expires_at_unix_ms)?;

        // Update the tenant+cohort dedup index with newly sealed inline items.
        if let Some(dedup) = &self.dedup_index {
            dedup.record_manifest(&manifest);
        }

        // Handle explicit durability tier:
        // - `Ephemeral`: zero remote OSS PUTs; reclaimed via pin drop or TTL GC.
        // - `Durable`: enqueue raw-blob upload on `upload_queue.rs` (async) or
        //   publish raw blob synchronously when no async queue is attached.
        let pending_upload = match manifest.durability {
            PackDurabilityMode::Ephemeral => None,
            PackDurabilityMode::Durable => {
                if !self.store.has_remote() {
                    None
                } else if let Some(uploader) = &self.upload_manager {
                    let owner_id =
                        sanitize_upload_owner(&manifest.tenant_id, &manifest.exchange_id);
                    let pending = uploader.enqueue_raw_blob(
                        &owner_id,
                        &manifest.pack_id,
                        &blob.digest,
                        blob.bytes,
                    )?;
                    Some(pending)
                } else {
                    let _ = self.store.publish_local_raw_blob_remote(&blob.digest)?;
                    None
                }
            }
        };

        Ok(SealedPack {
            manifest,
            blob,
            pending_upload,
        })
    }
}

/// Reads and SHA-256 verifies a single item from an immutable CAS Pack Blob.
///
/// Checks `local_store` `NVMe` first (zero network I/O when local), falling back
/// to **1 single HTTP `206 Range` request** via
/// `backend.fetch_blob_range_verified` (Same-Pool Peer -> Remote OSS failover).
///
/// # Errors
///
/// Returns [`StorageError`] when the range cannot be fetched or fails SHA-256 verification.
pub fn read_pack_item_verified(
    local_store: Option<&LayerStore>,
    backend: &dyn ArtifactBackend,
    pack_digest: &Digest,
    item: &PackItemEntry,
) -> Result<Vec<u8>, StorageError> {
    let (target_digest, offset, len) = match &item.external_ref {
        Some(ext) => (&ext.pack_digest, ext.offset, ext.len),
        None => (pack_digest, item.offset, item.len),
    };
    if len == 0 {
        verify_slice_digest(&[], &item.item_sha256)?;
        return Ok(Vec::new());
    }
    if let Some(store) = local_store
        && let Some(local_path) = store.local_object_path(target_digest)
        && let Ok(bytes) = read_local_range(&local_path, offset, len)
        && verify_slice_digest(&bytes, &item.item_sha256).is_ok()
    {
        return Ok(bytes);
    }
    backend.fetch_blob_range_verified(target_digest, offset, len, &mut |bytes| {
        verify_slice_digest(bytes, &item.item_sha256)
    })
}

/// Reads and verifies an entire contiguous `partition_key` from `manifest` in
/// **1 single HTTP `206 Range` request** (or 1 local `NVMe` range read if resident).
///
/// Verifies both the whole-partition SHA-256 (when present) and every item's
/// individual SHA-256 inside `fetch_blob_range_verified`, automatically failing
/// over across peers and remote OSS on corruption, HTTP `429`, or timeout.
///
/// # Errors
///
/// Returns [`StorageError`] if `partition_key` does not exist in `manifest`,
/// range fetch fails across all tiers, or SHA-256 verification fails.
pub fn read_pack_partition_verified(
    local_store: Option<&LayerStore>,
    backend: &dyn ArtifactBackend,
    manifest: &PackManifest,
    partition_key: &str,
) -> Result<Vec<(PackItemEntry, Vec<u8>)>, StorageError> {
    let span = manifest.partition_span(partition_key).ok_or_else(|| {
        StorageError::ObjectNotFound(format!(
            "partition {partition_key:?} not found in pack {}",
            manifest.pack_id
        ))
    })?;
    let items: Vec<PackItemEntry> = manifest
        .partition_items(partition_key)
        .into_iter()
        .cloned()
        .collect();
    read_partition_span_verified(local_store, backend, &manifest.pack_digest, span, &items)
}

/// Reads and verifies one contiguous partition span `[span.offset..span.offset+span.len)`
/// and slices out every contained [`PackItemEntry`] in 1 range fetch.
///
/// # Errors
///
/// Returns [`StorageError`] on out-of-bounds items, transport failure, or
/// SHA-256 mismatch.
#[allow(clippy::too_many_lines)]
pub fn read_partition_span_verified(
    local_store: Option<&LayerStore>,
    backend: &dyn ArtifactBackend,
    pack_digest: &Digest,
    span: &PackPartitionSpan,
    items: &[PackItemEntry],
) -> Result<Vec<(PackItemEntry, Vec<u8>)>, StorageError> {
    let span_end = span
        .offset
        .checked_add(span.len)
        .ok_or_else(|| StorageError::Backend("partition span overflow".into()))?;
    for item in items {
        let item_end = item
            .offset
            .checked_add(item.len)
            .ok_or_else(|| StorageError::Backend("item range overflow".into()))?;
        if item.offset < span.offset || item_end > span_end {
            return Err(StorageError::Backend(format!(
                "item {:?} [{}, {}) outside partition span [{}, {})",
                item.item_key, item.offset, item_end, span.offset, span_end
            )));
        }
    }

    let raw_span = if span.len == 0 {
        verify_partition_bytes(&[], span, items)?;
        Vec::new()
    } else if let Some(store) = local_store
        && let Some(local_path) = store.local_object_path(pack_digest)
        && let Ok(bytes) = read_local_range(&local_path, span.offset, span.len)
        && verify_partition_bytes(&bytes, span, items).is_ok()
    {
        bytes
    } else {
        backend.fetch_blob_range_verified(pack_digest, span.offset, span.len, &mut |bytes| {
            verify_partition_bytes(bytes, span, items)
        })?
    };

    // Coalesce cross-pack `external_ref` items by `(ext.pack_digest, contiguous offset)`
    // so N deduplicated items referencing adjacent spans in a base pack resolve in
    // 1 verified Range-GET instead of N serial round-trips (ADR-021).
    let mut external_by_pack: BTreeMap<&Digest, Vec<(usize, &PackItemEntry, &ExternalItemRef)>> =
        BTreeMap::new();
    for (idx, item) in items.iter().enumerate() {
        if let Some(ext) = &item.external_ref {
            external_by_pack
                .entry(&ext.pack_digest)
                .or_default()
                .push((idx, item, ext));
        }
    }
    let mut resolved_external: Vec<Option<Vec<u8>>> = vec![None; items.len()];
    for (ext_digest, mut group) in external_by_pack {
        group.sort_by_key(|(_, _, ext)| ext.offset);
        let mut g_idx = 0_usize;
        while g_idx < group.len() {
            let (_, _, first_ext) = group[g_idx];
            let run_start = first_ext.offset;
            let mut run_end = first_ext
                .offset
                .checked_add(first_ext.len)
                .ok_or_else(|| StorageError::Backend("external_ref range overflow".into()))?;
            let mut run_members = vec![group[g_idx]];
            g_idx += 1;
            while g_idx < group.len() {
                let (_, _, next_ext) = group[g_idx];
                // Coalesce both contiguous (`next.offset == run_end`) and
                // identical/overlapping (`next.offset < run_end`) external_refs!
                if next_ext.offset > run_end {
                    break;
                }
                let next_end = next_ext
                    .offset
                    .checked_add(next_ext.len)
                    .ok_or_else(|| StorageError::Backend("external_ref range overflow".into()))?;
                run_end = run_end.max(next_end);
                run_members.push(group[g_idx]);
                g_idx += 1;
            }
            let run_len = run_end.saturating_sub(run_start);
            let verify_ext_run = |wire: &[u8]| -> Result<(), StorageError> {
                let wire_len = u64::try_from(wire.len())
                    .map_err(|_| StorageError::Backend("external_ref span len overflow".into()))?;
                if wire_len != run_len {
                    return Err(StorageError::Backend(format!(
                        "external_ref range returned {wire_len} bytes, expected {run_len}"
                    )));
                }
                for &(_, it, ext) in &run_members {
                    let rel = usize::try_from(ext.offset - run_start).map_err(|_| {
                        StorageError::Backend("external_ref rel offset overflow".into())
                    })?;
                    let len = usize::try_from(ext.len).map_err(|_| {
                        StorageError::Backend("external_ref item len overflow".into())
                    })?;
                    let slice = wire.get(rel..rel + len).ok_or_else(|| {
                        StorageError::Backend("external_ref buffer truncated".into())
                    })?;
                    verify_slice_digest(slice, &it.item_sha256)?;
                }
                Ok(())
            };
            let span_bytes = if let Some(store) = local_store
                && let Some(local_path) = store.local_object_path(ext_digest)
                && let Ok(bytes) = read_local_range(&local_path, run_start, run_len)
                && verify_ext_run(&bytes).is_ok()
            {
                bytes
            } else {
                backend.fetch_blob_range_verified(ext_digest, run_start, run_len, &mut |wire| {
                    verify_ext_run(wire)
                })?
            };
            for &(orig_idx, _, ext) in &run_members {
                let rel = usize::try_from(ext.offset - run_start).map_err(|_| {
                    StorageError::Backend("external_ref rel offset overflow".into())
                })?;
                let len = usize::try_from(ext.len)
                    .map_err(|_| StorageError::Backend("external_ref item len overflow".into()))?;
                resolved_external[orig_idx] = Some(span_bytes[rel..rel + len].to_vec());
            }
        }
    }

    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        if item.external_ref.is_some() {
            let bytes = resolved_external[idx].take().ok_or_else(|| {
                StorageError::Backend(format!(
                    "missing resolved external_ref for item {:?}",
                    item.item_key
                ))
            })?;
            out.push((item.clone(), bytes));
            continue;
        }
        let rel_start = usize::try_from(item.offset - span.offset)
            .map_err(|_| StorageError::Backend("item relative offset overflow".into()))?;
        let rel_len = usize::try_from(item.len)
            .map_err(|_| StorageError::Backend("item length overflow".into()))?;
        let slice = raw_span
            .get(rel_start..rel_start + rel_len)
            .ok_or_else(|| {
                StorageError::Backend(format!(
                    "partition buffer missing bytes for item {:?}",
                    item.item_key
                ))
            })?;
        out.push((item.clone(), slice.to_vec()));
    }
    Ok(out)
}

/// Policy parameters governing closed-form Range-only pack compaction (`ADR-021`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PackCompactionPolicy {
    /// Compact only when `live_bytes / total_bytes < max_live_ratio`
    /// (default `0.35`, bounding rewrite amplification `live / dead <= 0.54x`).
    pub max_live_ratio: f64,
    /// Minimum reclaimable dead bytes before paying one remote compaction `PUT`
    /// (default `4 MiB`).
    pub min_dead_bytes: u64,
}

impl Default for PackCompactionPolicy {
    fn default() -> Self {
        Self {
            max_live_ratio: DEFAULT_PACK_COMPACTION_MAX_LIVE_RATIO,
            min_dead_bytes: DEFAULT_PACK_COMPACTION_MIN_DEAD_BYTES,
        }
    }
}

impl PackCompactionPolicy {
    /// Returns the bounded, deterministic compaction policy for a generational
    /// [`PackTtlCohort`] (`ADR-021`):
    /// - [`PackTtlCohort::Ephemeral1h`]: `None` (never compact; bucket TTL
    ///   lifecycle expires the pack for free within 1 hour).
    /// - [`PackTtlCohort::Session24h`]: stricter threshold (`max_live_ratio = 0.25`,
    ///   `min_dead_bytes = 16 MiB`).
    /// - [`PackTtlCohort::LongLived`]: default Pareto threshold (`0.35`, `4 MiB`).
    #[must_use]
    pub const fn for_cohort(cohort: PackTtlCohort) -> Option<Self> {
        match cohort {
            PackTtlCohort::Ephemeral1h => None,
            PackTtlCohort::Session24h => Some(Self {
                max_live_ratio: 0.25,
                min_dead_bytes: 16 * 1024 * 1024,
            }),
            PackTtlCohort::LongLived => Some(Self {
                max_live_ratio: DEFAULT_PACK_COMPACTION_MAX_LIVE_RATIO,
                min_dead_bytes: DEFAULT_PACK_COMPACTION_MIN_DEAD_BYTES,
            }),
        }
    }
}

/// Read strategy chosen by pack compaction when fetching surviving items from
/// the old Pack Blob (`ADR-021`). Both modes verify every surviving item's
/// `item_sha256` and produce bit-identical compacted packs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackCompactionFetchMode {
    /// Fetch only surviving inline byte spans via coalesced (4-way parallel)
    /// HTTP `206 Range-GET`s, skipping dead byte gaps completely.
    RangeOnly,
    /// Fetch the entire old Pack Blob in 1 single HTTP `GET` and filter
    /// surviving items in memory (strictly faster & cheaper when many tiny
    /// fragmented spans would cost more RTTs than downloading the dead gap).
    FullGetFilter,
}

const COMPACTION_MIN_CLAMPED_BDP_BYTES: u64 = 512 * 1024;
const COMPACTION_DEFAULT_BDP_BYTES: u64 = 1024 * 1024;
const COMPACTION_MAX_CLAMPED_BDP_BYTES: u64 = 4 * 1024 * 1024;

/// Closed-form, hard-clamped selector deciding whether pack compaction should
/// read surviving spans via [`PackCompactionFetchMode::RangeOnly`] or 1 single
/// [`PackCompactionFetchMode::FullGetFilter`] (`ADR-021`).
///
/// Range-only beats 1 full GET in wall-clock time iff:
/// `dead_bytes > (ceil(span_count / concurrency) - 1) * clamp(L * B, 512 KiB, 4 MiB)`.
#[must_use]
pub fn select_compaction_fetch_mode(
    span_count: usize,
    concurrency: usize,
    dead_bytes: u64,
    bdp: Option<&OssBdpSnapshot>,
) -> PackCompactionFetchMode {
    if span_count <= 1 {
        return PackCompactionFetchMode::RangeOnly;
    }
    let workers = concurrency.max(1);
    let extra_rounds = span_count.div_ceil(workers).saturating_sub(1);
    if extra_rounds == 0 {
        return PackCompactionFetchMode::RangeOnly;
    }
    let clamped_bdp = bdp
        .filter(|s| s.is_calibrated(DEFAULT_BDP_MIN_TTFB_SAMPLES))
        .map_or(COMPACTION_DEFAULT_BDP_BYTES, |s| {
            s.bdp_bytes().clamp(
                COMPACTION_MIN_CLAMPED_BDP_BYTES,
                COMPACTION_MAX_CLAMPED_BDP_BYTES,
            )
        });
    let threshold = u64::try_from(extra_rounds)
        .unwrap_or(u64::MAX)
        .saturating_mul(clamped_bdp);
    if dead_bytes > threshold {
        PackCompactionFetchMode::RangeOnly
    } else {
        PackCompactionFetchMode::FullGetFilter
    }
}

/// Closed-form Pareto compaction evaluation for one Pack Blob (`ADR-021`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PackCompactionDecision {
    pub should_compact: bool,
    pub total_bytes: u64,
    pub live_bytes: u64,
    pub dead_bytes: u64,
    pub live_ratio: f64,
    /// Rewrite amplification (`live_bytes / dead_bytes`); `f64::INFINITY` when `dead_bytes == 0`.
    pub rewrite_amplification: f64,
}

/// Evaluates the closed-form Pareto compaction condition (`ADR-021` §3.4):
/// compact iff `live_bytes > 0`, `dead_bytes >= policy.min_dead_bytes`, and
/// `live_bytes / total_bytes < policy.max_live_ratio`.
///
/// Packs with `live_bytes == 0` return `should_compact: false` because they
/// should be reclaimed directly via grace-window GC without writing an empty pack.
#[must_use]
pub fn evaluate_pack_compaction(
    total_bytes: u64,
    live_bytes: u64,
    policy: &PackCompactionPolicy,
) -> PackCompactionDecision {
    let clamped_live = live_bytes.min(total_bytes);
    let dead_bytes = total_bytes.saturating_sub(clamped_live);
    if total_bytes == 0 {
        return PackCompactionDecision {
            should_compact: false,
            total_bytes: 0,
            live_bytes: 0,
            dead_bytes: 0,
            live_ratio: 0.0,
            rewrite_amplification: 0.0,
        };
    }
    #[allow(clippy::cast_precision_loss)]
    let live_ratio = (clamped_live as f64) / (total_bytes as f64);
    #[allow(clippy::cast_precision_loss)]
    let rewrite_amplification = if dead_bytes == 0 {
        f64::INFINITY
    } else {
        (clamped_live as f64) / (dead_bytes as f64)
    };
    let should_compact = clamped_live > 0
        && dead_bytes >= policy.min_dead_bytes
        && live_ratio < policy.max_live_ratio;
    PackCompactionDecision {
        should_compact,
        total_bytes,
        live_bytes: clamped_live,
        dead_bytes,
        live_ratio,
        rewrite_amplification,
    }
}

/// Outcome of one live pack compaction (`ADR-021`).
#[derive(Clone, Debug, PartialEq)]
pub struct CompactedPackResult {
    pub new_pack: SealedPack,
    pub old_pack_digest: Digest,
    pub decision: PackCompactionDecision,
    /// Fetch strategy executed when reading surviving items from `old_manifest`.
    pub fetch_mode: PackCompactionFetchMode,
    /// Exact byte volume fetched from `old_manifest`.
    pub bytes_read_from_old: u64,
    /// Number of coalesced Range fetches issued against `old_manifest`
    /// (`0` when [`PackCompactionFetchMode::FullGetFilter`] fetched the whole blob in 1 GET).
    pub range_fetches: u64,
    /// Dead bytes reclaimable once the caller switches references to `new_pack`
    /// and the remote GC grace window elapses.
    pub dead_bytes_reclaimed: u64,
}

const MAX_COMPACTION_CONCURRENT_RANGES: usize = 4;

type CompactionSpanSlot = Mutex<Option<Result<Vec<u8>, StorageError>>>;

struct CompactionSpanPlan<'a> {
    start: u64,
    len: u64,
    items: Vec<&'a PackItemEntry>,
}

enum CompactionPartitionStep<'a> {
    External(&'a PackItemEntry),
    ZeroInline(&'a PackItemEntry),
    InlineSpan(usize),
}

/// Compacts a partially dead Pack Blob by reading **only surviving item byte
/// ranges** via HTTP `206 Range-GET` (coalescing contiguous surviving spans and
/// skipping dead byte gaps completely) and committing a new immutable Pack Blob
/// in the exact same `(tenant_id, ttl_cohort)` (`ADR-021`).
///
/// Returns `Ok(None)` when [`evaluate_pack_compaction`] determines compaction is
/// not Pareto-improving. Never deletes `old_manifest.pack_digest` directly;
/// callers perform atomic manifest cutover and let grace-window GC reclaim the
/// old pack safely (matching `formal/ilvm/generational_gc_and_compaction.ilvm`).
///
/// # Errors
///
/// Returns [`StorageError`] on invalid manifest, Range fetch / SHA-256 failure,
/// or local/remote CAS commit error.
#[allow(clippy::too_many_lines)]
pub fn compact_pack_range_only(
    local_store: &LayerStore,
    backend: &dyn ArtifactBackend,
    upload_manager: Option<&Arc<CheckpointUploadManager>>,
    old_manifest: &PackManifest,
    surviving_keys: &BTreeSet<(String, String)>,
    policy: &PackCompactionPolicy,
) -> Result<Option<CompactedPackResult>, StorageError> {
    compact_pack_impl(
        local_store,
        backend,
        upload_manager,
        old_manifest,
        surviving_keys,
        policy,
        true,
        None,
    )
}

/// Compacts a partially dead Pack Blob using bounded, stateless auto-selection
/// between [`PackCompactionFetchMode::RangeOnly`] and
/// [`PackCompactionFetchMode::FullGetFilter`] (`ADR-021`).
///
/// Automatically skips [`PackTtlCohort::Ephemeral1h`] packs (expired free by
/// bucket TTL lifecycle), and when reading from remote storage selects
/// `RangeOnly` vs `FullGetFilter` via [`select_compaction_fetch_mode`] using
/// hard-clamped `[512 KiB, 4 MiB]` BDP bounds. Both modes verify every
/// surviving item's `item_sha256` and yield bit-identical compacted packs.
///
/// # Errors
///
/// Returns [`StorageError`] on invalid manifest, transport / SHA-256 failure,
/// or local/remote CAS commit error.
#[allow(clippy::too_many_arguments)]
pub fn compact_pack_adaptive(
    local_store: &LayerStore,
    backend: &dyn ArtifactBackend,
    upload_manager: Option<&Arc<CheckpointUploadManager>>,
    old_manifest: &PackManifest,
    surviving_keys: &BTreeSet<(String, String)>,
    policy: &PackCompactionPolicy,
    bdp: Option<&OssBdpSnapshot>,
) -> Result<Option<CompactedPackResult>, StorageError> {
    if old_manifest.ttl_cohort == PackTtlCohort::Ephemeral1h {
        return Ok(None);
    }
    compact_pack_impl(
        local_store,
        backend,
        upload_manager,
        old_manifest,
        surviving_keys,
        policy,
        false,
        bdp,
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn compact_pack_impl(
    local_store: &LayerStore,
    backend: &dyn ArtifactBackend,
    upload_manager: Option<&Arc<CheckpointUploadManager>>,
    old_manifest: &PackManifest,
    surviving_keys: &BTreeSet<(String, String)>,
    policy: &PackCompactionPolicy,
    force_range_only: bool,
    bdp: Option<&OssBdpSnapshot>,
) -> Result<Option<CompactedPackResult>, StorageError> {
    old_manifest.validate()?;

    let surviving_items: Vec<&PackItemEntry> = old_manifest
        .items
        .iter()
        .filter(|item| {
            surviving_keys.contains(&(item.partition_key.clone(), item.item_key.clone()))
        })
        .collect();

    let inline_live_bytes: u64 = surviving_items
        .iter()
        .filter(|item| item.external_ref.is_none())
        .map(|item| item.len)
        .fold(0_u64, u64::saturating_add);

    let decision = evaluate_pack_compaction(old_manifest.total_bytes, inline_live_bytes, policy);
    if !decision.should_compact {
        return Ok(None);
    }

    // Group surviving items by partition_key in offset order.
    let mut by_partition: BTreeMap<String, Vec<&PackItemEntry>> = BTreeMap::new();
    for item in surviving_items {
        by_partition
            .entry(item.partition_key.clone())
            .or_default()
            .push(item);
    }
    for items in by_partition.values_mut() {
        items.sort_by_key(|item| item.offset);
    }

    // Phase 1: Plan maximal contiguous inline surviving spans across every partition
    // (skipping all dead gaps completely).
    let mut span_plans: Vec<CompactionSpanPlan<'_>> = Vec::new();
    let mut part_plans: Vec<(String, usize, Vec<CompactionPartitionStep<'_>>)> =
        Vec::with_capacity(by_partition.len());

    for (partition_key, items) in by_partition {
        let item_count = items.len();
        let mut steps = Vec::new();
        let mut idx = 0_usize;
        while idx < items.len() {
            let item = items[idx];
            if item.external_ref.is_some() {
                steps.push(CompactionPartitionStep::External(item));
                idx += 1;
                continue;
            }
            if item.len == 0 {
                verify_slice_digest(&[], &item.item_sha256)?;
                steps.push(CompactionPartitionStep::ZeroInline(item));
                idx += 1;
                continue;
            }
            let start = item.offset;
            let mut end = item.offset.saturating_add(item.len);
            let mut run_items = vec![item];
            idx += 1;
            while idx < items.len() {
                let next = items[idx];
                if next.external_ref.is_some() || next.len == 0 || next.offset != end {
                    break;
                }
                end = end.saturating_add(next.len);
                run_items.push(next);
                idx += 1;
            }
            let plan_idx = span_plans.len();
            span_plans.push(CompactionSpanPlan {
                start,
                len: end.saturating_sub(start),
                items: run_items,
            });
            steps.push(CompactionPartitionStep::InlineSpan(plan_idx));
        }
        part_plans.push((partition_key, item_count, steps));
    }

    // Phase 2: Fetch ONLY surviving inline spans with bounded 4-way parallelism
    // when >= 2 disjoint remote spans exist (cuts scattered high-RTT compaction
    // latency by up to 4x while still downloading 0 dead bytes).
    let local_old_path = local_store.local_object_path(&old_manifest.pack_digest);
    let fetch_mode = if force_range_only || local_old_path.is_some() {
        PackCompactionFetchMode::RangeOnly
    } else {
        select_compaction_fetch_mode(
            span_plans.len(),
            MAX_COMPACTION_CONCURRENT_RANGES,
            decision.dead_bytes,
            bdp,
        )
    };

    let (fetched_spans, bytes_read_from_old, range_fetches): (Vec<Vec<u8>>, u64, u64) =
        if fetch_mode == PackCompactionFetchMode::FullGetFilter {
            // Single Full-GET + in-memory verified slice extraction (strictly
            // dominates many tiny fragmented Range-GETs when dead_bytes <= extra_rounds * BDP).
            let seq = PACK_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let temp_full = std::env::temp_dir().join(format!(
                "mabox-compact-full-{}-{seq}.blob",
                std::process::id()
            ));
            let fetch_res = (|| -> Result<(Vec<Vec<u8>>, u64), StorageError> {
                let blob_ref = backend.fetch_blob(&old_manifest.pack_digest, &temp_full)?;
                let mut file = File::open(&temp_full).map_err(StorageError::Io)?;
                let mut out = Vec::with_capacity(span_plans.len());
                for plan in &span_plans {
                    let span_len = usize::try_from(plan.len).map_err(|_| {
                        StorageError::Backend("compaction span len overflow".into())
                    })?;
                    let mut buf = vec![0_u8; span_len];
                    file.seek(SeekFrom::Start(plan.start))
                        .map_err(StorageError::Io)?;
                    file.read_exact(&mut buf).map_err(StorageError::Io)?;
                    for it in &plan.items {
                        let rel = usize::try_from(it.offset - plan.start).map_err(|_| {
                            StorageError::Backend("compaction rel offset overflow".into())
                        })?;
                        let len = usize::try_from(it.len).map_err(|_| {
                            StorageError::Backend("compaction item len overflow".into())
                        })?;
                        let slice = buf.get(rel..rel + len).ok_or_else(|| {
                            StorageError::Backend("compaction slice truncated".into())
                        })?;
                        verify_slice_digest(slice, &it.item_sha256)?;
                    }
                    out.push(buf);
                }
                Ok((out, blob_ref.bytes))
            })();
            let _ = fs::remove_file(&temp_full);
            let (spans, full_bytes) = fetch_res?;
            (spans, full_bytes, 0)
        } else {
            let fetch_one_span = |plan: &CompactionSpanPlan<'_>| -> Result<Vec<u8>, StorageError> {
                let verify_run = |wire: &[u8]| -> Result<(), StorageError> {
                    let wire_len = u64::try_from(wire.len())
                        .map_err(|_| StorageError::Backend("compaction range overflow".into()))?;
                    if wire_len != plan.len {
                        return Err(StorageError::Backend(format!(
                            "compaction range returned {wire_len} bytes, expected {}",
                            plan.len
                        )));
                    }
                    for it in &plan.items {
                        let rel = usize::try_from(it.offset - plan.start).map_err(|_| {
                            StorageError::Backend("compaction rel offset overflow".into())
                        })?;
                        let len = usize::try_from(it.len).map_err(|_| {
                            StorageError::Backend("compaction item len overflow".into())
                        })?;
                        let slice = wire.get(rel..rel + len).ok_or_else(|| {
                            StorageError::Backend("compaction slice truncated".into())
                        })?;
                        verify_slice_digest(slice, &it.item_sha256)?;
                    }
                    Ok(())
                };
                if let Some(ref local_path) = local_old_path
                    && let Ok(bytes) = read_local_range(local_path, plan.start, plan.len)
                    && verify_run(&bytes).is_ok()
                {
                    return Ok(bytes);
                }
                backend.fetch_blob_range_verified(
                    &old_manifest.pack_digest,
                    plan.start,
                    plan.len,
                    &mut |wire| verify_run(wire),
                )
            };

            let spans: Vec<Vec<u8>> = if span_plans.len() <= 1 || local_old_path.is_some() {
                span_plans
                    .iter()
                    .map(fetch_one_span)
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let next_idx = AtomicUsize::new(0);
                let slots: Vec<CompactionSpanSlot> =
                    (0..span_plans.len()).map(|_| Mutex::new(None)).collect();
                let workers = span_plans.len().min(MAX_COMPACTION_CONCURRENT_RANGES);
                std::thread::scope(|scope| {
                    for _ in 0..workers {
                        let next_idx = &next_idx;
                        let slots = &slots;
                        let span_plans = &span_plans;
                        let fetch_one_span = &fetch_one_span;
                        scope.spawn(move || {
                            loop {
                                let i = next_idx.fetch_add(1, Ordering::Relaxed);
                                if i >= span_plans.len() {
                                    break;
                                }
                                let res = fetch_one_span(&span_plans[i]);
                                *slots[i].lock().unwrap_or_else(PoisonError::into_inner) =
                                    Some(res);
                            }
                        });
                    }
                });
                let mut out = Vec::with_capacity(span_plans.len());
                for slot in slots {
                    let res = slot
                        .into_inner()
                        .unwrap_or_else(PoisonError::into_inner)
                        .ok_or_else(|| {
                            StorageError::Backend("missing compaction range result".into())
                        })??;
                    out.push(res);
                }
                out
            };
            let bytes_read: u64 = span_plans
                .iter()
                .map(|p| p.len)
                .fold(0_u64, u64::saturating_add);
            let fetches = u64::try_from(span_plans.len()).unwrap_or(u64::MAX);
            (spans, bytes_read, fetches)
        };

    // Phase 3: Reassemble partitions in deterministic canonical order.
    let mut new_pack_bytes = Vec::with_capacity(usize::try_from(inline_live_bytes).unwrap_or(0));
    let mut new_partitions = BTreeMap::new();
    let mut new_items = Vec::new();

    for (partition_key, item_count, steps) in part_plans {
        let part_start = u64::try_from(new_pack_bytes.len())
            .map_err(|_| StorageError::Backend("compacted pack size overflow".into()))?;
        let mut part_hasher = Sha256::new();
        let mut part_bytes = 0_u64;

        for step in steps {
            match step {
                CompactionPartitionStep::External(item) => {
                    new_items.push(PackItemEntry {
                        partition_key: partition_key.clone(),
                        item_key: item.item_key.clone(),
                        offset: part_start.saturating_add(part_bytes),
                        len: 0,
                        item_sha256: item.item_sha256.clone(),
                        producer_sandbox: item.producer_sandbox.clone(),
                        external_ref: item.external_ref.clone(),
                    });
                }
                CompactionPartitionStep::ZeroInline(item) => {
                    new_items.push(PackItemEntry {
                        partition_key: partition_key.clone(),
                        item_key: item.item_key.clone(),
                        offset: part_start.saturating_add(part_bytes),
                        len: 0,
                        item_sha256: item.item_sha256.clone(),
                        producer_sandbox: item.producer_sandbox.clone(),
                        external_ref: None,
                    });
                }
                CompactionPartitionStep::InlineSpan(plan_idx) => {
                    let plan = &span_plans[plan_idx];
                    let span_bytes = &fetched_spans[plan_idx];
                    for it in &plan.items {
                        let rel = usize::try_from(it.offset - plan.start).map_err(|_| {
                            StorageError::Backend("compaction rel offset overflow".into())
                        })?;
                        let len = usize::try_from(it.len).map_err(|_| {
                            StorageError::Backend("compaction item len overflow".into())
                        })?;
                        let slice = &span_bytes[rel..rel + len];
                        let new_offset = part_start.saturating_add(part_bytes);
                        new_pack_bytes.extend_from_slice(slice);
                        part_hasher.update(slice);
                        part_bytes = part_bytes.saturating_add(it.len);
                        new_items.push(PackItemEntry {
                            partition_key: partition_key.clone(),
                            item_key: it.item_key.clone(),
                            offset: new_offset,
                            len: it.len,
                            item_sha256: it.item_sha256.clone(),
                            producer_sandbox: it.producer_sandbox.clone(),
                            external_ref: None,
                        });
                    }
                }
            }
        }

        let part_digest = Digest(hex_encode(&part_hasher.finalize()));
        new_partitions.insert(
            partition_key.clone(),
            PackPartitionSpan {
                partition_key,
                offset: part_start,
                len: part_bytes,
                item_count: u64::try_from(item_count).unwrap_or(u64::MAX),
                partition_sha256: Some(part_digest),
            },
        );
    }

    let mut cursor = io::Cursor::new(new_pack_bytes);
    let blob = local_store.put_stream_local_only(&mut cursor)?;
    let short = &blob.digest.as_str()[..12];
    let pack_id = format!("compact-{short}");
    let new_manifest = PackManifest {
        schema_version: PACK_MANIFEST_SCHEMA_VERSION,
        tenant_id: old_manifest.tenant_id.clone(),
        exchange_id: old_manifest.exchange_id.clone(),
        pack_id,
        writer_fence: old_manifest.writer_fence.saturating_add(1),
        durability: old_manifest.durability,
        ttl_cohort: old_manifest.ttl_cohort,
        pack_digest: blob.digest.clone(),
        total_bytes: blob.bytes,
        partitions: new_partitions,
        items: new_items,
        expires_at_unix_ms: old_manifest.expires_at_unix_ms,
        created_at_unix_ms: unix_now_ms(),
    };
    validate_pack_manifest(&new_manifest)?;

    // Pin the new compacted pack BEFORE returning so atomic cutover can never
    // dangle (ILVM INV-GC-3: NoDanglingCutover).
    let mut pin_digests = BTreeSet::new();
    pin_digests.insert(blob.digest.clone());
    for item in &new_manifest.items {
        if let Some(ext) = &item.external_ref {
            pin_digests.insert(ext.pack_digest.clone());
        }
    }
    let pin_vec: Vec<Digest> = pin_digests.into_iter().collect();
    let pin_id = exchange_pin_id(&new_manifest.tenant_id, &new_manifest.exchange_id);
    local_store.pin_exchange_pack(&pin_id, &pin_vec, new_manifest.expires_at_unix_ms)?;

    let pending_upload = match new_manifest.durability {
        PackDurabilityMode::Ephemeral => None,
        PackDurabilityMode::Durable => {
            if !local_store.has_remote() {
                None
            } else if let Some(uploader) = upload_manager {
                let owner_id =
                    sanitize_upload_owner(&new_manifest.tenant_id, &new_manifest.exchange_id);
                let pending = uploader.enqueue_raw_blob(
                    &owner_id,
                    &new_manifest.pack_id,
                    &blob.digest,
                    blob.bytes,
                )?;
                Some(pending)
            } else {
                let _ = local_store.publish_local_raw_blob_remote(&blob.digest)?;
                None
            }
        }
    };

    Ok(Some(CompactedPackResult {
        new_pack: SealedPack {
            manifest: new_manifest,
            blob,
            pending_upload,
        },
        old_pack_digest: old_manifest.pack_digest.clone(),
        decision,
        fetch_mode,
        bytes_read_from_old,
        range_fetches,
        dead_bytes_reclaimed: decision.dead_bytes,
    }))
}

fn verify_slice_digest(bytes: &[u8], expected: &Digest) -> Result<(), StorageError> {
    let actual = Digest::from_bytes(bytes);
    if actual != *expected {
        return Err(StorageError::CorruptBlob {
            expected: expected.clone(),
            actual,
        });
    }
    Ok(())
}

fn verify_partition_bytes(
    bytes: &[u8],
    span: &PackPartitionSpan,
    items: &[PackItemEntry],
) -> Result<(), StorageError> {
    let got_len = u64::try_from(bytes.len())
        .map_err(|_| StorageError::Backend("partition byte length overflow".into()))?;
    if got_len != span.len {
        return Err(StorageError::Backend(format!(
            "partition {:?} range read returned {got_len} bytes, expected {}",
            span.partition_key, span.len
        )));
    }
    if let Some(expected_part) = &span.partition_sha256 {
        verify_slice_digest(bytes, expected_part)?;
        // Whole-partition SHA-256 cryptographically covers every inline item
        // byte in `[span.offset..span.offset + span.len)`; validate item bounds
        // without hashing every byte a second time (Issue #149 Wave 1).
        for item in items {
            if item.external_ref.is_some() {
                continue;
            }
            let rel_start = usize::try_from(item.offset - span.offset)
                .map_err(|_| StorageError::Backend("item relative offset overflow".into()))?;
            let rel_len = usize::try_from(item.len)
                .map_err(|_| StorageError::Backend("item length overflow".into()))?;
            if bytes.get(rel_start..rel_start + rel_len).is_none() {
                return Err(StorageError::Backend("partition buffer truncated".into()));
            }
        }
        return Ok(());
    }
    for item in items {
        if item.external_ref.is_some() {
            continue;
        }
        let rel_start = usize::try_from(item.offset - span.offset)
            .map_err(|_| StorageError::Backend("item relative offset overflow".into()))?;
        let rel_len = usize::try_from(item.len)
            .map_err(|_| StorageError::Backend("item length overflow".into()))?;
        let slice = bytes
            .get(rel_start..rel_start + rel_len)
            .ok_or_else(|| StorageError::Backend("partition buffer truncated".into()))?;
        verify_slice_digest(slice, &item.item_sha256)?;
    }
    Ok(())
}

fn read_local_range(path: &PathBuf, offset: u64, len: u64) -> Result<Vec<u8>, StorageError> {
    let mut file = File::open(path).map_err(StorageError::Io)?;
    file.seek(SeekFrom::Start(offset))
        .map_err(StorageError::Io)?;
    let size = usize::try_from(len)
        .map_err(|_| StorageError::Backend("local range length exceeds usize".into()))?;
    let mut buf = vec![0_u8; size];
    file.read_exact(&mut buf).map_err(StorageError::Io)?;
    Ok(buf)
}

fn detach_exchange_batch(
    guard: &mut SinkInnerState,
    key: &(String, String),
    next_fence: u64,
) -> Option<DetachedBatch> {
    let ex = guard.exchanges.get_mut(key)?;
    if ex.staged_items == 0 {
        return None;
    }
    let staged_bytes = ex.staged_bytes;
    let staged_items = ex.staged_items;
    let pack_seq = ex.next_pack_seq;
    ex.next_pack_seq = ex.next_pack_seq.saturating_add(1);
    ex.writer_fence = next_fence;
    ex.staged_bytes = 0;
    ex.staged_items = 0;
    ex.opened_at = Instant::now();
    let partitions = std::mem::take(&mut ex.partitions);
    let tenant_id = ex.tenant_id.clone();
    let exchange_id = ex.exchange_id.clone();
    let durability = ex.durability;
    let ttl_cohort = ex.ttl_cohort;
    let expires_at_unix_ms = ex.expires_at_unix_ms;

    guard.total_staged_bytes = guard.total_staged_bytes.saturating_sub(staged_bytes);
    guard.total_staged_items = guard.total_staged_items.saturating_sub(staged_items);

    Some(DetachedBatch {
        tenant_id,
        exchange_id,
        durability,
        ttl_cohort,
        writer_fence: next_fence,
        expires_at_unix_ms,
        pack_seq,
        partitions,
    })
}

fn exchange_pin_id(tenant_id: &str, exchange_id: &str) -> String {
    format!("exchange:{tenant_id}:{exchange_id}")
}

fn sanitize_upload_owner(tenant_id: &str, exchange_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"/");
    hasher.update(exchange_id.as_bytes());
    let sum = hex_encode(&hasher.finalize());
    format!("ex-{}", &sum[..16])
}

fn partition_stage_path(staging_dir: &std::path::Path, partition_key: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(partition_key.as_bytes());
    let sum = hex_encode(&hasher.finalize());
    let seq = PACK_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    staging_dir.join(format!("part-{}-{seq}.stage", &sum[..16]))
}

fn validate_exchange_ident(value: &str, label: &str) -> Result<(), StorageError> {
    if value.is_empty()
        || value.len() > 128
        || value == "."
        || value == ".."
        || value.contains("..")
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(StorageError::InvalidPathComponent(format!(
            "invalid {label}: {value:?}"
        )));
    }
    Ok(())
}

fn validate_partition_or_item_key(
    value: &str,
    label: &str,
    allow_empty: bool,
) -> Result<(), StorageError> {
    if (!allow_empty && value.is_empty())
        || value.len() > 512
        || value.chars().any(char::is_control)
        || value.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(StorageError::InvalidPathComponent(format!(
            "invalid {label}: {value:?}"
        )));
    }
    Ok(())
}

fn map_fsm_err(err: ExchangePackError) -> StorageError {
    match err {
        ExchangePackError::ExchangeDropped => StorageError::Backend("exchange is dropped".into()),
        ExchangePackError::CrossTenantForbidden => {
            StorageError::Backend("cross-tenant exchange access denied".into())
        }
        ExchangePackError::StaleWriterFence { expected, actual } => StorageError::Backend(format!(
            "stale exchange writer_fence: expected >= {expected}, got {actual}"
        )),
        ExchangePackError::ItemExceedsPackQuota => {
            StorageError::Backend("item exceeds max_pack_bytes or max_pack_items quota".into())
        }
        ExchangePackError::MaxOpenExchangesExceeded => {
            StorageError::Backend("host max_open_exchanges quota exceeded".into())
        }
        ExchangePackError::TotalStagedQuotaExceeded => {
            StorageError::Backend("host max_total_staged_bytes quota exceeded".into())
        }
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::{
        CheckpointUploadConfig, FilesystemObjectStore, LayerStoreConfig, ObjectArtifactBackend,
    };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "mabox-pack-test-{prefix}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn coalesced_pack_groups_items_contiguously_by_partition_and_enforces_tenant_isolation() {
        let tmp = TempDir::new("contiguous");
        let store = LayerStore::new(tmp.0.join("store"));
        let sink = CoalescedPackSink::new(store.clone(), None, CoalescedPackSinkConfig::default());

        sink.open_exchange(ExchangeSinkOptions {
            tenant_id: "tenant-a".into(),
            exchange_id: "ex-shared-name".into(),
            durability: PackDurabilityMode::Ephemeral,
            writer_fence: 1,
            ttl_ms: None,
        })
        .unwrap();
        sink.open_exchange(ExchangeSinkOptions {
            tenant_id: "tenant-b".into(),
            exchange_id: "ex-shared-name".into(),
            durability: PackDurabilityMode::Ephemeral,
            writer_fence: 1,
            ttl_ms: None,
        })
        .unwrap();

        // Interleave writes across partitions and tenants.
        sink.stage_item(
            "tenant-a",
            "ex-shared-name",
            1,
            "p1",
            "a1",
            b"alpha-1",
            Some("sb-1"),
        )
        .unwrap();
        sink.stage_item(
            "tenant-b",
            "ex-shared-name",
            1,
            "p1",
            "b1",
            b"secret-b",
            Some("sb-b"),
        )
        .unwrap();
        sink.stage_item(
            "tenant-a",
            "ex-shared-name",
            1,
            "p0",
            "a0",
            b"zero-0",
            Some("sb-2"),
        )
        .unwrap();
        sink.stage_item(
            "tenant-a",
            "ex-shared-name",
            1,
            "p1",
            "a2",
            b"alpha-22",
            Some("sb-3"),
        )
        .unwrap();

        // Stale writer fence fails closed.
        assert!(
            sink.stage_item(
                "tenant-a",
                "ex-shared-name",
                0,
                "p1",
                "stale",
                b"nope",
                None
            )
            .is_err()
        );

        let sealed_a = sink
            .seal_exchange("tenant-a", "ex-shared-name", 1)
            .unwrap()
            .expect("sealed tenant-a pack");
        let sealed_b = sink
            .seal_exchange("tenant-b", "ex-shared-name", 1)
            .unwrap()
            .expect("sealed tenant-b pack");

        assert_ne!(sealed_a.blob.digest, sealed_b.blob.digest);
        assert_eq!(sealed_a.manifest.items.len(), 3);
        assert_eq!(sealed_b.manifest.items.len(), 1);
        sealed_a.manifest.validate().unwrap();
        sealed_b.manifest.validate().unwrap();

        // Verify partitions p0 then p1 are strictly contiguous inside tenant-a's CAS blob.
        let span_p0 = sealed_a.manifest.partition_span("p0").unwrap();
        let span_p1 = sealed_a.manifest.partition_span("p1").unwrap();
        assert_eq!(span_p0.offset, 0);
        assert_eq!(span_p0.len, 6);
        assert_eq!(span_p1.offset, 6);
        assert_eq!(span_p1.len, 15);
        assert_eq!(span_p1.item_count, 2);

        // Single-item read and whole-partition read both verify SHA-256 cleanly.
        let item_a2 = sealed_a.manifest.find_item("p1", "a2").unwrap();
        let single =
            read_pack_item_verified(Some(&store), &store, &sealed_a.blob.digest, item_a2).unwrap();
        assert_eq!(single, b"alpha-22");

        let whole_p1 =
            read_pack_partition_verified(Some(&store), &store, &sealed_a.manifest, "p1").unwrap();
        assert_eq!(whole_p1.len(), 2);
        assert_eq!(whole_p1[0].0.item_key, "a1");
        assert_eq!(whole_p1[0].1, b"alpha-1");
        assert_eq!(whole_p1[1].0.item_key, "a2");
        assert_eq!(whole_p1[1].1, b"alpha-22");
    }

    #[test]
    fn pack_quotas_auto_seal_and_ephemeral_gc_reclaims_on_drop_and_ttl() {
        let tmp = TempDir::new("quotas-gc");
        let cfg = LayerStoreConfig {
            gc_grace: Duration::ZERO,
            ..LayerStoreConfig::default()
        };
        let store = LayerStore::with_config(tmp.0.join("store"), cfg);
        let sink = CoalescedPackSink::new(
            store.clone(),
            None,
            CoalescedPackSinkConfig {
                max_pack_bytes: 16,
                max_pack_items: 2,
                max_open_exchanges: 2,
                max_total_staged_bytes: 32,
                flush_window: Duration::from_secs(60),
                staging_root: None,
            },
        );

        sink.open_exchange(ExchangeSinkOptions {
            tenant_id: "t1".into(),
            exchange_id: "ex-drop".into(),
            durability: PackDurabilityMode::Ephemeral,
            writer_fence: 1,
            ttl_ms: None,
        })
        .unwrap();

        // Single item > max_pack_bytes fails closed.
        assert!(
            sink.stage_item("t1", "ex-drop", 1, "p0", "huge", &[0_u8; 17], None)
                .is_err()
        );

        // Two 10-byte items trigger auto-seal of the first pack before staging the second.
        let r1 = sink
            .stage_item("t1", "ex-drop", 1, "p0", "k1", &[1_u8; 10], None)
            .unwrap();
        assert!(r1.auto_sealed.is_none());
        let r2 = sink
            .stage_item("t1", "ex-drop", 1, "p0", "k2", &[2_u8; 10], None)
            .unwrap();
        let p1 = r2.auto_sealed.expect("auto-sealed on max_pack_bytes");
        let p2 = sink
            .seal_exchange("t1", "ex-drop", 1)
            .unwrap()
            .expect("sealed remaining pack");

        // While active, GC retains both pack blobs.
        let gc_active = store
            .gc(SystemTime::now() + Duration::from_secs(10))
            .unwrap();
        assert_eq!(gc_active.deleted_blobs, 0);
        assert!(store.local_object_path(&p1.blob.digest).is_some());
        assert!(store.local_object_path(&p2.blob.digest).is_some());

        // Drop unpins -> GC reclaims both blobs cleanly.
        assert_eq!(sink.drop_exchange("t1", "ex-drop").unwrap(), 2);
        let gc_after = store
            .gc(SystemTime::now() + Duration::from_secs(10))
            .unwrap();
        assert_eq!(gc_after.deleted_blobs, 2);
        assert!(store.local_object_path(&p1.blob.digest).is_none());
        assert!(store.local_object_path(&p2.blob.digest).is_none());

        // TTL-pinned ephemeral exchange reclaims automatically once TTL passes.
        sink.open_exchange(ExchangeSinkOptions {
            tenant_id: "t1".into(),
            exchange_id: "ex-ttl".into(),
            durability: PackDurabilityMode::Ephemeral,
            writer_fence: 1,
            ttl_ms: Some(5_000),
        })
        .unwrap();
        sink.stage_item("t1", "ex-ttl", 1, "p0", "k3", b"ephemeral-ttl", None)
            .unwrap();
        let p3 = sink.seal_exchange("t1", "ex-ttl", 1).unwrap().unwrap();
        let gc_before_ttl = store.gc(SystemTime::now()).unwrap();
        assert_eq!(gc_before_ttl.deleted_blobs, 0);
        assert!(store.local_object_path(&p3.blob.digest).is_some());

        let gc_after_ttl = store
            .gc(SystemTime::now() + Duration::from_secs(30))
            .unwrap();
        assert_eq!(gc_after_ttl.deleted_blobs, 1);
        assert!(store.local_object_path(&p3.blob.digest).is_none());
    }

    #[test]
    fn durable_pack_uploads_async_via_upload_queue_and_serves_remote_range() {
        let tmp = TempDir::new("durable-async");
        let remote = Arc::new(ObjectArtifactBackend::new(FilesystemObjectStore::new(
            tmp.0.join("remote"),
        )));
        let store = LayerStore::with_backend(
            tmp.0.join("store"),
            LayerStoreConfig::default(),
            remote.clone(),
        );
        let uploader = Arc::new(CheckpointUploadManager::new(
            store.clone(),
            CheckpointUploadConfig::default(),
        ));
        let sink = CoalescedPackSink::new(
            store.clone(),
            Some(Arc::clone(&uploader)),
            CoalescedPackSinkConfig::default(),
        );

        sink.open_exchange(ExchangeSinkOptions {
            tenant_id: "acme".into(),
            exchange_id: "rl-batch-1".into(),
            durability: PackDurabilityMode::Durable,
            writer_fence: 1,
            ttl_ms: None,
        })
        .unwrap();
        sink.stage_item(
            "acme",
            "rl-batch-1",
            1,
            "group-a",
            "traj-1",
            b"t1-data",
            None,
        )
        .unwrap();
        sink.stage_item(
            "acme",
            "rl-batch-1",
            1,
            "group-a",
            "traj-2",
            b"t2-data",
            None,
        )
        .unwrap();

        let sealed = sink
            .seal_exchange("acme", "rl-batch-1", 1)
            .unwrap()
            .unwrap();
        assert!(sealed.pending_upload.is_some());

        uploader
            .wait_for_all_drained(Duration::from_secs(5))
            .expect("async pack upload drains cleanly");

        // Remote OSS serves both single-item and whole-partition verified range reads.
        let items =
            read_pack_partition_verified(None, remote.as_ref(), &sealed.manifest, "group-a")
                .unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].1, b"t1-data");
        assert_eq!(items[1].1, b"t2-data");

        uploader.shutdown();
    }

    #[test]
    fn chained_partition_reader_does_not_tear_state_on_open_or_truncation_error() {
        let tmp = TempDir::new("chained-reader-tear");
        let missing = tmp.0.join("does-not-exist.part");

        // 1. Early return on `File::open` error must NOT leave `current_hasher` populated
        //    while `current_file` is absent.
        let (mut reader, _completed) =
            ChainedPartitionReader::new(vec![("p0".to_owned(), missing, 16)]);
        let mut buf = [0_u8; 16];
        let err = reader
            .read(&mut buf)
            .expect_err("missing segment must return io error");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(
            !reader.has_active_segment(),
            "failed File::open must not leave torn active segment state"
        );

        // 2. Size mismatch on truncated staging file must release open segment state
        //    and fail closed on subsequent reads.
        let truncated = tmp.0.join("truncated.part");
        fs::write(&truncated, b"short").expect("write truncated");
        let (mut reader2, completed2) =
            ChainedPartitionReader::new(vec![("p0".to_owned(), truncated, 10)]);
        let n = reader2.read(&mut buf).expect("first partial read");
        assert_eq!(n, 5);
        let err2 = reader2
            .read(&mut buf)
            .expect_err("EOF before expected bytes must return InvalidData");
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
        assert!(
            !reader2.has_active_segment(),
            "size-mismatch error must clear active segment instead of leaking open handles"
        );
        assert!(
            reader2.read(&mut buf).is_err(),
            "subsequent reads after terminal size-mismatch error must fail closed"
        );
        assert!(completed2.lock().unwrap().is_empty());
    }
}
