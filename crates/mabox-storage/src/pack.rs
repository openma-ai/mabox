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

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_core::fsm::checkpoint::{
    ExchangePackError, PackStageDecision, evaluate_exchange_writer_fence,
    evaluate_pack_stage_admission,
};
use serde::{Deserialize, Serialize};

use crate::{
    ArtifactBackend, BlobRef, CheckpointUploadManager, Digest, LayerStore, PendingRemoteUpload,
    Sha256, StorageError, hex_encode,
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

const STREAM_COPY_BUF_BYTES: usize = 64 * 1024;
static PACK_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
}

#[derive(Clone, Debug)]
struct StagedItemMeta {
    item_key: String,
    local_offset: u64,
    len: u64,
    item_sha256: Digest,
    producer_sandbox: Option<String>,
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
}

struct DetachedBatch {
    tenant_id: String,
    exchange_id: String,
    durability: PackDurabilityMode,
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
        }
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
        guard.exchanges.insert(
            key,
            OpenExchangeState {
                tenant_id: opts.tenant_id,
                exchange_id: opts.exchange_id,
                durability: opts.durability,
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

        let detached_for_autoseal = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let exchange_exists = guard.exchanges.contains_key(&key);
            let (cur_bytes, cur_items, cur_fence) = match guard.exchanges.get(&key) {
                Some(ex) => (ex.staged_bytes, ex.staged_items, ex.writer_fence),
                None => (0, 0, 0),
            };
            let next_fence =
                evaluate_exchange_writer_fence(cur_fence, writer_fence).map_err(map_fsm_err)?;
            let decision = evaluate_pack_stage_admission(
                guard.exchanges.len(),
                self.config.max_open_exchanges,
                exchange_exists,
                cur_bytes,
                cur_items,
                item_len,
                self.config.max_pack_bytes,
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

        // Append item bytes sequentially to the per-partition NVMe staging file.
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // Re-check quota after dropping lock for auto-seal in case concurrent writers raced.
        let (cur_bytes, cur_items, cur_fence) = guard
            .exchanges
            .get(&key)
            .map(|ex| (ex.staged_bytes, ex.staged_items, ex.writer_fence))
            .ok_or_else(|| {
                StorageError::Backend(format!(
                    "exchange {tenant_id}/{exchange_id} was dropped during write"
                ))
            })?;
        let next_fence =
            evaluate_exchange_writer_fence(cur_fence, writer_fence).map_err(map_fsm_err)?;
        let recheck = evaluate_pack_stage_admission(
            guard.exchanges.len(),
            self.config.max_open_exchanges,
            true,
            cur_bytes,
            cur_items,
            item_len,
            self.config.max_pack_bytes,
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

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&part_buf.path)
            .map_err(StorageError::Io)?;
        file.write_all(data).map_err(StorageError::Io)?;

        let local_offset = part_buf.bytes;
        part_buf.bytes = part_buf.bytes.saturating_add(item_len);
        part_buf.items.push(StagedItemMeta {
            item_key: item_key.to_owned(),
            local_offset,
            len: item_len,
            item_sha256,
            producer_sandbox: producer_sandbox.map(ToOwned::to_owned),
        });

        ex.staged_bytes = ex.staged_bytes.saturating_add(item_len);
        ex.staged_items = ex.staged_items.saturating_add(1);
        let staged_bytes = ex.staged_bytes;
        let staged_items = ex.staged_items;
        guard.total_staged_bytes = guard.total_staged_bytes.saturating_add(item_len);
        guard.total_staged_items = guard.total_staged_items.saturating_add(1);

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
        fs::create_dir_all(&self.staging_root).map_err(StorageError::Io)?;
        let seq = PACK_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_pack_path = self.staging_root.join(format!(
            ".pack-seal-{}-{}-{seq}.blob",
            std::process::id(),
            batch.pack_seq
        ));

        let build_result = (|| -> Result<(PackManifest, BlobRef), StorageError> {
            let mut out = File::create(&temp_pack_path).map_err(StorageError::Io)?;
            let mut pack_hasher = Sha256::new();
            let mut cursor = 0_u64;
            let mut partitions_map = BTreeMap::new();
            let mut all_items = Vec::new();
            let mut copy_buf = vec![0_u8; STREAM_COPY_BUF_BYTES];

            for (partition_key, part_buf) in &batch.partitions {
                let part_start = cursor;
                let mut part_hasher = Sha256::new();
                let mut copied = 0_u64;
                if part_buf.path.is_file() {
                    let mut src = File::open(&part_buf.path).map_err(StorageError::Io)?;
                    loop {
                        let n = src.read(&mut copy_buf).map_err(StorageError::Io)?;
                        if n == 0 {
                            break;
                        }
                        let chunk = &copy_buf[..n];
                        out.write_all(chunk).map_err(StorageError::Io)?;
                        pack_hasher.update(chunk);
                        part_hasher.update(chunk);
                        copied = copied.saturating_add(n as u64);
                    }
                }
                if copied != part_buf.bytes {
                    return Err(StorageError::Backend(format!(
                        "partition {partition_key:?} staged file size mismatch: copied {copied} != expected {}",
                        part_buf.bytes
                    )));
                }
                let part_digest = Digest(hex_encode(&part_hasher.finalize()));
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

            out.flush().map_err(StorageError::Io)?;
            drop(out);

            let expected_digest = Digest(hex_encode(&pack_hasher.finalize()));
            // Commit strictly to local immutable CAS (`objects/sha256/...`) first
            // so `peer_server.rs` can immediately serve HTTP `206 Range` requests
            // before any remote OSS upload completes (and with zero OSS PUTs in
            // `Ephemeral` mode).
            let blob = self.store.put_file_local_only(&temp_pack_path)?;
            if blob.digest != expected_digest {
                return Err(StorageError::CorruptBlob {
                    expected: expected_digest,
                    actual: blob.digest,
                });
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

        // Always remove temp pack file and consumed partition staging files.
        let _ = fs::remove_file(&temp_pack_path);
        for part_buf in batch.partitions.values() {
            let _ = fs::remove_file(&part_buf.path);
        }

        let (manifest, blob) = build_result?;

        // Pin the sealed pack digest in LayerStore's reference-derived GC pins.
        let pin_id = exchange_pin_id(&manifest.tenant_id, &manifest.exchange_id);
        self.store.pin_exchange_pack(
            &pin_id,
            std::slice::from_ref(&blob.digest),
            manifest.expires_at_unix_ms,
        )?;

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
    if item.len == 0 {
        verify_slice_digest(&[], &item.item_sha256)?;
        return Ok(Vec::new());
    }
    if let Some(store) = local_store
        && let Some(local_path) = store.local_object_path(pack_digest)
        && let Ok(bytes) = read_local_range(&local_path, item.offset, item.len)
        && verify_slice_digest(&bytes, &item.item_sha256).is_ok()
    {
        return Ok(bytes);
    }
    backend.fetch_blob_range_verified(pack_digest, item.offset, item.len, &mut |bytes| {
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

    let mut out = Vec::with_capacity(items.len());
    for item in items {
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
    }
    for item in items {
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
    let expires_at_unix_ms = ex.expires_at_unix_ms;

    guard.total_staged_bytes = guard.total_staged_bytes.saturating_sub(staged_bytes);
    guard.total_staged_items = guard.total_staged_items.saturating_sub(staged_items);

    Some(DetachedBatch {
        tenant_id,
        exchange_id,
        durability,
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
}
