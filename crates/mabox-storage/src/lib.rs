//! Content-addressed storage for sandbox layers and checkpoints.
//!
//! [`LayerStore`] provides the node-local hot and warm cache. An optional
//! [`ArtifactBackend`] mirrors immutable blobs and manifests to an object
//! service, so a fresh node can restore a checkpoint without sharing a local
//! filesystem with the previous node.

pub mod compat;
pub mod dormant;
pub mod ext4_reader;
pub mod pack;
pub mod peer;
pub mod upload_queue;
pub mod working_set;
pub use compat::{
    DEFAULT_RETAINED_RUNTIME_SLOTS, RuntimeArtifactSlot, RuntimeCompatFingerprint,
    RuntimeSlotRegistry, compute_file_sha256, detect_host_virtualization_tier,
    parse_virtualization_tier_from_cpuinfo, stage_verified_artifact, verify_file_sha256,
};
pub use dormant::{
    DEFAULT_DORMANT_UPPER_QUOTA_BYTES, DormantDirEntry, DormantFileData, DormantFlushStats,
    DormantFsError, DormantPathStat, DormantRootfsBacking, DormantRootfsStore, OCI_OPAQUE_MARKER,
    OCI_WHITEOUT_PREFIX, normalize_dormant_segments,
};
pub use ext4_reader::{Ext4DirEntry, Ext4Error, Ext4FileData, Ext4Reader, Ext4Stat};
pub use mabox_core::{NvmeCacheDomain, SharedNvmeCacheBudget};
pub use pack::{
    CoalescedPackSink, CoalescedPackSinkConfig, CoalescedPackSinkStats, DEFAULT_PACK_FLUSH_WINDOW,
    DEFAULT_PACK_MAX_BYTES, DEFAULT_PACK_MAX_ITEMS, DEFAULT_PACK_MAX_OPEN_EXCHANGES,
    DEFAULT_PACK_MAX_TOTAL_STAGED_BYTES, ExchangeSinkOptions, PACK_MANIFEST_SCHEMA_VERSION,
    PackDurabilityMode, PackIndex, PackItemEntry, PackManifest, PackPartitionSpan, SealedPack,
    StageItemOutcome, read_pack_item_verified, read_pack_partition_verified,
    read_partition_span_verified, validate_pack_manifest,
};
pub use peer::{
    CacheNodeEndpoint, DEFAULT_PEER_SHARD_CHUNK_BYTES, PeerClientConfig, PeerFallbackBackend,
    PeerHintDirectory, PeerTransferStatsSnapshot, normalize_peer_url,
};
pub use upload_queue::{
    CheckpointLocalCommit, CheckpointUploadConfig, CheckpointUploadManager,
    CheckpointUploadOutcome, DEFAULT_SNAPSHOT_UPLOAD_CONCURRENCY, MAX_SNAPSHOT_UPLOAD_CONCURRENCY,
    PendingRemoteUpload,
};
pub use working_set::{
    CheckpointWorkingSet, DEFAULT_ROOTFS_WORKING_SET_MAX_BYTES, DEFAULT_WORKING_SET_MAX_BYTES,
    WORKING_SET_SCHEMA_VERSION, WorkingSetChunkEntry, WorkingSetPackedBlob, WorkingSetProfile,
    dedup_preserve_order_u32, dedup_preserve_order_u64, validate_working_set_profile,
    validate_working_set_profile_standalone,
};

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use google_cloud_gax::error::rpc::Code as GcsRpcCode;
use google_cloud_gax::paginator::ItemPaginator;
use google_cloud_storage::client::{Storage, StorageControl};
use google_cloud_storage::model_ext::ReadRange;
use google_cloud_storage::streaming_source::StreamingSource;
use mabox_core::cache::FrequencySketch;
#[cfg(unix)]
use nix::errno::Errno;
#[cfg(unix)]
use nix::unistd::{Whence, lseek};
use papaya::HashMap as LockFreeMap;
use serde::{Deserialize, Serialize};
use tokio::runtime::Runtime;

/// Hardware-accelerated SHA-256 hasher backed by `ring::digest::SHA256`
/// (`BoringSSL` hand-tuned AVX2, SHA-NI, and `ARMv8` Crypto assembly).
pub(crate) struct Sha256(ring::digest::Context);

impl Sha256 {
    #[inline]
    pub(crate) fn new() -> Self {
        Self(ring::digest::Context::new(&ring::digest::SHA256))
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[inline]
    pub(crate) fn finalize(self) -> [u8; 32] {
        let digest = self.0.finish();
        let mut out = [0_u8; 32];
        out.copy_from_slice(digest.as_ref());
        out
    }
}

fn merge_incremental_compat(
    parent_compat: Option<&RuntimeCompatFingerprint>,
    override_compat: Option<RuntimeCompatFingerprint>,
    default_compat: Option<&RuntimeCompatFingerprint>,
) -> Option<RuntimeCompatFingerprint> {
    match override_compat {
        Some(mut compat) => {
            if let Some(parent) = parent_compat {
                if compat.vcpu_count.is_none() {
                    compat.vcpu_count = parent.vcpu_count;
                }
                if compat.memory_mib.is_none() {
                    compat.memory_mib = parent.memory_mib;
                }
                if compat.tap_enabled.is_none() {
                    compat.tap_enabled = parent.tap_enabled;
                }
            }
            Some(compat)
        }
        None => parent_compat.cloned().or_else(|| default_compat.cloned()),
    }
}

const DIGEST_HEX_BYTES: usize = 64;
const MANIFEST_SCHEMA_VERSION: u32 = 1;
const COPY_BUFFER_BYTES: usize = 128 * 1024;
const PACK_IN_MEMORY_MAX_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_MEMORY_DELTA_CHUNK_BYTES: u64 = 2 * 1024 * 1024;
/// Fixed block granularity (4 KiB) used when computing block-level disk deltas.
pub const DISK_DELTA_BLOCK_BYTES: u32 = 4096;
const DISK_DELTA_COMPARE_CHUNK_BYTES: usize = 1024 * 1024;
/// Default maximum number of incremental memory layers retained on a checkpoint
/// before automatic compaction merges them into a single delta layer while
/// keeping the base memory blob (and its chunk index) pinned to the parent.
pub const DEFAULT_MAX_MEMORY_LAYERS: usize = 8;
/// Minimax-regret dead-page absorption threshold (`3/4 = 75%`, `lambda = 3`)
/// for `shared` ancestor memory layers inherited across forks or pinned at
/// snapshot boundaries (see ADR-019).
const SHARED_LAYER_DEAD_RATIO_NUM: u64 = 3;
const SHARED_LAYER_DEAD_RATIO_DEN: u64 = 4;
/// Minimax-regret dead-page absorption threshold (`1/2 = 50%`, `lambda = 1`)
/// for private unpinned memory layers (see ADR-019).
const PRIVATE_LAYER_DEAD_RATIO_NUM: u64 = 1;
const PRIVATE_LAYER_DEAD_RATIO_DEN: u64 = 2;
/// Geometric size ratio `R = 4` for unpinned size-tiered suffix compaction,
/// bounding unpinned read amplification to `R / (R - 1) = 4/3 (1.33x)` and
/// amortized write amplification to `O(log_4 N)` (see ADR-019).
const UNPINNED_SIZE_TIER_RATIO: u64 = 4;
/// Default chunk size (256 KiB) for seekable chunked base-memory blobs.
pub const DEFAULT_MEMORY_CHUNK_BYTES: u32 = 256 * 1024;
/// Default number of logical look-ahead chunk slots (4 MiB at 256 KiB/chunk)
/// coalesced into one remote HTTP Range-GET request during lazy UFFD page faults.
pub const DEFAULT_REMOTE_PREFETCH_CHUNKS: usize = 16;
/// Default compressed wire budget (in MiB) eagerly pre-warmed by parallel
/// background Range-GET workers during cross-node remote lazy restores.
pub const DEFAULT_REMOTE_EAGER_PREFETCH_MIB: usize = 64;
const MAX_COALESCED_WIRE_BYTES: u64 = 4 * 1024 * 1024;
const EAGER_PREFETCH_STRIPE_BYTES: u64 = 1024 * 1024;
const EAGER_PREFETCH_WORKERS: usize = 6;
/// Default minimum raw object size (4 KiB) above which [`CompressedObjectStore`]
/// applies zstd transport compression so 2 MiB incremental memory delta chunks
/// and `vm_state` blobs are compressed by default.
pub const DEFAULT_COMPRESSION_MIN_BYTES: u64 = 4 * 1024;
/// Default zstd compression level used by [`CompressedObjectStore`].
pub const DEFAULT_COMPRESSION_LEVEL: i32 = 3;
/// Default maximum number of locally cached artifact affinity keys reported on
/// worker heartbeats for cache-locality scheduling.
pub const DEFAULT_CACHED_ARTIFACT_LIMIT: usize = 128;
const AFFINITY_LARGE_BLOB_MIN_BYTES: u64 = 1024 * 1024;
const VERIFIED_CACHE_MIN_BYTES: u64 = 64 * 1024;
const MAX_REMOTE_IO_WORKERS: usize = 8;
const DEFAULT_GCS_CONCURRENT_DOWNLOADS: usize = 4;
const GCS_PARALLEL_DOWNLOAD_STRIPE_BYTES: u64 = 8 * 1024 * 1024;
const DEFAULT_S3_CONCURRENT_DOWNLOADS: usize = 4;
const S3_PARALLEL_DOWNLOAD_STRIPE_BYTES: u64 = 8 * 1024 * 1024;
const CHUNK_UNFETCHED: u8 = 0;
const CHUNK_IN_FLIGHT: u8 = 1;
const CHUNK_READY: u8 = 2;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static IO_BUF: RefCell<Vec<u8>> = RefCell::new(vec![0_u8; COPY_BUFFER_BYTES]);
}

fn with_io_buf<T>(operation: impl FnOnce(&mut [u8]) -> T) -> T {
    IO_BUF.with(|cell| {
        if let Ok(mut buffer) = cell.try_borrow_mut() {
            operation(&mut buffer)
        } else {
            let mut fallback = vec![0_u8; COPY_BUFFER_BYTES];
            operation(&mut fallback)
        }
    })
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct VerifiedFingerprint {
    size: u64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    mtime_sec: i64,
    #[cfg(unix)]
    mtime_nsec: i64,
    #[cfg(not(unix))]
    modified_ns: u128,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct PersistedSourceImport {
    fingerprint: VerifiedFingerprint,
    digest: Digest,
    bytes: u64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct PersistedVerifiedIndex {
    #[serde(default)]
    verified_blobs: BTreeMap<Digest, VerifiedFingerprint>,
    #[serde(default)]
    source_imports: BTreeMap<PathBuf, PersistedSourceImport>,
}

impl VerifiedFingerprint {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        // Deliberately exclude `st_ctime`: immutable CAS blobs are hardlinked
        // from staging and cache tiers, and unlinking a staging alias bumps
        // `st_ctime` on Linux XFS/ext4 without modifying any file bytes. Any
        // actual byte mutation or file replacement updates `mtime`, `size`, or
        // `(dev, ino)`.
        #[cfg(unix)]
        {
            Self {
                size: metadata.len(),
                dev: metadata.dev(),
                ino: metadata.ino(),
                mtime_sec: metadata.mtime(),
                mtime_nsec: metadata.mtime_nsec(),
            }
        }
        #[cfg(not(unix))]
        {
            let modified_ns = metadata
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            Self {
                size: metadata.len(),
                modified_ns,
            }
        }
    }
}

struct ChannelWriter {
    sender: SyncSender<io::Result<Vec<u8>>>,
    bytes: u64,
}

impl Write for ChannelWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let bytes = buffer.to_vec();
        let length = bytes.len();
        self.sender
            .send(Ok(bytes))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "stream consumer closed"))?;
        self.bytes = self.bytes.saturating_add(length as u64);
        Ok(length)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ChannelReader {
    receiver: Receiver<io::Result<Vec<u8>>>,
    pending: Option<Vec<u8>>,
}

impl Read for ChannelReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(pending) = self.pending.as_mut() {
                let count = pending.len().min(buffer.len());
                buffer[..count].copy_from_slice(&pending[..count]);
                if count == pending.len() {
                    self.pending = None;
                } else {
                    pending.drain(..count);
                }
                return Ok(count);
            }
            match self.receiver.recv() {
                Ok(Ok(bytes)) if !bytes.is_empty() => {
                    self.pending = Some(bytes);
                }
                Ok(Ok(_)) => {}
                Ok(Err(error)) => return Err(error),
                Err(_) => return Ok(0),
            }
        }
    }
}

/// A lowercase SHA-256 content identifier.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Digest(String);

impl Digest {
    /// Computes the digest of bytes.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        Self(hex_encode(&hasher.finalize()))
    }

    /// Parses a SHA-256 hexadecimal digest.
    ///
    /// # Errors
    ///
    /// Returns an error when the value is not 64 hexadecimal characters.
    pub fn parse(value: impl Into<String>) -> Result<Self, StorageError> {
        let value = value.into();
        if value.len() != DIGEST_HEX_BYTES || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(StorageError::InvalidDigest(value));
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    /// Returns the digest string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// URI scheme prefix for content-addressed rootfs blobs stored in CAS/S3/GCS.
pub const CAS_REF_PREFIX: &str = "cas://";

/// Formats a content-addressed [`Digest`] as a `cas://<sha256>` reference.
#[must_use]
pub fn format_cas_ref(digest: &Digest) -> String {
    format!("{CAS_REF_PREFIX}{}", digest.as_str())
}

/// Parses a `cas://<64-hex>` or `cas://sha256:<64-hex>` image reference.
///
/// Returns `None` when `image_ref` does not start with `cas://`.
#[must_use]
pub fn parse_cas_ref(image_ref: &str) -> Option<Result<Digest, StorageError>> {
    let rest = image_ref.strip_prefix(CAS_REF_PREFIX)?;
    let hex = rest.strip_prefix("sha256:").unwrap_or(rest);
    Some(Digest::parse(hex))
}

/// A content-addressed blob and byte length.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlobRef {
    pub digest: Digest,
    pub bytes: u64,
}

/// One contiguous changed byte range inside a block-level disk delta.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DiskDeltaExtent {
    pub offset_bytes: u64,
    pub length_bytes: u64,
    pub blob_offset_bytes: u64,
}

/// Block-level incremental diff of a writable rootfs relative to `base_layer`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DiskDeltaRef {
    pub logical_bytes: u64,
    pub block_bytes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packed_blob: Option<BlobRef>,
    #[serde(default)]
    pub extents: Vec<DiskDeltaExtent>,
}

/// One fixed-size slice inside a seekable chunked base-memory blob.
///
/// All-zero chunks omit remote bytes completely (`blob_len == 0`,
/// `compressed == false`, `raw_sha256 == None`). Non-zero chunks store
/// either zstd-compressed or raw bytes inside
/// [`MemoryChunkIndex::chunked_blob`] along with the SHA-256 digest of their
/// uncompressed bytes for fail-closed per-chunk integrity verification.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SeekableMemoryChunk {
    pub blob_offset: u64,
    pub blob_len: u32,
    pub raw_len: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub compressed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_sha256: Option<Digest>,
}

/// Seekable chunk index describing a single raw CAS blob (`chunked_blob`)
/// backing cross-node lazy UFFD range fetches of a checkpoint's base memory.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MemoryChunkIndex {
    pub chunked_blob: BlobRef,
    pub chunk_bytes: u32,
    pub chunks: Vec<SeekableMemoryChunk>,
    /// Optional recorded working-set profile & contiguous packed CAS blob for
    /// directed sequential replay prefetch on cross-node lazy restores.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_set: Option<WorkingSetProfile>,
}

/// Schema version for sidecar [`RootfsChunkIndex`] objects stored under
/// `rootfs-chunks/sha256/<prefix>/<rest>.json`.
pub const ROOTFS_CHUNK_INDEX_SCHEMA_VERSION: u32 = 1;

/// Default minimum rootfs byte size (4 MiB) before publishing a seekable
/// 256 KiB zstd [`RootfsChunkIndex`] for cross-node `ublk` lazy rootfs.
pub const DEFAULT_ROOTFS_CHUNK_MIN_BYTES: u64 = 4 * 1024 * 1024;

/// Default compressed wire budget (2 MiB) eagerly prefetched from the start of
/// a lazy ext4 rootfs (superblock, group descriptors, inode table, root dir).
pub const DEFAULT_ROOTFS_EAGER_PREFETCH_BYTES: u64 = 2 * 1024 * 1024;

/// Default look-ahead chunk coalescing count (4 x 256 KiB = 1 MiB) for lazy
/// ext4 rootfs Range-GET misses (smaller than memory prefetch to avoid
/// over-fetching around scattered ext4 metadata block groups).
pub const DEFAULT_ROOTFS_REMOTE_PREFETCH_CHUNKS: usize = 4;

/// Minimum local base rootfs size (64 MiB) before preferring an O(1) Linux
/// `ublk` `CoW` overlay over a full `copy` on host filesystems without `FICLONE`
/// reflinks (such as `ext4`).
pub const LOCAL_UBLK_COW_MIN_BYTES: u64 = 64 * 1024 * 1024;

/// Sidecar seekable chunk index enabling cross-node `ublk` lazy rootfs boot
/// and restore via HTTP Range-GET without downloading multi-GiB base rootfs
/// blobs up front.
///
/// Stored out-of-band at `rootfs-chunks/sha256/<prefix>/<rest>.json` so every
/// existing [`CheckpointManifest`] and `cas://<sha256>` reference remains 100%
/// backwards compatible.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RootfsChunkIndex {
    pub schema_version: u32,
    pub rootfs_digest: Digest,
    pub logical_bytes: u64,
    pub chunk_index: MemoryChunkIndex,
    /// Optional recorded rootfs working-set profile & contiguous packed CAS
    /// blob for directed sequential prefetch on cold-cache restores.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_set: Option<WorkingSetProfile>,
}

impl RootfsChunkIndex {
    /// Returns the effective rootfs [`WorkingSetProfile`], preferring the
    /// top-level [`Self::working_set`] field and falling back to
    /// [`MemoryChunkIndex::working_set`].
    #[must_use]
    pub fn effective_working_set(&self) -> Option<&WorkingSetProfile> {
        self.working_set
            .as_ref()
            .or(self.chunk_index.working_set.as_ref())
            .filter(|ws| !ws.is_empty())
    }
}

/// Node-wide shared, thread-safe, fail-closed lazy reader for a remote chunked
/// rootfs image backed by HTTP Range-GETs + sparse local write-through cache.
#[derive(Clone, Debug)]
pub struct LazyChunkedRootfs {
    index: RootfsChunkIndex,
    lazy: Arc<LazyChunkedMemory>,
    working_set_override: Option<WorkingSetProfile>,
}

impl PartialEq for LazyChunkedRootfs {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index && self.working_set_override == other.working_set_override
    }
}

impl Eq for LazyChunkedRootfs {}

impl LazyChunkedRootfs {
    /// Content-addressed digest of the immutable logical base rootfs image.
    #[must_use]
    pub fn rootfs_digest(&self) -> &Digest {
        &self.index.rootfs_digest
    }

    /// Content-addressed digest of the packed seekable chunked CAS blob.
    #[must_use]
    pub fn chunked_blob_digest(&self) -> &Digest {
        &self.index.chunk_index.chunked_blob.digest
    }

    /// Total logical size in bytes of the base rootfs block device.
    #[must_use]
    pub fn logical_bytes(&self) -> u64 {
        self.index.logical_bytes
    }

    /// Logical chunk granularity in bytes (typically 256 KiB).
    #[must_use]
    pub fn chunk_bytes(&self) -> u32 {
        self.index.chunk_index.chunk_bytes
    }

    /// Returns a reference to the validated [`RootfsChunkIndex`].
    #[must_use]
    pub fn index(&self) -> &RootfsChunkIndex {
        &self.index
    }

    /// Returns the active rootfs [`WorkingSetProfile`], if one is attached.
    #[must_use]
    pub fn working_set(&self) -> Option<&WorkingSetProfile> {
        self.working_set_override
            .as_ref()
            .filter(|ws| !ws.is_empty())
            .or_else(|| self.index.effective_working_set())
    }

    /// Reads exact logical bytes at `offset` into `buf`, coalescing remote
    /// Range-GETs and verifying per-chunk SHA-256 fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `[offset..offset + buf.len())` is out of
    /// bounds, remote Range-GET fails, decompression fails, or SHA-256
    /// verification fails.
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.lazy.read_exact_at(buf, offset)
    }

    /// Spawns directed working-set sequential prefetch when a
    /// [`WorkingSetProfile`] is attached; otherwise falls back to blind
    /// offset-`0` leading ext4 metadata prefetch up to `budget_bytes`.
    pub fn prefetch_ext4_metadata(&self, budget_bytes: u64) {
        if let Some(ws) = self.working_set() {
            self.lazy.spawn_working_set_prefetch(ws, budget_bytes);
        } else {
            self.lazy.spawn_eager_prefetch(budget_bytes);
        }
    }

    /// Triggers directed working-set sequential prefetch when a
    /// [`WorkingSetProfile`] is attached, returning `true` if directed replay
    /// was used or `false` if it fell back to blind offset-`0` prefetch.
    #[must_use]
    pub fn prefetch_working_set(&self, budget_bytes: u64) -> bool {
        if let Some(ws) = self.working_set() {
            self.lazy.spawn_working_set_prefetch(ws, budget_bytes);
            true
        } else {
            self.lazy.spawn_eager_prefetch(budget_bytes);
            false
        }
    }

    /// Returns `true` if every chunk overlapping `[offset, offset + len)` is
    /// already resident in the local sparse cache (or all-zero).
    #[must_use]
    pub fn is_range_cached(&self, offset: u64, len: usize) -> bool {
        self.lazy.is_range_cached(offset, len)
    }

    /// Returns `true` while any background prefetch worker is actively streaming
    /// chunks for this rootfs.
    #[must_use]
    pub fn is_prefetch_active(&self) -> bool {
        self.lazy.is_prefetch_active()
    }

    /// Waits up to `timeout` for active background prefetch workers to finish.
    #[must_use]
    pub fn wait_for_prefetch_idle(&self, timeout: Duration) -> bool {
        self.lazy.wait_for_prefetch_idle(timeout)
    }

    /// Returns lock-free Range-GET and local cache hit counters.
    #[must_use]
    pub fn stats(&self) -> LazyMemoryStatsSnapshot {
        self.lazy.stats()
    }
}

/// A committed VM checkpoint manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CheckpointManifest {
    pub schema_version: u32,
    pub sandbox_id: String,
    pub checkpoint_id: String,
    pub base_layer: BlobRef,
    pub writable_layer: BlobRef,
    /// Optional block-level diff of the writable rootfs against `base_layer`.
    ///
    /// When present, `writable_layer` equals `base_layer` and restore applies
    /// `extents` from `packed_blob` onto a copy/reflink of `base_layer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writable_delta: Option<DiskDeltaRef>,
    pub vm_state: BlobRef,
    pub memory: BlobRef,
    /// Optional seekable chunk index for cross-node lazy UFFD restore via HTTP
    /// Range-GET without downloading the monolithic base memory image up front.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_chunk_index: Option<MemoryChunkIndex>,
    /// Ordered sparse memory deltas layered on top of `memory`.
    ///
    /// Empty means `memory` is a complete Firecracker memory image. When
    /// present, the first image remains the full base and each layer contains
    /// only dirty ranges. This is deliberately optional so manifests written
    /// before incremental snapshots remain readable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory_layers: Vec<MemoryLayerRef>,
    /// Optional checkpoint-level working-set prefetch profile (ordered hot
    /// memory/rootfs chunk indices and packed contiguous CAS blobs) recorded
    /// during Golden Snapshot publication (Issue #92).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_set: Option<CheckpointWorkingSet>,
    /// Optional runtime compatibility fingerprint (hypervisor/ABI/CPU template/
    /// kernel digest/guest protocol) for safe cross-release scheduling (ADR-012).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_compat: Option<RuntimeCompatFingerprint>,
    pub created_at_unix_ms: u64,
}

impl CheckpointManifest {
    /// Returns the effective guest-memory [`WorkingSetProfile`] for this
    /// checkpoint, checking [`Self::working_set`] first and falling back to
    /// [`MemoryChunkIndex::working_set`].
    #[must_use]
    pub fn effective_memory_working_set(&self) -> Option<&WorkingSetProfile> {
        self.working_set
            .as_ref()
            .and_then(|ws| ws.memory.as_ref())
            .filter(|ws| !ws.is_empty())
            .or_else(|| {
                self.memory_chunk_index
                    .as_ref()
                    .and_then(|idx| idx.working_set.as_ref())
                    .filter(|ws| !ws.is_empty())
            })
    }

    /// Returns the checkpoint-level rootfs [`WorkingSetProfile`] override, if present.
    #[must_use]
    pub fn effective_rootfs_working_set(&self) -> Option<&WorkingSetProfile> {
        self.working_set
            .as_ref()
            .and_then(|ws| ws.rootfs.as_ref())
            .filter(|ws| !ws.is_empty())
    }
}

/// Returns `(dirty_bytes, logical_bytes)` for a checkpoint's writable disk.
///
/// When `manifest.writable_delta` is present, `dirty_bytes` is the sum of
/// changed extent lengths and `logical_bytes` is `delta.logical_bytes`.
/// Otherwise, the full `writable_layer` was stored, returning
/// `(manifest.writable_layer.bytes, manifest.writable_layer.bytes)`.
#[must_use]
pub fn disk_delta_stats(manifest: &CheckpointManifest) -> (u64, u64) {
    if let Some(delta) = &manifest.writable_delta {
        let dirty_bytes = delta
            .extents
            .iter()
            .fold(0_u64, |acc, extent| acc.saturating_add(extent.length_bytes));
        (dirty_bytes, delta.logical_bytes)
    } else {
        (manifest.writable_layer.bytes, manifest.writable_layer.bytes)
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// One immutable dirty-memory layer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MemoryLayerRef {
    /// Logical guest-memory length represented by this layer.
    pub logical_bytes: u64,
    /// Non-hole ranges in ascending guest-memory order.
    pub chunks: Vec<MemoryChunkRef>,
    /// Optional single packed CAS blob containing all dirty extents for this layer.
    /// When present, each `chunk` reads `chunk.blob.bytes` bytes starting at
    /// `chunk.blob_offset_bytes` inside `packed_blob`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packed_blob: Option<BlobRef>,
    /// Whether this layer belongs to a shared ancestor/snapshot prefix (set
    /// automatically on cross-sandbox forks or explicitly via
    /// [`LayerStore::pin_checkpoint_memory_layers`] /
    /// [`LayerStore::compact_memory_layer_range`]).
    ///
    /// Automatic compaction preserves `shared` prefix layers unless their
    /// shadowed dead-page ratio reaches the ADR-019 escape threshold (`>= 75%`)
    /// or the shared prefix itself fills `max_memory_layers` (in which case the
    /// shared prefix is deterministically compacted into one shared CAS blob).
    #[serde(default, skip_serializing_if = "is_false")]
    pub shared: bool,
}

/// One content-addressed range in a dirty-memory layer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MemoryChunkRef {
    pub offset_bytes: u64,
    pub blob: BlobRef,
    /// Byte offset inside the layer's `packed_blob` when packed, or `0` for standalone blobs.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub blob_offset_bytes: u64,
}

/// Classification of a slice read from [`MemorySnapshotView`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryReadKind {
    /// Every byte in the requested slice is zero (can be satisfied via `UFFDIO_ZEROPAGE`).
    Zero,
    /// Slice contains at least one non-zero byte.
    Data,
}

/// Lock-free telemetry counters for a lazy remote [`MemorySnapshotView`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LazyMemoryStatsSnapshot {
    pub remote_range_fetches: u64,
    pub remote_bytes_fetched: u64,
    pub cache_hits: u64,
    pub zero_chunk_hits: u64,
    pub prefetch_chunks_loaded: u64,
    pub demand_range_fetches: u64,
    pub working_set_chunks_loaded: u64,
    pub working_set_blob_fetches: u64,
}

#[derive(Clone, Debug)]
struct SnapshotFile {
    #[cfg(unix)]
    file: Arc<File>,
    #[cfg(not(unix))]
    path: PathBuf,
}

impl SnapshotFile {
    fn open(path: &Path) -> Result<Self, StorageError> {
        #[cfg(unix)]
        {
            let file = File::open(path).map_err(StorageError::Io)?;
            Ok(Self {
                file: Arc::new(file),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = File::open(path).map_err(StorageError::Io)?;
            Ok(Self {
                path: path.to_owned(),
            })
        }
    }

    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<(), StorageError> {
        if buf.is_empty() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            self.file
                .read_exact_at(buf, offset)
                .map_err(StorageError::Io)
        }
        #[cfg(not(unix))]
        {
            let mut file = File::open(&self.path).map_err(StorageError::Io)?;
            file.seek(SeekFrom::Start(offset))
                .map_err(StorageError::Io)?;
            file.read_exact(buf).map_err(StorageError::Io)
        }
    }
}

struct ClaimGuard<'a> {
    states: &'a [AtomicU8],
    in_flight_lock: &'a Mutex<()>,
    in_flight_cv: &'a Condvar,
    claimed: &'a [usize],
    committed_count: usize,
}

impl Drop for ClaimGuard<'_> {
    fn drop(&mut self) {
        if self.committed_count < self.claimed.len() {
            for &idx in &self.claimed[self.committed_count..] {
                self.states[idx].store(CHUNK_UNFETCHED, Ordering::Release);
            }
            let _guard = self
                .in_flight_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.in_flight_cv.notify_all();
        }
    }
}

struct PrefetchWorkerGuard {
    mem: Arc<LazyChunkedMemory>,
}

impl Drop for PrefetchWorkerGuard {
    fn drop(&mut self) {
        if self
            .mem
            .active_prefetch_workers
            .fetch_sub(1, Ordering::AcqRel)
            == 1
        {
            let _guard = self
                .mem
                .prefetch_done_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.mem.prefetch_done_cv.notify_all();
        }
    }
}

struct LazyChunkedMemory {
    logical_bytes: u64,
    chunk_bytes: u32,
    chunked_blob_digest: Digest,
    chunks: Box<[SeekableMemoryChunk]>,
    chunk_states: Box<[AtomicU8]>,
    in_flight_lock: Mutex<()>,
    in_flight_cv: Condvar,
    prefetch_done_lock: Mutex<()>,
    prefetch_done_cv: Condvar,
    active_prefetch_workers: AtomicUsize,
    has_working_set: AtomicBool,
    started_working_sets: Mutex<BTreeSet<String>>,
    cancel_prefetch: AtomicBool,
    remote: Arc<dyn ArtifactBackend>,
    prefetch_chunks: usize,
    cache_path: PathBuf,
    #[cfg(unix)]
    cache_file: File,
    remote_range_fetches: AtomicU64,
    remote_bytes_fetched: AtomicU64,
    cache_hits: AtomicU64,
    zero_chunk_hits: AtomicU64,
    prefetch_chunks_loaded: AtomicU64,
    demand_range_fetches: AtomicU64,
    working_set_chunks_loaded: AtomicU64,
    working_set_blob_fetches: AtomicU64,
}

impl fmt::Debug for LazyChunkedMemory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LazyChunkedMemory")
            .field("logical_bytes", &self.logical_bytes)
            .field("chunk_bytes", &self.chunk_bytes)
            .field("chunked_blob_digest", &self.chunked_blob_digest)
            .field("chunk_count", &self.chunks.len())
            .field("prefetch_chunks", &self.prefetch_chunks)
            .field("cache_path", &self.cache_path)
            .finish_non_exhaustive()
    }
}

impl Drop for LazyChunkedMemory {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.cache_path);
    }
}

impl LazyChunkedMemory {
    fn new(
        lazy_cache_dir: &Path,
        logical_bytes: u64,
        chunk_index: &MemoryChunkIndex,
        remote: Arc<dyn ArtifactBackend>,
        prefetch_chunks: usize,
    ) -> Result<Self, StorageError> {
        fs::create_dir_all(lazy_cache_dir).map_err(StorageError::Io)?;
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let cache_path = lazy_cache_dir.join(format!(
            "{}-{}-{counter}.raw",
            chunk_index.chunked_blob.digest,
            std::process::id()
        ));
        let cache_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&cache_path)
            .map_err(StorageError::Io)?;
        if let Err(error) = cache_file.set_len(logical_bytes) {
            drop(cache_file);
            let _ = fs::remove_file(&cache_path);
            return Err(StorageError::Io(error));
        }
        let chunk_states = (0..chunk_index.chunks.len())
            .map(|_| AtomicU8::new(CHUNK_UNFETCHED))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Ok(Self {
            logical_bytes,
            chunk_bytes: chunk_index.chunk_bytes,
            chunked_blob_digest: chunk_index.chunked_blob.digest.clone(),
            chunks: chunk_index.chunks.clone().into_boxed_slice(),
            chunk_states,
            in_flight_lock: Mutex::new(()),
            in_flight_cv: Condvar::new(),
            prefetch_done_lock: Mutex::new(()),
            prefetch_done_cv: Condvar::new(),
            active_prefetch_workers: AtomicUsize::new(0),
            has_working_set: AtomicBool::new(false),
            started_working_sets: Mutex::new(BTreeSet::new()),
            cancel_prefetch: AtomicBool::new(false),
            remote,
            prefetch_chunks,
            cache_path,
            #[cfg(unix)]
            cache_file,
            remote_range_fetches: AtomicU64::new(0),
            remote_bytes_fetched: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            zero_chunk_hits: AtomicU64::new(0),
            prefetch_chunks_loaded: AtomicU64::new(0),
            demand_range_fetches: AtomicU64::new(0),
            working_set_chunks_loaded: AtomicU64::new(0),
            working_set_blob_fetches: AtomicU64::new(0),
        })
    }

    fn cancel_background_prefetch(&self) {
        self.cancel_prefetch.store(true, Ordering::Release);
    }

    fn is_prefetch_active(&self) -> bool {
        self.active_prefetch_workers.load(Ordering::Acquire) > 0
    }

    fn wait_for_prefetch_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .prefetch_done_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while self.active_prefetch_workers.load(Ordering::Acquire) > 0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next_guard, _) = self
                .prefetch_done_cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
        }
        true
    }

    fn is_chunk_ready(&self, chunk_idx: usize) -> bool {
        let Some(chunk) = self.chunks.get(chunk_idx) else {
            return true;
        };
        chunk.blob_len == 0 || self.chunk_states[chunk_idx].load(Ordering::Acquire) == CHUNK_READY
    }

    fn is_range_cached(&self, offset: u64, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        let Ok(len_u64) = u64::try_from(len) else {
            return false;
        };
        let Some(end) = offset.checked_add(len_u64) else {
            return false;
        };
        if end > self.logical_bytes {
            return false;
        }
        let chunk_size = u64::from(self.chunk_bytes);
        let Ok(first_chunk) = usize::try_from(offset / chunk_size) else {
            return false;
        };
        let Ok(last_chunk) = usize::try_from((end - 1) / chunk_size) else {
            return false;
        };
        (first_chunk..=last_chunk).all(|idx| self.is_chunk_ready(idx))
    }

    fn try_read_cached_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<bool, StorageError> {
        if !self.is_range_cached(offset, buf.len()) {
            return Ok(false);
        }
        if buf.is_empty() {
            return Ok(true);
        }
        let chunk_size = u64::from(self.chunk_bytes);
        let len = u64::try_from(buf.len())
            .map_err(|_| StorageError::Backend("lazy memory read length overflow".into()))?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| StorageError::Backend("lazy memory read offset overflow".into()))?;
        let mut cursor = offset;
        let mut buf_pos = 0_usize;
        while cursor < end {
            let chunk_idx = usize::try_from(cursor / chunk_size)
                .map_err(|_| StorageError::Backend("lazy memory chunk index overflow".into()))?;
            let chunk = self.chunks.get(chunk_idx).ok_or_else(|| {
                StorageError::Backend(format!("lazy memory chunk {chunk_idx} out of bounds"))
            })?;
            let chunk_raw_start = (chunk_idx as u64) * chunk_size;
            let in_chunk_offset = usize::try_from(cursor - chunk_raw_start)
                .map_err(|_| StorageError::Backend("lazy memory chunk offset overflow".into()))?;
            let chunk_raw_len = usize::try_from(chunk.raw_len)
                .map_err(|_| StorageError::Backend("lazy memory chunk length overflow".into()))?;
            let take = chunk_raw_len
                .saturating_sub(in_chunk_offset)
                .min(buf.len() - buf_pos);
            let dst = &mut buf[buf_pos..buf_pos + take];
            if chunk.blob_len == 0 {
                dst.fill(0);
                self.zero_chunk_hits.fetch_add(1, Ordering::Relaxed);
            } else {
                if self.chunk_states[chunk_idx].load(Ordering::Acquire) != CHUNK_READY {
                    return Ok(false);
                }
                self.read_cache_at(cursor, dst)?;
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
            }
            cursor += take as u64;
            buf_pos += take;
        }
        Ok(true)
    }

    fn notify_chunk_ready(&self) {
        let _guard = self
            .in_flight_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.in_flight_cv.notify_all();
    }

    /// Streams a recorded [`WorkingSetProfile`] into the local sparse chunk
    /// cache in exact recorded first-access order.
    ///
    /// When [`WorkingSetProfile::packed_blob`] is present, downloads the
    /// contiguous packed working-set CAS blob sequentially (single GET for
    /// `<= 8 MiB`, or chunk-aligned sequential segments), verifying SHA-256
    /// fail-closed before committing each chunk. Foreground demand faults are
    /// NEVER blocked waiting on unrelated chunks in the background stream.
    fn spawn_working_set_prefetch(
        self: &Arc<Self>,
        profile: &WorkingSetProfile,
        budget_bytes: u64,
    ) {
        if budget_bytes == 0 || profile.is_empty() || self.cancel_prefetch.load(Ordering::Acquire) {
            return;
        }
        if profile.chunk_bytes != self.chunk_bytes {
            self.spawn_eager_prefetch(budget_bytes);
            return;
        }
        let dedup_key = profile.packed_blob.as_ref().map_or_else(
            || format!("indices:{}", profile.hot_chunk_indices.len()),
            |packed| format!("packed:{}", packed.blob.digest),
        );
        {
            let mut started = self
                .started_working_sets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !started.insert(dedup_key) {
                return;
            }
        }
        self.has_working_set.store(true, Ordering::Release);
        self.active_prefetch_workers.fetch_add(1, Ordering::AcqRel);
        let worker_guard = PrefetchWorkerGuard {
            mem: Arc::clone(self),
        };
        let profile = profile.clone();
        if thread::Builder::new()
            .name("mabox-ws-pre".to_owned())
            .spawn(move || {
                let guard = worker_guard;
                let mem = &guard.mem;
                let mut need_index_fallback = true;
                if let Some(packed) = &profile.packed_blob
                    && mem.stream_packed_working_set(packed, budget_bytes)
                {
                    need_index_fallback = false;
                }
                if need_index_fallback && !mem.cancel_prefetch.load(Ordering::Acquire) {
                    mem.prefetch_ordered_chunk_indices(&profile.hot_chunk_indices, budget_bytes);
                }
            })
            .is_err()
        {
            // Spawn failed; closure was dropped by spawn() on Err so PrefetchWorkerGuard::drop ran.
        }
    }

    fn decode_working_set_segment(
        &self,
        packed: &WorkingSetPackedBlob,
        segment: &working_set::WorkingSetStreamSegment,
        wire_bytes: &[u8],
    ) -> Result<Vec<(usize, Vec<u8>)>, StorageError> {
        let wire_len = u64::try_from(wire_bytes.len())
            .map_err(|_| StorageError::Backend("working set range length overflow".into()))?;
        if wire_len != segment.blob_len {
            return Err(StorageError::Backend(format!(
                "working set range fetch returned {wire_len} bytes, expected {}",
                segment.blob_len
            )));
        }
        if segment.covers_full_blob {
            let actual_blob_digest = Digest::from_bytes(wire_bytes);
            if actual_blob_digest != packed.blob.digest {
                return Err(StorageError::CorruptBlob {
                    expected: packed.blob.digest.clone(),
                    actual: actual_blob_digest,
                });
            }
        }
        let mut decompressor: Option<zstd::bulk::Decompressor<'static>> = None;
        let mut decoded = Vec::with_capacity(segment.entry_indices.len());
        for &entry_idx in &segment.entry_indices {
            let entry = &packed.entries[entry_idx];
            let ci = usize::try_from(entry.chunk_index)
                .map_err(|_| StorageError::Backend("working set chunk index overflow".into()))?;
            if ci >= self.chunks.len() {
                return Err(StorageError::Backend(format!(
                    "working set chunk index {ci} out of bounds"
                )));
            }
            if let Some(expected_sha) = &self.chunks[ci].raw_sha256
                && *expected_sha != entry.raw_sha256
            {
                return Err(StorageError::CorruptBlob {
                    expected: expected_sha.clone(),
                    actual: entry.raw_sha256.clone(),
                });
            }
            let rel_start =
                usize::try_from(entry.blob_offset - segment.blob_offset).map_err(|_| {
                    StorageError::Backend("working set relative offset overflow".into())
                })?;
            let blob_len = usize::try_from(entry.blob_len)
                .map_err(|_| StorageError::Backend("working set blob length overflow".into()))?;
            let slice = wire_bytes
                .get(rel_start..rel_start + blob_len)
                .ok_or_else(|| {
                    StorageError::Backend(format!(
                        "working set segment missing slice for chunk {ci}"
                    ))
                })?;
            let raw =
                working_set::decode_and_verify_working_set_entry(entry, slice, &mut decompressor)?;
            decoded.push((ci, raw));
        }
        Ok(decoded)
    }

    fn stream_packed_working_set(&self, packed: &WorkingSetPackedBlob, budget_bytes: u64) -> bool {
        let segments = working_set::plan_working_set_stream_segments(packed, budget_bytes);
        if segments.is_empty() {
            return false;
        }
        let chunk_size = u64::from(self.chunk_bytes);
        for segment in segments {
            if self.cancel_prefetch.load(Ordering::Acquire) {
                return true;
            }
            // Skip segment if every chunk inside it is already cached locally.
            let any_unfetched = segment.entry_indices.iter().any(|&entry_idx| {
                let Some(entry) = packed.entries.get(entry_idx) else {
                    return false;
                };
                let Ok(ci) = usize::try_from(entry.chunk_index) else {
                    return false;
                };
                ci < self.chunks.len()
                    && self.chunks[ci].blob_len > 0
                    && self.chunk_states[ci].load(Ordering::Acquire) == CHUNK_UNFETCHED
            });
            if !any_unfetched {
                continue;
            }
            let mut decoded_batch: Vec<(usize, Vec<u8>)> =
                Vec::with_capacity(segment.entry_indices.len());
            let fetch_res = self.remote.fetch_blob_range_verified(
                &packed.blob.digest,
                segment.blob_offset,
                segment.blob_len,
                &mut |wire_bytes| {
                    decoded_batch =
                        self.decode_working_set_segment(packed, &segment, wire_bytes)?;
                    Ok(())
                },
            );
            if fetch_res.is_err() {
                return false;
            }
            self.remote_range_fetches.fetch_add(1, Ordering::Relaxed);
            self.working_set_blob_fetches
                .fetch_add(1, Ordering::Relaxed);
            self.remote_bytes_fetched
                .fetch_add(segment.blob_len, Ordering::Relaxed);

            // Commit each verified chunk in exact recorded first-access order
            // without holding CHUNK_IN_FLIGHT across network I/O so foreground
            // demand faults strictly preempt background streaming.
            for (ci, raw) in decoded_batch {
                if self.cancel_prefetch.load(Ordering::Acquire) {
                    return true;
                }
                if self.chunk_states[ci]
                    .compare_exchange(
                        CHUNK_UNFETCHED,
                        CHUNK_IN_FLIGHT,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    continue;
                }
                let claimed_one = [ci];
                let mut claim_guard = ClaimGuard {
                    states: &self.chunk_states,
                    in_flight_lock: &self.in_flight_lock,
                    in_flight_cv: &self.in_flight_cv,
                    claimed: &claimed_one,
                    committed_count: 0,
                };
                let chunk_raw_offset = (ci as u64) * chunk_size;
                if self.write_cache_at(chunk_raw_offset, &raw).is_ok() {
                    self.chunk_states[ci].store(CHUNK_READY, Ordering::Release);
                    claim_guard.committed_count = 1;
                    self.notify_chunk_ready();
                    self.prefetch_chunks_loaded.fetch_add(1, Ordering::Relaxed);
                    self.working_set_chunks_loaded
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        true
    }

    fn prefetch_ordered_chunk_indices(&self, hot_chunk_indices: &[u32], budget_bytes: u64) {
        let mut total_bytes = 0_u64;
        let mut cursor = 0_usize;
        while cursor < hot_chunk_indices.len() && !self.cancel_prefetch.load(Ordering::Acquire) {
            let mut claimed = Vec::new();
            let mut batch_offset = 0_u64;
            let mut prev_end = 0_u64;

            while cursor < hot_chunk_indices.len() {
                let Ok(idx) = usize::try_from(hot_chunk_indices[cursor]) else {
                    cursor += 1;
                    continue;
                };
                cursor += 1;
                let Some(chunk) = self.chunks.get(idx) else {
                    continue;
                };
                if chunk.blob_len == 0 {
                    continue;
                }
                let len = u64::from(chunk.blob_len);
                if total_bytes > 0 && total_bytes.saturating_add(len) > budget_bytes {
                    cursor = hot_chunk_indices.len();
                    break;
                }
                if !claimed.is_empty()
                    && (chunk.blob_offset != prev_end
                        || (prev_end - batch_offset).saturating_add(len)
                            > EAGER_PREFETCH_STRIPE_BYTES)
                {
                    cursor -= 1;
                    break;
                }
                if self.chunk_states[idx]
                    .compare_exchange(
                        CHUNK_UNFETCHED,
                        CHUNK_IN_FLIGHT,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    if !claimed.is_empty() {
                        break;
                    }
                    continue;
                }
                if claimed.is_empty() {
                    batch_offset = chunk.blob_offset;
                }
                prev_end = chunk.blob_offset + len;
                total_bytes = total_bytes.saturating_add(len);
                claimed.push(idx);
            }

            if !claimed.is_empty() {
                let batch_len = prev_end - batch_offset;
                let count = claimed.len() as u64;
                if self
                    .fetch_and_commit_background_batch(&claimed, batch_offset, batch_len)
                    .is_ok()
                {
                    self.working_set_chunks_loaded
                        .fetch_add(count, Ordering::Relaxed);
                }
            }
        }
    }

    fn spawn_eager_prefetch(self: &Arc<Self>, budget_bytes: u64) {
        if budget_bytes == 0 || self.cancel_prefetch.load(Ordering::Acquire) {
            return;
        }
        // Partition non-zero chunks (up to `budget_bytes` compressed wire bytes)
        // into contiguous ~2 MiB stripes so parallel workers stream hot RAM
        // from GCS/S3 while Firecracker restores and boots.
        let mut stripes: Vec<Vec<usize>> = Vec::new();
        let mut current: Vec<usize> = Vec::new();
        let mut current_bytes = 0_u64;
        let mut total_bytes = 0_u64;
        let mut prev_end: Option<u64> = None;

        for (idx, chunk) in self.chunks.iter().enumerate() {
            if chunk.blob_len == 0 {
                continue;
            }
            let len = u64::from(chunk.blob_len);
            if total_bytes.saturating_add(len) > budget_bytes {
                break;
            }
            let contiguous = prev_end.is_some_and(|end| chunk.blob_offset == end);
            if !current.is_empty()
                && (!contiguous || current_bytes.saturating_add(len) > EAGER_PREFETCH_STRIPE_BYTES)
            {
                stripes.push(std::mem::take(&mut current));
                current_bytes = 0;
            }
            current.push(idx);
            current_bytes = current_bytes.saturating_add(len);
            total_bytes = total_bytes.saturating_add(len);
            prev_end = Some(chunk.blob_offset + len);
        }
        if !current.is_empty() {
            stripes.push(current);
        }
        if stripes.is_empty() {
            return;
        }

        let worker_count = stripes.len().min(EAGER_PREFETCH_WORKERS);
        let stripes = Arc::new(stripes);
        let next_stripe = Arc::new(AtomicUsize::new(0));
        for worker_id in 0..worker_count {
            self.active_prefetch_workers.fetch_add(1, Ordering::AcqRel);
            let worker_guard = PrefetchWorkerGuard {
                mem: Arc::clone(self),
            };
            let stripes = Arc::clone(&stripes);
            let next_stripe = Arc::clone(&next_stripe);
            let _ = thread::Builder::new()
                .name(format!("mabox-lazy-pre-{worker_id}"))
                .spawn(move || {
                    let guard = worker_guard;
                    let mem = &guard.mem;
                    while !mem.cancel_prefetch.load(Ordering::Acquire) {
                        let stripe_idx = next_stripe.fetch_add(1, Ordering::AcqRel);
                        let Some(stripe) = stripes.get(stripe_idx) else {
                            break;
                        };
                        mem.prefetch_stripe(stripe);
                    }
                });
        }
    }

    fn prefetch_stripe(&self, stripe: &[usize]) {
        // Claim contiguous unfetched runs within the stripe so any chunk already
        // fetched or claimed by a foreground UFFD fault is cleanly skipped with
        // zero duplicate remote Range-GETs.
        let mut cursor = 0_usize;
        while cursor < stripe.len() && !self.cancel_prefetch.load(Ordering::Acquire) {
            let mut claimed = Vec::new();
            let mut batch_offset = 0_u64;
            let mut prev_end = 0_u64;

            while cursor < stripe.len() {
                let idx = stripe[cursor];
                cursor += 1;
                let chunk = &self.chunks[idx];
                if chunk.blob_len == 0 {
                    continue;
                }
                if !claimed.is_empty() && chunk.blob_offset != prev_end {
                    cursor -= 1;
                    break;
                }
                if self.chunk_states[idx]
                    .compare_exchange(
                        CHUNK_UNFETCHED,
                        CHUNK_IN_FLIGHT,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    if !claimed.is_empty() {
                        break;
                    }
                    continue;
                }
                if claimed.is_empty() {
                    batch_offset = chunk.blob_offset;
                }
                prev_end = chunk.blob_offset + u64::from(chunk.blob_len);
                claimed.push(idx);
            }

            if !claimed.is_empty() {
                let batch_len = prev_end - batch_offset;
                let _ = self.fetch_and_commit_background_batch(&claimed, batch_offset, batch_len);
            }
        }
    }

    fn fetch_and_commit_background_batch(
        &self,
        claimed: &[usize],
        batch_offset: u64,
        batch_len: u64,
    ) -> Result<(), StorageError> {
        let mut guard = ClaimGuard {
            states: &self.chunk_states,
            in_flight_lock: &self.in_flight_lock,
            in_flight_cv: &self.in_flight_cv,
            claimed,
            committed_count: 0,
        };
        let mut decoded_chunks: Vec<(usize, Vec<u8>)> = Vec::with_capacity(claimed.len());
        let _wire_bytes = self.remote.fetch_blob_range_verified(
            &self.chunked_blob_digest,
            batch_offset,
            batch_len,
            &mut |wire_bytes| {
                decoded_chunks = decode_and_verify_batch_chunks(
                    &self.chunks,
                    claimed,
                    batch_offset,
                    batch_len,
                    wire_bytes,
                )?;
                Ok(())
            },
        )?;
        self.remote_range_fetches.fetch_add(1, Ordering::Relaxed);
        self.remote_bytes_fetched
            .fetch_add(batch_len, Ordering::Relaxed);

        let chunk_size = u64::from(self.chunk_bytes);
        for (idx, raw) in decoded_chunks {
            let chunk_raw_offset = (idx as u64) * chunk_size;
            self.write_cache_at(chunk_raw_offset, &raw)?;
            self.chunk_states[idx].store(CHUNK_READY, Ordering::Release);
            guard.committed_count += 1;
            self.notify_chunk_ready();
        }

        self.prefetch_chunks_loaded
            .fetch_add(claimed.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn matches(&self, logical_bytes: u64, chunk_index: &MemoryChunkIndex) -> bool {
        self.logical_bytes == logical_bytes
            && self.chunk_bytes == chunk_index.chunk_bytes
            && self.chunked_blob_digest == chunk_index.chunked_blob.digest
            && self.chunks.as_ref() == chunk_index.chunks.as_slice()
    }

    fn stats(&self) -> LazyMemoryStatsSnapshot {
        LazyMemoryStatsSnapshot {
            remote_range_fetches: self.remote_range_fetches.load(Ordering::Relaxed),
            remote_bytes_fetched: self.remote_bytes_fetched.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            zero_chunk_hits: self.zero_chunk_hits.load(Ordering::Relaxed),
            prefetch_chunks_loaded: self.prefetch_chunks_loaded.load(Ordering::Relaxed),
            demand_range_fetches: self.demand_range_fetches.load(Ordering::Relaxed),
            working_set_chunks_loaded: self.working_set_chunks_loaded.load(Ordering::Relaxed),
            working_set_blob_fetches: self.working_set_blob_fetches.load(Ordering::Relaxed),
        }
    }

    fn read_cache_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        if buf.is_empty() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            self.cache_file
                .read_exact_at(buf, offset)
                .map_err(StorageError::Io)
        }
        #[cfg(not(unix))]
        {
            let mut file = File::open(&self.cache_path).map_err(StorageError::Io)?;
            file.seek(SeekFrom::Start(offset))
                .map_err(StorageError::Io)?;
            file.read_exact(buf).map_err(StorageError::Io)
        }
    }

    fn write_cache_at(&self, offset: u64, bytes: &[u8]) -> Result<(), StorageError> {
        if bytes.is_empty() {
            return Ok(());
        }
        #[cfg(unix)]
        {
            self.cache_file
                .write_all_at(bytes, offset)
                .map_err(StorageError::Io)
        }
        #[cfg(not(unix))]
        {
            let mut file = OpenOptions::new()
                .write(true)
                .open(&self.cache_path)
                .map_err(StorageError::Io)?;
            file.seek(SeekFrom::Start(offset))
                .map_err(StorageError::Io)?;
            file.write_all(bytes).map_err(StorageError::Io)
        }
    }

    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<(), StorageError> {
        if buf.is_empty() {
            return Ok(());
        }
        let chunk_size = u64::from(self.chunk_bytes);
        let len = u64::try_from(buf.len())
            .map_err(|_| StorageError::Backend("lazy memory read length overflow".into()))?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| StorageError::Backend("lazy memory read offset overflow".into()))?;
        if end > self.logical_bytes {
            return Err(StorageError::Backend(format!(
                "lazy memory read [{offset}..{end}) exceeds logical length {}",
                self.logical_bytes
            )));
        }

        let mut cursor = offset;
        let mut buf_pos = 0_usize;
        while cursor < end {
            let chunk_idx = usize::try_from(cursor / chunk_size)
                .map_err(|_| StorageError::Backend("lazy memory chunk index overflow".into()))?;
            let chunk = self.chunks.get(chunk_idx).ok_or_else(|| {
                StorageError::Backend(format!("lazy memory chunk {chunk_idx} out of bounds"))
            })?;
            let chunk_raw_start = (chunk_idx as u64) * chunk_size;
            let in_chunk_offset = usize::try_from(cursor - chunk_raw_start)
                .map_err(|_| StorageError::Backend("lazy memory chunk offset overflow".into()))?;
            let chunk_raw_len = usize::try_from(chunk.raw_len)
                .map_err(|_| StorageError::Backend("lazy memory chunk length overflow".into()))?;
            let chunk_avail = chunk_raw_len.saturating_sub(in_chunk_offset);
            let take = chunk_avail.min(buf.len() - buf_pos);
            let dst = &mut buf[buf_pos..buf_pos + take];

            if chunk.blob_len == 0 {
                dst.fill(0);
                self.zero_chunk_hits.fetch_add(1, Ordering::Relaxed);
            } else {
                self.read_non_zero_chunk(chunk_idx, cursor, in_chunk_offset, dst)?;
            }

            cursor += take as u64;
            buf_pos += take;
        }
        Ok(())
    }

    fn read_non_zero_chunk(
        &self,
        chunk_idx: usize,
        logical_offset: u64,
        in_chunk_offset: usize,
        dst: &mut [u8],
    ) -> Result<(), StorageError> {
        loop {
            let state = self.chunk_states[chunk_idx].load(Ordering::Acquire);
            if state == CHUNK_READY {
                self.read_cache_at(logical_offset, dst)?;
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            if state == CHUNK_IN_FLIGHT {
                let guard = self
                    .in_flight_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if self.chunk_states[chunk_idx].load(Ordering::Acquire) == CHUNK_IN_FLIGHT {
                    let _ = self
                        .in_flight_cv
                        .wait_timeout(guard, Duration::from_millis(50));
                }
                continue;
            }
            if self.chunk_states[chunk_idx]
                .compare_exchange(
                    CHUNK_UNFETCHED,
                    CHUNK_IN_FLIGHT,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                continue;
            }

            let primary = &self.chunks[chunk_idx];
            // When a directed working-set profile is active, avoid blind
            // sequential look-ahead across cold neighboring chunks while the
            // contiguous working-set stream is still warming the cache.
            let lookahead_chunks = if self.has_working_set.load(Ordering::Acquire) {
                if self.is_prefetch_active() {
                    0
                } else {
                    self.prefetch_chunks.min(2)
                }
            } else {
                self.prefetch_chunks
            };
            let mut claimed = Vec::with_capacity(1 + lookahead_chunks);
            claimed.push(chunk_idx);
            let mut prev_end = primary.blob_offset + u64::from(primary.blob_len);
            for offset_idx in 1..=lookahead_chunks {
                let next_idx = chunk_idx + offset_idx;
                let Some(next_chunk) = self.chunks.get(next_idx) else {
                    break;
                };
                if next_chunk.blob_len == 0 {
                    // Zero chunks occupy 0 wire bytes in `chunked_blob`; skip
                    // them so nearby non-zero chunks within the look-ahead
                    // window remain coalesced into one remote Range-GET.
                    continue;
                }
                if next_chunk.blob_offset != prev_end {
                    break;
                }
                let next_len = u64::from(next_chunk.blob_len);
                if (prev_end - primary.blob_offset).saturating_add(next_len)
                    > MAX_COALESCED_WIRE_BYTES
                {
                    break;
                }
                if self.chunk_states[next_idx]
                    .compare_exchange(
                        CHUNK_UNFETCHED,
                        CHUNK_IN_FLIGHT,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    break;
                }
                claimed.push(next_idx);
                prev_end += next_len;
            }

            let batch_offset = primary.blob_offset;
            let batch_len = prev_end - batch_offset;
            return self.fetch_and_commit_batch(
                &claimed,
                batch_offset,
                batch_len,
                chunk_idx,
                in_chunk_offset,
                dst,
            );
        }
    }

    fn fetch_and_commit_batch(
        &self,
        claimed: &[usize],
        batch_offset: u64,
        batch_len: u64,
        target_chunk_idx: usize,
        in_chunk_offset: usize,
        dst: &mut [u8],
    ) -> Result<(), StorageError> {
        let mut guard = ClaimGuard {
            states: &self.chunk_states,
            in_flight_lock: &self.in_flight_lock,
            in_flight_cv: &self.in_flight_cv,
            claimed,
            committed_count: 0,
        };
        let mut decoded_chunks: Vec<(usize, Vec<u8>)> = Vec::with_capacity(claimed.len());
        let _wire_bytes = self.remote.fetch_blob_range_verified(
            &self.chunked_blob_digest,
            batch_offset,
            batch_len,
            &mut |wire_bytes| {
                decoded_chunks = decode_and_verify_batch_chunks(
                    &self.chunks,
                    claimed,
                    batch_offset,
                    batch_len,
                    wire_bytes,
                )?;
                Ok(())
            },
        )?;
        self.remote_range_fetches.fetch_add(1, Ordering::Relaxed);
        self.demand_range_fetches.fetch_add(1, Ordering::Relaxed);
        self.remote_bytes_fetched
            .fetch_add(batch_len, Ordering::Relaxed);

        let chunk_size = u64::from(self.chunk_bytes);
        for (idx, raw) in decoded_chunks {
            let chunk_raw_offset = (idx as u64) * chunk_size;
            self.write_cache_at(chunk_raw_offset, &raw)?;
            self.chunk_states[idx].store(CHUNK_READY, Ordering::Release);
            guard.committed_count += 1;
            self.notify_chunk_ready();

            if idx == target_chunk_idx {
                dst.copy_from_slice(&raw[in_chunk_offset..in_chunk_offset + dst.len()]);
            }
        }

        if claimed.len() > 1 {
            self.prefetch_chunks_loaded
                .fetch_add((claimed.len() - 1) as u64, Ordering::Relaxed);
        }
        Ok(())
    }
}

fn decode_and_verify_batch_chunks(
    chunks: &[SeekableMemoryChunk],
    claimed: &[usize],
    batch_offset: u64,
    batch_len: u64,
    wire_bytes: &[u8],
) -> Result<Vec<(usize, Vec<u8>)>, StorageError> {
    let wire_len = u64::try_from(wire_bytes.len())
        .map_err(|_| StorageError::Backend("remote range response length overflow".into()))?;
    if wire_len != batch_len {
        return Err(StorageError::Backend(format!(
            "remote range fetch returned {wire_len} bytes, expected {batch_len}"
        )));
    }
    let mut decompressor: Option<zstd::bulk::Decompressor<'static>> = None;
    let mut decoded = Vec::with_capacity(claimed.len());
    for &idx in claimed {
        let chunk = &chunks[idx];
        let rel_start = usize::try_from(chunk.blob_offset - batch_offset)
            .map_err(|_| StorageError::Backend("chunk relative offset overflow".into()))?;
        let blob_len = usize::try_from(chunk.blob_len)
            .map_err(|_| StorageError::Backend("chunk blob length overflow".into()))?;
        let slice = wire_bytes
            .get(rel_start..rel_start + blob_len)
            .ok_or_else(|| {
                StorageError::Backend(format!(
                    "coalesced range buffer missing slice for chunk {idx}"
                ))
            })?;
        let raw = decode_and_verify_seekable_chunk(chunk, idx, slice, &mut decompressor)?;
        decoded.push((idx, raw.into_owned()));
    }
    Ok(decoded)
}

fn decode_and_verify_seekable_chunk<'a>(
    chunk: &SeekableMemoryChunk,
    chunk_idx: usize,
    wire_slice: &'a [u8],
    decompressor: &mut Option<zstd::bulk::Decompressor<'static>>,
) -> Result<std::borrow::Cow<'a, [u8]>, StorageError> {
    let expected_digest = chunk.raw_sha256.as_ref().ok_or_else(|| {
        StorageError::Backend(format!(
            "non-zero memory chunk {chunk_idx} missing raw_sha256"
        ))
    })?;
    let raw_len = usize::try_from(chunk.raw_len)
        .map_err(|_| StorageError::Backend("chunk raw length overflow".into()))?;
    let raw = if chunk.compressed {
        let dec = if let Some(dec) = decompressor.as_mut() {
            dec
        } else {
            let created = zstd::bulk::Decompressor::new()
                .map_err(|error| StorageError::Backend(error.to_string()))?;
            decompressor.insert(created)
        };
        match dec.decompress(wire_slice, raw_len) {
            Ok(decoded) if decoded.len() == raw_len => std::borrow::Cow::Owned(decoded),
            Ok(_) | Err(_) => {
                return Err(StorageError::CorruptBlob {
                    expected: expected_digest.clone(),
                    actual: Digest::from_bytes(wire_slice),
                });
            }
        }
    } else {
        if wire_slice.len() != raw_len {
            return Err(StorageError::CorruptBlob {
                expected: expected_digest.clone(),
                actual: Digest::from_bytes(wire_slice),
            });
        }
        std::borrow::Cow::Borrowed(wire_slice)
    };
    let actual_digest = Digest::from_bytes(&raw);
    if actual_digest != *expected_digest {
        return Err(StorageError::CorruptBlob {
            expected: expected_digest.clone(),
            actual: actual_digest,
        });
    }
    Ok(raw)
}

fn write_seekable_memory_chunk(
    slice: &[u8],
    raw_len: u32,
    chunked_offset: &mut u64,
    compressor: &mut zstd::bulk::Compressor<'_>,
    output: &mut File,
    chunked_hasher: &mut Sha256,
) -> Result<SeekableMemoryChunk, StorageError> {
    if is_all_zero(slice) {
        return Ok(SeekableMemoryChunk {
            blob_offset: *chunked_offset,
            blob_len: 0,
            raw_len,
            compressed: false,
            raw_sha256: None,
        });
    }
    let raw_sha256 = Digest::from_bytes(slice);
    let blob_offset = *chunked_offset;
    match compressor.compress(slice) {
        Ok(compressed) if compressed.len() < slice.len() => {
            let blob_len = u32::try_from(compressed.len())
                .map_err(|_| StorageError::Backend("compressed chunk length overflow".into()))?;
            output.write_all(&compressed).map_err(StorageError::Io)?;
            chunked_hasher.update(&compressed);
            *chunked_offset = chunked_offset
                .checked_add(u64::from(blob_len))
                .ok_or_else(|| StorageError::Backend("chunked memory blob size overflow".into()))?;
            Ok(SeekableMemoryChunk {
                blob_offset,
                blob_len,
                raw_len,
                compressed: true,
                raw_sha256: Some(raw_sha256),
            })
        }
        _ => {
            output.write_all(slice).map_err(StorageError::Io)?;
            chunked_hasher.update(slice);
            *chunked_offset = chunked_offset
                .checked_add(u64::from(raw_len))
                .ok_or_else(|| StorageError::Backend("chunked memory blob size overflow".into()))?;
            Ok(SeekableMemoryChunk {
                blob_offset,
                blob_len: raw_len,
                raw_len,
                compressed: false,
                raw_sha256: Some(raw_sha256),
            })
        }
    }
}

#[derive(Clone, Debug)]
enum BaseMemorySource {
    Local(SnapshotFile),
    LazyRemote(Arc<LazyChunkedMemory>),
}

impl BaseMemorySource {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<(), StorageError> {
        match self {
            Self::Local(file) => file.read_exact_at(buf, offset),
            Self::LazyRemote(lazy) => lazy.read_exact_at(buf, offset),
        }
    }

    fn is_range_cached(&self, offset: u64, len: usize) -> bool {
        match self {
            Self::Local(_) => true,
            Self::LazyRemote(lazy) => lazy.is_range_cached(offset, len),
        }
    }

    fn try_read_cached_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<bool, StorageError> {
        match self {
            Self::Local(file) => {
                file.read_exact_at(buf, offset)?;
                Ok(true)
            }
            Self::LazyRemote(lazy) => lazy.try_read_cached_exact_at(buf, offset),
        }
    }

    fn is_prefetch_active(&self) -> bool {
        match self {
            Self::Local(_) => false,
            Self::LazyRemote(lazy) => lazy.is_prefetch_active(),
        }
    }

    fn wait_for_prefetch_idle(&self, timeout: Duration) -> bool {
        match self {
            Self::Local(_) => true,
            Self::LazyRemote(lazy) => lazy.wait_for_prefetch_idle(timeout),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MemoryExtent {
    logical_start: u64,
    logical_end: u64,
    file_idx: usize,
    file_offset: u64,
}

/// Lock-free, thread-safe random-access view over a checkpoint's guest memory.
///
/// Base memory and ordered sparse incremental memory layers are coalesced at
/// open time using last-writer-wins semantics so every logical byte maps to at
/// most one authoritative diff extent (or falls back to the base memory source,
/// which may be a local CAS file or a lazy remote HTTP Range-GET cache).
#[derive(Clone, Debug)]
pub struct MemorySnapshotView {
    logical_bytes: u64,
    layer_count: usize,
    base_source: BaseMemorySource,
    layer_files: Arc<[SnapshotFile]>,
    extents: Arc<[MemoryExtent]>,
    working_set: Option<WorkingSetProfile>,
}

impl MemorySnapshotView {
    /// Returns the logical guest-memory length in bytes.
    #[must_use]
    pub fn logical_bytes(&self) -> u64 {
        self.logical_bytes
    }

    /// Returns the number of incremental memory layers applied on top of base memory.
    #[must_use]
    pub fn layer_count(&self) -> usize {
        self.layer_count
    }

    /// Returns the number of coalesced non-overlapping diff extents.
    #[must_use]
    pub fn extent_count(&self) -> usize {
        self.extents.len()
    }

    /// Reports whether base guest memory reads are backed by lazy remote range
    /// fetches instead of a local base memory file.
    #[must_use]
    pub fn is_lazy_remote(&self) -> bool {
        matches!(self.base_source, BaseMemorySource::LazyRemote(_))
    }

    /// Returns the effective guest-memory [`WorkingSetProfile`] attached to this
    /// checkpoint, if present.
    #[must_use]
    pub fn working_set(&self) -> Option<&WorkingSetProfile> {
        self.working_set.as_ref()
    }

    /// Returns `true` if reading `[offset, offset + len)` can be satisfied
    /// locally without blocking on a remote Range-GET.
    #[must_use]
    pub fn is_range_cached(&self, offset: u64, len: usize) -> bool {
        let Ok(len_u64) = u64::try_from(len) else {
            return false;
        };
        let Some(end) = offset.checked_add(len_u64) else {
            return false;
        };
        if end > self.logical_bytes {
            return false;
        }
        if len == 0 {
            return true;
        }
        let mut idx = self
            .extents
            .partition_point(|extent| extent.logical_end <= offset);
        let mut cursor = offset;
        while cursor < end {
            if let Some(extent) = self.extents.get(idx)
                && extent.logical_start < end
            {
                if cursor < extent.logical_start {
                    let gap_len = usize::try_from(extent.logical_start - cursor).unwrap_or(0);
                    if !self.base_source.is_range_cached(cursor, gap_len) {
                        return false;
                    }
                    cursor = extent.logical_start;
                } else {
                    let take_len = (extent.logical_end - cursor).min(end - cursor);
                    cursor += take_len;
                    if cursor == extent.logical_end {
                        idx += 1;
                    }
                }
            } else {
                let rem = usize::try_from(end - cursor).unwrap_or(0);
                return self.base_source.is_range_cached(cursor, rem);
            }
        }
        true
    }

    /// Attempts a non-blocking read of `[offset, offset + buf.len())` from
    /// locally cached chunks only. Returns `Ok(None)` immediately if any
    /// required base chunk is not yet locally cached.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on out-of-bounds offset or local file read I/O error.
    pub fn try_read_cached_at(
        &self,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<Option<MemoryReadKind>, StorageError> {
        let len = u64::try_from(buf.len())
            .map_err(|_| StorageError::Backend("memory read length overflow".into()))?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| StorageError::Backend("memory read offset overflow".into()))?;
        if end > self.logical_bytes {
            return Err(StorageError::Backend(format!(
                "memory read [{offset}..{end}) exceeds logical memory length {}",
                self.logical_bytes
            )));
        }
        if buf.is_empty() {
            return Ok(Some(MemoryReadKind::Zero));
        }
        if !self.is_range_cached(offset, buf.len()) {
            return Ok(None);
        }

        let mut idx = self
            .extents
            .partition_point(|extent| extent.logical_end <= offset);
        let mut cursor = offset;
        let mut buf_pos = 0_usize;

        while cursor < end {
            if let Some(extent) = self.extents.get(idx)
                && extent.logical_start < end
            {
                if cursor < extent.logical_start {
                    let gap_len = extent.logical_start - cursor;
                    let count = usize::try_from(gap_len).map_err(|_| {
                        StorageError::Backend("memory read slice exceeds usize".into())
                    })?;
                    if !self
                        .base_source
                        .try_read_cached_exact_at(&mut buf[buf_pos..buf_pos + count], cursor)?
                    {
                        return Ok(None);
                    }
                    cursor += gap_len;
                    buf_pos += count;
                } else {
                    let take_len = (extent.logical_end - cursor).min(end - cursor);
                    let count = usize::try_from(take_len).map_err(|_| {
                        StorageError::Backend("memory read slice exceeds usize".into())
                    })?;
                    let file_offset = extent.file_offset + (cursor - extent.logical_start);
                    self.layer_files[extent.file_idx]
                        .read_exact_at(&mut buf[buf_pos..buf_pos + count], file_offset)?;
                    cursor += take_len;
                    buf_pos += count;
                    if cursor == extent.logical_end {
                        idx += 1;
                    }
                }
            } else {
                if !self
                    .base_source
                    .try_read_cached_exact_at(&mut buf[buf_pos..], cursor)?
                {
                    return Ok(None);
                }
                break;
            }
        }

        if is_all_zero(buf) {
            Ok(Some(MemoryReadKind::Zero))
        } else {
            Ok(Some(MemoryReadKind::Data))
        }
    }

    /// Returns `true` while background remote prefetch workers are actively
    /// streaming chunks for this snapshot view.
    #[must_use]
    pub fn is_prefetch_active(&self) -> bool {
        self.base_source.is_prefetch_active()
    }

    /// Waits up to `timeout` for background remote prefetch workers to finish.
    #[must_use]
    pub fn wait_for_prefetch_idle(&self, timeout: Duration) -> bool {
        self.base_source.wait_for_prefetch_idle(timeout)
    }

    /// Returns a lock-free snapshot of lazy remote range-fetch telemetry.
    #[must_use]
    pub fn lazy_stats(&self) -> LazyMemoryStatsSnapshot {
        match &self.base_source {
            BaseMemorySource::Local(_) => LazyMemoryStatsSnapshot::default(),
            BaseMemorySource::LazyRemote(lazy) => lazy.stats(),
        }
    }

    /// Reads `buf.len()` bytes of guest memory starting at `offset`.
    ///
    /// Returns [`MemoryReadKind::Zero`] if every byte in `buf` is zero, or
    /// [`MemoryReadKind::Data`] if at least one byte is non-zero.
    ///
    /// # Errors
    ///
    /// Returns an error when `offset + buf.len()` overflows or exceeds
    /// [`Self::logical_bytes`], when underlying file I/O or remote range fetch
    /// fails, or when a remotely fetched chunk fails SHA-256 verification.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<MemoryReadKind, StorageError> {
        let len = u64::try_from(buf.len())
            .map_err(|_| StorageError::Backend("memory read length overflow".into()))?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| StorageError::Backend("memory read offset overflow".into()))?;
        if end > self.logical_bytes {
            return Err(StorageError::Backend(format!(
                "memory read [{offset}..{end}) exceeds logical memory length {}",
                self.logical_bytes
            )));
        }
        if buf.is_empty() {
            return Ok(MemoryReadKind::Zero);
        }

        let mut idx = self
            .extents
            .partition_point(|extent| extent.logical_end <= offset);
        let mut cursor = offset;
        let mut buf_pos = 0_usize;

        while cursor < end {
            if let Some(extent) = self.extents.get(idx)
                && extent.logical_start < end
            {
                if cursor < extent.logical_start {
                    let gap_len = extent.logical_start - cursor;
                    let count = usize::try_from(gap_len).map_err(|_| {
                        StorageError::Backend("memory read slice exceeds usize".into())
                    })?;
                    self.base_source
                        .read_exact_at(&mut buf[buf_pos..buf_pos + count], cursor)?;
                    cursor += gap_len;
                    buf_pos += count;
                } else {
                    let take_len = (extent.logical_end - cursor).min(end - cursor);
                    let count = usize::try_from(take_len).map_err(|_| {
                        StorageError::Backend("memory read slice exceeds usize".into())
                    })?;
                    let file_offset = extent.file_offset + (cursor - extent.logical_start);
                    self.layer_files[extent.file_idx]
                        .read_exact_at(&mut buf[buf_pos..buf_pos + count], file_offset)?;
                    cursor += take_len;
                    buf_pos += count;
                    if cursor == extent.logical_end {
                        idx += 1;
                    }
                }
            } else {
                self.base_source
                    .read_exact_at(&mut buf[buf_pos..], cursor)?;
                break;
            }
        }

        if is_all_zero(buf) {
            Ok(MemoryReadKind::Zero)
        } else {
            Ok(MemoryReadKind::Data)
        }
    }
}

fn is_all_zero(bytes: &[u8]) -> bool {
    let (chunks, remainder) = bytes.as_chunks::<8>();
    chunks.iter().all(|chunk| u64::from_ne_bytes(*chunk) == 0)
        && remainder.iter().all(|&byte| byte == 0)
}

fn insert_coalesced_extent(map: &mut BTreeMap<u64, MemoryExtent>, new_extent: MemoryExtent) {
    let new_start = new_extent.logical_start;
    let new_end = new_extent.logical_end;
    if new_start >= new_end {
        return;
    }

    if let Some((&prev_start, &prev)) = map.range(..new_start).next_back()
        && prev.logical_end > new_start
    {
        map.insert(
            prev_start,
            MemoryExtent {
                logical_start: prev_start,
                logical_end: new_start,
                file_idx: prev.file_idx,
                file_offset: prev.file_offset,
            },
        );
        if prev.logical_end > new_end {
            map.insert(
                new_end,
                MemoryExtent {
                    logical_start: new_end,
                    logical_end: prev.logical_end,
                    file_idx: prev.file_idx,
                    file_offset: prev.file_offset + (new_end - prev_start),
                },
            );
        }
    }

    let overlapped: Vec<u64> = map
        .range(new_start..new_end)
        .map(|(&start, _)| start)
        .collect();
    for start in overlapped {
        if let Some(old) = map.remove(&start)
            && old.logical_end > new_end
        {
            map.insert(
                new_end,
                MemoryExtent {
                    logical_start: new_end,
                    logical_end: old.logical_end,
                    file_idx: old.file_idx,
                    file_offset: old.file_offset + (new_end - old.logical_start),
                },
            );
        }
    }

    map.insert(new_start, new_extent);
}

fn finish_coalesced_extents(map: BTreeMap<u64, MemoryExtent>) -> Vec<MemoryExtent> {
    let mut extents: Vec<MemoryExtent> = Vec::with_capacity(map.len());
    for extent in map.into_values() {
        if let Some(last) = extents.last_mut()
            && last.logical_end == extent.logical_start
            && last.file_idx == extent.file_idx
            && last.file_offset + (last.logical_end - last.logical_start) == extent.file_offset
        {
            last.logical_end = extent.logical_end;
        } else {
            extents.push(extent);
        }
    }
    extents
}

fn coalesce_sorted_intervals(intervals: &mut Vec<(u64, u64)>) {
    if intervals.len() <= 1 {
        return;
    }
    intervals.sort_unstable_by_key(|&(start, _)| start);
    let mut write_idx = 0_usize;
    for read_idx in 1..intervals.len() {
        let (start, end) = intervals[read_idx];
        if start <= intervals[write_idx].1 {
            intervals[write_idx].1 = intervals[write_idx].1.max(end);
        } else {
            write_idx += 1;
            intervals[write_idx] = (start, end);
        }
    }
    intervals.truncate(write_idx + 1);
}

fn layer_covered_intervals(layer: &MemoryLayerRef) -> Vec<(u64, u64)> {
    let mut intervals: Vec<(u64, u64)> = layer
        .chunks
        .iter()
        .filter_map(|chunk| {
            let start = chunk.offset_bytes;
            let end = start.saturating_add(chunk.blob.bytes);
            (end > start).then_some((start, end))
        })
        .collect();
    coalesce_sorted_intervals(&mut intervals);
    intervals
}

fn layers_union_intervals(layers: &[MemoryLayerRef]) -> Vec<(u64, u64)> {
    let cap: usize = layers.iter().map(|layer| layer.chunks.len()).sum();
    let mut intervals = Vec::with_capacity(cap);
    for layer in layers {
        for chunk in &layer.chunks {
            let start = chunk.offset_bytes;
            let end = start.saturating_add(chunk.blob.bytes);
            if end > start {
                intervals.push((start, end));
            }
        }
    }
    coalesce_sorted_intervals(&mut intervals);
    intervals
}

fn union_intervals(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut merged = Vec::with_capacity(a.len().saturating_add(b.len()));
    merged.extend_from_slice(a);
    merged.extend_from_slice(b);
    coalesce_sorted_intervals(&mut merged);
    merged
}

fn intervals_total_bytes(intervals: &[(u64, u64)]) -> u64 {
    intervals
        .iter()
        .fold(0_u64, |acc, &(start, end)| acc.saturating_add(end - start))
}

fn intervals_intersection_bytes(a: &[(u64, u64)], b: &[(u64, u64)]) -> u64 {
    let mut i = 0_usize;
    let mut j = 0_usize;
    let mut overlap = 0_u64;
    while i < a.len() && j < b.len() {
        let (a_start, a_end) = a[i];
        let (b_start, b_end) = b[j];
        let lo = a_start.max(b_start);
        let hi = a_end.min(b_end);
        if hi > lo {
            overlap = overlap.saturating_add(hi - lo);
        }
        if a_end <= b_end {
            i += 1;
        } else {
            j += 1;
        }
    }
    overlap
}

fn ratio_at_least(num: u64, den: u64, thresh_num: u64, thresh_den: u64) -> bool {
    u128::from(num) * u128::from(thresh_den) >= u128::from(den) * u128::from(thresh_num)
}

fn should_absorb_layer_into_suffix(
    layer: &MemoryLayerRef,
    layer_bytes: u64,
    dead_bytes: u64,
    suffix_bytes: u64,
) -> bool {
    if layer_bytes == 0 {
        return true;
    }
    if layer.shared {
        ratio_at_least(
            dead_bytes,
            layer_bytes,
            SHARED_LAYER_DEAD_RATIO_NUM,
            SHARED_LAYER_DEAD_RATIO_DEN,
        )
    } else {
        ratio_at_least(
            dead_bytes,
            layer_bytes,
            PRIVATE_LAYER_DEAD_RATIO_NUM,
            PRIVATE_LAYER_DEAD_RATIO_DEN,
        ) || u128::from(layer_bytes)
            < u128::from(suffix_bytes) * u128::from(UNPINNED_SIZE_TIER_RATIO)
    }
}

fn scan_suffix_cut_left(layers: &[MemoryLayerRef], initial_cut: usize) -> usize {
    let mut cut = initial_cut;
    let mut suffix_union = layers_union_intervals(&layers[cut..]);
    let mut suffix_bytes = intervals_total_bytes(&suffix_union);
    while cut > 0 {
        let layer = &layers[cut - 1];
        let layer_iv = layer_covered_intervals(layer);
        let s = intervals_total_bytes(&layer_iv);
        let d = intervals_intersection_bytes(&layer_iv, &suffix_union);
        if should_absorb_layer_into_suffix(layer, s, d, suffix_bytes) {
            cut -= 1;
            suffix_union = union_intervals(&suffix_union, &layer_iv);
            suffix_bytes = intervals_total_bytes(&suffix_union);
        } else {
            break;
        }
    }
    cut
}

fn plan_delta_auto_compaction(layers: &[MemoryLayerRef], max_layers: usize) -> DeltaCompactionPlan {
    debug_assert!(max_layers >= 1 && layers.len() > max_layers);
    if max_layers == 1 {
        return DeltaCompactionPlan::CompactSuffix { suffix_start: 0 };
    }

    let shared_prefix_len = layers
        .iter()
        .rposition(|layer| layer.shared)
        .map_or(0, |idx| idx + 1);

    if shared_prefix_len >= max_layers {
        let cut = scan_suffix_cut_left(layers, shared_prefix_len);
        if cut < max_layers {
            return DeltaCompactionPlan::CompactSuffix { suffix_start: cut };
        }
        let tail_len = layers.len().saturating_sub(shared_prefix_len);
        return DeltaCompactionPlan::CompactSharedPrefix {
            prefix_end: shared_prefix_len,
            compact_tail: 1 + tail_len > max_layers,
        };
    }

    let cut = scan_suffix_cut_left(layers, max_layers - 1);
    DeltaCompactionPlan::CompactSuffix { suffix_start: cut }
}

/// Mechanism used to materialize a private writable rootfs from an immutable base.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiskCloneMode {
    /// Instant copy-on-write clone (`FICLONE` / APFS `clonefile`).
    Reflink,
    /// Full byte copy fallback when the filesystem does not support reflinks.
    Copy,
    /// Cross-filesystem or non-reflink userspace block-level `CoW` via `mabox-ublk`
    /// (`pread` on immutable POSIX base + local sparse `NVMe` delta overlay).
    UblkCow,
}

impl DiskCloneMode {
    /// Returns the canonical telemetry label (`"reflink"`, `"copy"`, or `"ublk_cow"`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reflink => "reflink",
            Self::Copy => "copy",
            Self::UblkCow => "ublk_cow",
        }
    }
}

/// Automatic writable clone capability selection result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WritableCloneStrategy {
    /// Same-filesystem `FICLONE` / APFS `clonefile` O(1) reflink.
    Reflink,
    /// Cross-filesystem (or non-reflink) `mabox-ublk` read-write `CoW` block device.
    UblkCow,
    /// Local cached copy into `NVMe` + local `FICLONE` reflink fallback when `ublk` is unavailable.
    CachedCopyThenReflink,
}

/// Returns `Some(true)` if `source` and `destination` (or `destination`'s nearest
/// existing ancestor) reside on the same POSIX filesystem (`st_dev`), `Some(false)`
/// if they reside on distinct filesystems, or `None` when device identity cannot be
/// determined (e.g., non-Unix platforms or missing source).
#[must_use]
pub fn same_filesystem(source: &Path, destination: &Path) -> Option<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let src_dev = fs::metadata(source).ok()?.dev();
        let mut dst_probe = destination;
        loop {
            if let Ok(meta) = fs::metadata(dst_probe) {
                return Some(src_dev == meta.dev());
            }
            dst_probe = dst_probe.parent()?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (source, destination);
        None
    }
}

/// Selects the optimal writable rootfs clone strategy for `(base_source, destination)`
/// given whether Linux `/dev/ublk-control` is available:
/// 1. Same filesystem -> [`WritableCloneStrategy::Reflink`] (`FICLONE` / APFS `clonefile`).
/// 2. Cross-filesystem + `ublk_available` -> [`WritableCloneStrategy::UblkCow`] (zero full-file copy,
///    zero writes back to the read-only POSIX mount).
/// 3. Cross-filesystem without `ublk` -> [`WritableCloneStrategy::CachedCopyThenReflink`].
#[must_use]
pub fn select_writable_clone_strategy(
    base_source: &Path,
    destination: &Path,
    ublk_available: bool,
) -> WritableCloneStrategy {
    match same_filesystem(base_source, destination) {
        Some(false) => {
            if ublk_available {
                WritableCloneStrategy::UblkCow
            } else {
                WritableCloneStrategy::CachedCopyThenReflink
            }
        }
        Some(true) | None => WritableCloneStrategy::Reflink,
    }
}

/// Outcome of one writable rootfs clone operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiskCloneOutcome {
    pub mode: DiskCloneMode,
    pub bytes: u64,
}

/// Materialized writable rootfs handle returned by [`WritableCloneBackend::clone_writable_for_sandbox`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WritableLayerHandle {
    /// Block device path (`/dev/ublkb<id>`) or regular file path attached to the microVM.
    pub path: PathBuf,
    pub outcome: DiskCloneOutcome,
    /// When backed by a `mabox-ublk` `CoW` overlay, the path to the per-sandbox sparse delta file.
    pub cow_overlay_path: Option<PathBuf>,
    /// Read-only base path backing a `CoW` overlay (when applicable).
    pub cow_base_path: Option<PathBuf>,
}

/// Lock-free telemetry counters for writable rootfs clone operations.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DiskCloneStatsSnapshot {
    pub reflink_hits: u64,
    pub copy_fallbacks: u64,
    pub ublk_cow_hits: u64,
    pub reflink_bytes: u64,
    pub copy_bytes: u64,
    pub ublk_cow_bytes: u64,
}

#[derive(Debug, Default)]
struct DiskCloneStats {
    reflink_hits: AtomicU64,
    copy_fallbacks: AtomicU64,
    ublk_cow_hits: AtomicU64,
    reflink_bytes: AtomicU64,
    copy_bytes: AtomicU64,
    ublk_cow_bytes: AtomicU64,
}

impl DiskCloneStats {
    fn record(&self, outcome: DiskCloneOutcome) {
        match outcome.mode {
            DiskCloneMode::Reflink => {
                self.reflink_hits.fetch_add(1, Ordering::Relaxed);
                self.reflink_bytes
                    .fetch_add(outcome.bytes, Ordering::Relaxed);
            }
            DiskCloneMode::Copy => {
                self.copy_fallbacks.fetch_add(1, Ordering::Relaxed);
                self.copy_bytes.fetch_add(outcome.bytes, Ordering::Relaxed);
            }
            DiskCloneMode::UblkCow => {
                self.ublk_cow_hits.fetch_add(1, Ordering::Relaxed);
                self.ublk_cow_bytes
                    .fetch_add(outcome.bytes, Ordering::Relaxed);
            }
        }
    }

    fn snapshot(&self) -> DiskCloneStatsSnapshot {
        DiskCloneStatsSnapshot {
            reflink_hits: self.reflink_hits.load(Ordering::Relaxed),
            copy_fallbacks: self.copy_fallbacks.load(Ordering::Relaxed),
            ublk_cow_hits: self.ublk_cow_hits.load(Ordering::Relaxed),
            reflink_bytes: self.reflink_bytes.load(Ordering::Relaxed),
            copy_bytes: self.copy_bytes.load(Ordering::Relaxed),
            ublk_cow_bytes: self.ublk_cow_bytes.load(Ordering::Relaxed),
        }
    }
}

/// Pluggable block/filesystem copy-on-write backend for materializing private
/// writable rootfs files from immutable base images (CAS blobs or read-only
/// cross-FS POSIX `.ext4` files).
#[allow(clippy::missing_errors_doc)]
pub trait WritableCloneBackend: Send + Sync + fmt::Debug {
    /// Clones `base_source` into a private writable file at `destination`.
    ///
    /// When `sync` is `false`, ephemeral runtime clones skip `fsync` because
    /// durable state resides in immutable CAS objects.
    fn clone_writable(
        &self,
        base_source: &Path,
        destination: &Path,
        sync: bool,
    ) -> Result<DiskCloneOutcome, StorageError>;

    /// Materializes a private writable rootfs handle for `sandbox_id` from
    /// `base_source`, optionally returning a live `mabox-ublk` block device
    /// path instead of copying across filesystems.
    fn clone_writable_for_sandbox(
        &self,
        sandbox_id: &str,
        base_source: &Path,
        destination: &Path,
        sync: bool,
    ) -> Result<WritableLayerHandle, StorageError> {
        let _ = sandbox_id;
        let outcome = self.clone_writable(base_source, destination, sync)?;
        Ok(WritableLayerHandle {
            path: destination.to_path_buf(),
            outcome,
            cow_overlay_path: None,
            cow_base_path: None,
        })
    }

    /// Exports coalesced dirty `(offset_bytes, length_bytes)` extents for an
    /// active `CoW` block device so snapshot/checkpoint creation can pack only
    /// modified blocks without reading the full base image.
    fn export_cow_dirty_extents(
        &self,
        _writable_path: &Path,
    ) -> Option<(PathBuf, Vec<(u64, u64)>)> {
        None
    }

    /// Releases and cleans up an active `CoW` block device and its sparse
    /// overlay file for `writable_path`. Returns `true` if a live device was released.
    fn release_cow_device(&self, _writable_path: &Path) -> bool {
        false
    }

    /// Number of currently mounted `CoW` block devices owned by this backend.
    fn active_cow_device_count(&self) -> usize {
        0
    }
}

/// Caches one read-only cross-FS `.ext4` source into `cache_dir` atomically
/// (zero writes to `base_source`) so subsequent sandboxes on the same node get
/// O(1) local `FICLONE` reflinks when `/dev/ublk-control` is unavailable.
///
/// # Errors
///
/// Returns [`StorageError::Io`] if reading `base_source` or creating the cache
/// file fails.
pub fn ensure_cached_local_base_copy(
    base_source: &Path,
    cache_dir: &Path,
) -> Result<PathBuf, StorageError> {
    let canonical = fs::canonicalize(base_source).unwrap_or_else(|_| base_source.to_path_buf());
    let meta = fs::metadata(&canonical).map_err(StorageError::Io)?;
    let size = meta.len();
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
        .map_or(0_u128, |d| d.as_nanos());

    let mut hasher = Sha256::new();
    hasher.update(canonical.to_string_lossy().as_bytes());
    hasher.update(b":");
    hasher.update(&size.to_le_bytes());
    hasher.update(b":");
    hasher.update(&mtime_nanos.to_le_bytes());
    let key = hex_encode(&hasher.finalize());

    fs::create_dir_all(cache_dir).map_err(StorageError::Io)?;
    let cached_path = cache_dir.join(format!("{key}.ext4"));
    if let Ok(existing) = fs::metadata(&cached_path)
        && existing.is_file()
        && existing.len() == size
    {
        return Ok(cached_path);
    }

    let tmp_path = temp_sibling(&cached_path);
    let copy_res = (|| -> io::Result<()> {
        let mut src = File::open(&canonical)?;
        let mut dst = File::create(&tmp_path)?;
        io::copy(&mut src, &mut dst)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = dst.metadata()?.permissions();
            perms.set_mode(0o444);
            fs::set_permissions(&tmp_path, perms)?;
        }
        fs::rename(&tmp_path, &cached_path)?;
        Ok(())
    })();
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageError::Io(err));
    }
    Ok(cached_path)
}

/// Default [`WritableCloneBackend`] that attempts kernel `FICLONE` / APFS
/// `clonefile` first and falls back to `fs::copy` (or cached local copy + local
/// `FICLONE` when `cache_dir` is configured) on unsupported or cross-device
/// filesystems.
#[derive(Clone, Debug, Default)]
pub struct ReflinkWritableCloneBackend {
    cross_fs_cache_dir: Option<PathBuf>,
}

impl ReflinkWritableCloneBackend {
    /// Creates a reflink clone backend with an optional local `NVMe` cache directory
    /// used to stage cross-FS read-only bases once so subsequent sandboxes clone
    /// in O(1) via local `FICLONE`.
    #[must_use]
    pub fn with_cross_fs_cache_dir(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cross_fs_cache_dir: Some(cache_dir.into()),
        }
    }
}

impl WritableCloneBackend for ReflinkWritableCloneBackend {
    fn clone_writable(
        &self,
        base_source: &Path,
        destination: &Path,
        sync: bool,
    ) -> Result<DiskCloneOutcome, StorageError> {
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(StorageError::Io)?;
        }
        match fs::remove_file(destination) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(StorageError::Io(error)),
        }
        let effective_source = if same_filesystem(base_source, destination) == Some(false)
            && let Some(cache_dir) = &self.cross_fs_cache_dir
        {
            ensure_cached_local_base_copy(base_source, cache_dir)?
        } else {
            base_source.to_path_buf()
        };
        let (mode, bytes) = match reflink_copy::reflink(&effective_source, destination) {
            Ok(()) => {
                let bytes = fs::metadata(destination).map_err(StorageError::Io)?.len();
                (DiskCloneMode::Reflink, bytes)
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::PermissionDenied
                        | io::ErrorKind::AlreadyExists
                ) =>
            {
                return Err(StorageError::Io(error));
            }
            Err(_) => {
                let _ = fs::remove_file(destination);
                let bytes = fs::copy(&effective_source, destination).map_err(StorageError::Io)?;
                (DiskCloneMode::Copy, bytes)
            }
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(destination)
                .map_err(StorageError::Io)?
                .permissions();
            if perms.mode() & 0o777 != 0o600 {
                perms.set_mode(0o600);
                fs::set_permissions(destination, perms).map_err(StorageError::Io)?;
            }
        }
        #[cfg(not(unix))]
        {
            let mut perms = fs::metadata(destination)
                .map_err(StorageError::Io)?
                .permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                fs::set_permissions(destination, perms).map_err(StorageError::Io)?;
            }
        }
        if sync {
            File::open(destination)
                .map_err(StorageError::Io)?
                .sync_all()
                .map_err(StorageError::Io)?;
        }
        Ok(DiskCloneOutcome { mode, bytes })
    }
}

/// Attempts an instant kernel copy-on-write reflink (`FICLONE` / APFS `clonefile`)
/// WITHOUT falling back to a full byte copy. Returns `Ok(Some(outcome))` on
/// success, `Ok(None)` when the underlying filesystem does not support reflinks
/// or `base_source` and `destination` span different filesystems (`EXDEV`), and
/// `Err` on permission/missing-source errors.
///
/// # Errors
///
/// Returns [`StorageError::Io`] on fatal filesystem errors.
pub fn try_reflink_only(
    base_source: &Path,
    destination: &Path,
    sync: bool,
) -> Result<Option<DiskCloneOutcome>, StorageError> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(StorageError::Io)?;
    }
    match fs::remove_file(destination) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(StorageError::Io(error)),
    }
    match reflink_copy::reflink(base_source, destination) {
        Ok(()) => {
            let bytes = fs::metadata(destination).map_err(StorageError::Io)?.len();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = fs::metadata(destination)
                    .map_err(StorageError::Io)?
                    .permissions();
                if perms.mode() & 0o777 != 0o600 {
                    perms.set_mode(0o600);
                    fs::set_permissions(destination, perms).map_err(StorageError::Io)?;
                }
            }
            #[cfg(not(unix))]
            {
                let mut perms = fs::metadata(destination)
                    .map_err(StorageError::Io)?
                    .permissions();
                if perms.readonly() {
                    perms.set_readonly(false);
                    fs::set_permissions(destination, perms).map_err(StorageError::Io)?;
                }
            }
            if sync {
                File::open(destination)
                    .map_err(StorageError::Io)?
                    .sync_all()
                    .map_err(StorageError::Io)?;
            }
            Ok(Some(DiskCloneOutcome {
                mode: DiskCloneMode::Reflink,
                bytes,
            }))
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::PermissionDenied
                    | io::ErrorKind::AlreadyExists
            ) =>
        {
            Err(StorageError::Io(error))
        }
        Err(_) => {
            let _ = fs::remove_file(destination);
            Ok(None)
        }
    }
}

/// Clones `source` to `destination` using OS copy-on-write (`clonefile` on
/// APFS, `FICLONE` on XFS/Btrfs, block clone on `ReFS`) and falls back to a
/// regular copy only when the filesystem does not support reflinks.
///
/// # Errors
///
/// Returns [`StorageError`] when `source` cannot be read or `destination`
/// cannot be created.
pub fn clone_file_cow(source: &Path, destination: &Path) -> Result<DiskCloneOutcome, StorageError> {
    ReflinkWritableCloneBackend::default().clone_writable(source, destination, false)
}

/// Attempts a zero-copy `O(1)` directory `CoW` clone (`clonefile(2)` on macOS
/// APFS).
///
/// # Errors
///
/// Returns an I/O error on platforms or filesystems where directory-level
/// reflinks are unsupported (such as Linux `ext4` or Windows `NTFS`), allowing
/// callers to fall back to recursive file-by-file cloning.
pub fn try_clone_dir_cow(source: &Path, destination: &Path) -> io::Result<()> {
    reflink_copy::reflink(source, destination)
}

/// A sandbox-private writable rootfs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WritableLayer {
    pub base_layer: Digest,
    pub path: PathBuf,
}

/// Files needed to restore a committed checkpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoredCheckpoint {
    pub manifest: CheckpointManifest,
    pub snapshot_path: PathBuf,
    pub memory_path: PathBuf,
    pub writable_rootfs: PathBuf,
}

/// A checkpoint whose immutable objects have been verified and pinned, while
/// memory has not yet been materialized. This is the hand-off point for a
/// shared lazy-memory backend. Callers must either finish the portable
/// materialization or explicitly abort the preparation so the pin can be
/// released.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedCheckpoint {
    pub manifest: CheckpointManifest,
    pub snapshot_path: PathBuf,
    pub writable_rootfs: PathBuf,
    /// Present when cold-node lazy rootfs (`ublk`) deferred downloading the
    /// multi-GiB base rootfs image; caller attaches a per-sandbox `CoW` overlay
    /// on top of this shared [`LazyChunkedRootfs`].
    pub lazy_rootfs: Option<LazyChunkedRootfs>,
    /// Present when the base rootfs IS already cached locally, `allow_lazy_rootfs`
    /// was requested, the rootfs is large (`>= LOCAL_UBLK_COW_MIN_BYTES`), and
    /// the host filesystem lacks O(1) `FICLONE` reflinks (e.g. `ext4`), so the
    /// caller can mount an instant O(1) local `ublk` `CoW` overlay instead of
    /// paying a multi-second full file copy.
    pub local_cow_base: Option<(BlobRef, PathBuf)>,
    target_owner: String,
}

/// Prepared disk-only checkpoint restore where `vm_state` and guest memory are
/// intentionally skipped (never fetched from remote object storage).
///
/// Used by `RestoreMode::Disk` and cross-tier / VM-shape-resize fallback under
/// `RestoreMode::Auto` so a sandbox can cold-boot a fresh Linux kernel on top
/// of the persisted filesystem state (`base_layer` + `writable_delta`, or
/// `writable_layer`) across L0/L1 virtualization tiers, CPU generations/vendors,
/// and vCPU/RAM resizes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedDiskRestore {
    pub manifest: CheckpointManifest,
    /// Rootfs base blob reference mounted under this sandbox (`base_layer` when
    /// `writable_delta` is present, otherwise `writable_layer`).
    pub rootfs_base: BlobRef,
    /// Materialized writable rootfs path when not deferred to `ublk` `CoW`.
    pub writable_rootfs: PathBuf,
    /// Present when cold-node lazy rootfs (`ublk`) deferred downloading the
    /// multi-GiB base rootfs image.
    pub lazy_rootfs: Option<LazyChunkedRootfs>,
    /// Present when the base rootfs is local on a non-reflink filesystem (e.g.
    /// `ext4`) and `>= LOCAL_UBLK_COW_MIN_BYTES`, enabling instant O(1) local
    /// `ublk` `CoW`.
    pub local_cow_base: Option<(BlobRef, PathBuf)>,
    target_owner: String,
}

/// One immutable blob that is part of a checkpoint publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobUpload {
    pub digest: Digest,
    pub source: PathBuf,
    /// Length of the already-verified local CAS object.
    ///
    /// Checkpoint publication runs while the storage mutation lock is held,
    /// so the source is an immutable CAS path. Backends can use this value to
    /// avoid hashing a large memory image a second time before upload.
    pub bytes: u64,
    /// Optional transport-encoded bytes prepared while the source was read.
    ///
    /// The path is owned by the checkpoint publication and is removed after
    /// the manifest attempt. `precompression_attempted` distinguishes a
    /// prepared raw fallback from an adapter that did not request encoding.
    pub precompressed_source: Option<PathBuf>,
    pub precompression_attempted: bool,
    /// When `true`, publish the blob directly under its raw object key without
    /// outer monolithic transport compression so HTTP Range-GET reads can
    /// address fixed offsets inside the blob.
    pub raw_transport: bool,
}

/// Minimal object-store contract used by a remote CAS adapter.
///
/// Implementations may be backed by S3, OSS, GCS, or an internal blob service.
/// `put` and `get` must make the destination durable and atomic from the
/// caller's perspective. Keys are opaque slash-separated object names and are
/// validated by the filesystem adapter before being joined to its root.
#[allow(clippy::missing_errors_doc)]
pub trait ObjectStore: Send + Sync + fmt::Debug {
    /// Publishes one local file under an object key and returns its byte size.
    fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError>;

    /// Reports whether an immutable object already exists under `key`.
    ///
    /// The default is deliberately conservative so existing adapters keep
    /// uploading objects until they opt into the optimization. CAS callers
    /// only invoke this after verifying the local digest, and object keys are
    /// immutable content-addressed names.
    fn contains(&self, key: &str) -> Result<bool, StorageError> {
        let _ = key;
        Ok(false)
    }

    /// Publishes an immutable object only when the key is absent.
    ///
    /// Cloud adapters should override this with their native conditional
    /// write primitive. The default keeps compatibility with simple stores
    /// and is deliberately conservative.
    fn put_if_absent(&self, key: &str, source: &Path) -> Result<bool, StorageError> {
        if self.contains(key)? {
            return Ok(false);
        }
        self.put(key, source).map(|_| true)
    }

    /// Publishes an immutable object directly under its raw key only when
    /// absent, bypassing any outer monolithic transport compression wrapper.
    fn put_raw_if_absent(&self, key: &str, source: &Path) -> Result<bool, StorageError> {
        self.put_if_absent(key, source)
    }

    /// Reports whether this adapter supports byte-range reads via [`Self::get_range`].
    fn supports_range_get(&self) -> bool {
        false
    }

    /// Reads `length` bytes starting at `offset` from raw object `key`.
    fn get_range(&self, key: &str, offset: u64, length: u64) -> Result<Vec<u8>, StorageError> {
        let _ = (key, offset, length);
        Err(StorageError::Backend("range get not supported".into()))
    }

    /// Returns the minimum raw object size for which this adapter can consume
    /// a prepared zstd transport file without reading the raw source again.
    fn precompressed_minimum_bytes(&self) -> Option<u64> {
        None
    }

    /// Returns the zstd compression level used when preparing transport bytes.
    fn precompressed_level(&self) -> i32 {
        DEFAULT_COMPRESSION_LEVEL
    }

    /// Reports whether this adapter can consume a streaming upload without
    /// first staging the encoded bytes in a local file.
    fn supports_streaming_put(&self) -> bool {
        false
    }

    /// Publishes bytes read from `reader` and returns the number of bytes
    /// consumed. The default keeps compatibility with simple adapters by
    /// using the regular file-backed path.
    fn put_reader(&self, key: &str, mut reader: Box<dyn Read + Send>) -> Result<u64, StorageError> {
        let temporary = std::env::temp_dir().join(format!(
            "mabox-stream-{}",
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| {
            let mut output = File::create(&temporary).map_err(StorageError::Io)?;
            let bytes = io::copy(&mut reader, &mut output).map_err(StorageError::Io)?;
            output.sync_all().map_err(StorageError::Io)?;
            self.put(key, &temporary)?;
            Ok(bytes)
        })();
        let _ = fs::remove_file(&temporary);
        result
    }

    /// Publishes a source whose optional transport encoding was prepared while
    /// the raw bytes were hashed. Adapters that do not support the capability
    /// fall back to their regular `put` path.
    fn put_precompressed(
        &self,
        key: &str,
        raw_source: &Path,
        prepared_source: Option<&Path>,
        precompression_attempted: bool,
        raw_bytes: u64,
    ) -> Result<u64, StorageError> {
        let _ = (prepared_source, precompression_attempted, raw_bytes);
        self.put(key, raw_source)
    }

    /// Publishes an optionally precompressed immutable object only when the
    /// logical key is absent. The default preserves the older two-step path.
    fn put_precompressed_if_absent(
        &self,
        key: &str,
        raw_source: &Path,
        prepared_source: Option<&Path>,
        precompression_attempted: bool,
        raw_bytes: u64,
    ) -> Result<bool, StorageError> {
        if !precompression_attempted && prepared_source.is_none() {
            return self.put_if_absent(key, raw_source);
        }
        if self.contains(key)? {
            return Ok(false);
        }
        self.put_precompressed(
            key,
            raw_source,
            prepared_source,
            precompression_attempted,
            raw_bytes,
        )
        .map(|_| true)
    }

    /// Downloads one object into a local destination and returns its byte size.
    fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError>;

    /// Deletes one object. Missing objects are treated as already deleted.
    fn delete(&self, key: &str) -> Result<(), StorageError>;

    /// Lists object keys below a prefix.
    fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError>;
}

/// Transparent zstd transport for an [`ObjectStore`].
///
/// Large immutable blobs are compressed before they cross the object-store
/// boundary, while the logical key, digest, and byte count exposed to the CAS
/// remain unchanged. Objects written by older workers are read from the raw
/// key as a compatibility fallback. This keeps compression out of the
/// checkpoint manifest schema and preserves Firecracker's raw restore file.
#[derive(Clone, Debug)]
pub struct CompressedObjectStore<S> {
    inner: S,
    minimum_bytes: u64,
    level: i32,
    prepare_on_import: bool,
}

impl<S> CompressedObjectStore<S> {
    const KEY_PREFIX: &'static str = "__mabox_zstd_v1/";

    /// Wraps an object store and compresses files at or above `minimum_bytes`
    /// using [`DEFAULT_COMPRESSION_LEVEL`].
    #[must_use]
    pub fn new(inner: S, minimum_bytes: u64) -> Self {
        Self::with_min_bytes_and_level(inner, minimum_bytes, DEFAULT_COMPRESSION_LEVEL)
    }

    /// Wraps an object store using [`DEFAULT_COMPRESSION_MIN_BYTES`] (4 KiB)
    /// and [`DEFAULT_COMPRESSION_LEVEL`] (3).
    #[must_use]
    pub fn with_defaults(inner: S) -> Self {
        Self::with_min_bytes_and_level(
            inner,
            DEFAULT_COMPRESSION_MIN_BYTES,
            DEFAULT_COMPRESSION_LEVEL,
        )
    }

    /// Wraps an object store and compresses files at or above `min_bytes`
    /// using [`DEFAULT_COMPRESSION_LEVEL`].
    #[must_use]
    pub fn with_min_bytes(inner: S, min_bytes: u64) -> Self {
        Self::with_min_bytes_and_level(inner, min_bytes, DEFAULT_COMPRESSION_LEVEL)
    }

    /// Wraps an object store and compresses files at or above `min_bytes`
    /// using the specified zstd `level`.
    #[must_use]
    pub fn with_min_bytes_and_level(inner: S, min_bytes: u64, level: i32) -> Self {
        Self {
            inner,
            minimum_bytes: min_bytes,
            level,
            prepare_on_import: false,
        }
    }

    /// Returns the minimum raw object size in bytes required before compression.
    #[must_use]
    pub fn minimum_bytes(&self) -> u64 {
        self.minimum_bytes
    }

    /// Returns the configured zstd compression level.
    #[must_use]
    pub fn level(&self) -> i32 {
        self.level
    }

    /// Enables preparing transport bytes during the CAS import read.
    ///
    /// This trades a second raw read during publication for compression work
    /// on the checkpoint critical path. It is opt-in because dirty-page
    /// snapshots are the preferred way to remove the full memory read.
    #[must_use]
    pub fn with_prepared_transport(mut self) -> Self {
        self.prepare_on_import = true;
        self
    }

    /// Returns the wrapped object store.
    #[must_use]
    pub fn inner(&self) -> &S {
        &self.inner
    }

    fn compressed_key(key: &str) -> String {
        format!("{}{key}", Self::KEY_PREFIX)
    }

    fn compressed_prefix(prefix: &str) -> String {
        format!("{}{prefix}", Self::KEY_PREFIX)
    }

    fn temporary_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mabox-{label}-{}",
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn compress_file(&self, source: &Path) -> Result<(PathBuf, u64), StorageError> {
        let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(source.to_owned()));
        }
        let temporary = Self::temporary_path("compressed");
        let input = File::open(source).map_err(StorageError::Io)?;
        let output = File::create(&temporary).map_err(StorageError::Io)?;
        let mut encoder = zstd::stream::write::Encoder::new(output, self.level)
            .map_err(|error| StorageError::Backend(error.to_string()))?;
        let mut input = input;
        io::copy(&mut input, &mut encoder).map_err(StorageError::Io)?;
        let output = encoder
            .finish()
            .map_err(|error| StorageError::Backend(error.to_string()))?;
        output.sync_all().map_err(StorageError::Io)?;
        let compressed_bytes = output.metadata().map_err(StorageError::Io)?.len();
        Ok((temporary, compressed_bytes.min(metadata.len())))
    }

    fn put_compressed_stream(&self, key: &str, source: &Path) -> Result<u64, StorageError>
    where
        S: ObjectStore,
    {
        let (sender, receiver) = mpsc::sync_channel::<io::Result<Vec<u8>>>(8);
        let source = source.to_owned();
        let level = self.level;
        let compression_thread = thread::spawn(move || -> io::Result<u64> {
            struct StreamAbortGuard {
                sender: mpsc::SyncSender<io::Result<Vec<u8>>>,
                completed: bool,
            }
            impl Drop for StreamAbortGuard {
                fn drop(&mut self) {
                    if !self.completed {
                        let _ = self.sender.send(Err(io::Error::other(
                            "streaming compression thread aborted unexpectedly",
                        )));
                    }
                }
            }
            let mut abort_guard = StreamAbortGuard {
                sender: sender.clone(),
                completed: false,
            };
            let result = (|| -> io::Result<u64> {
                let mut input = File::open(source)?;
                let writer = ChannelWriter { sender, bytes: 0 };
                let mut encoder =
                    zstd::stream::write::Encoder::new(writer, level).map_err(io::Error::other)?;
                io::copy(&mut input, &mut encoder)?;
                let writer = encoder.finish().map_err(io::Error::other)?;
                Ok(writer.bytes)
            })();
            abort_guard.completed = true;
            if let Err(error) = &result {
                let _ = abort_guard
                    .sender
                    .send(Err(io::Error::new(error.kind(), error.to_string())));
            }
            result
        });
        let reader = ChannelReader {
            receiver,
            pending: None,
        };
        let upload = self.inner.put_reader(key, Box::new(reader));
        let compressed_bytes = compression_thread
            .join()
            .map_err(|_| StorageError::Backend("streaming compression thread panicked".into()))?;
        let compressed_bytes = compressed_bytes.map_err(StorageError::Io)?;
        upload.map(|_| compressed_bytes)
    }
}

impl<S: ObjectStore> ObjectStore for CompressedObjectStore<S> {
    fn contains(&self, key: &str) -> Result<bool, StorageError> {
        validate_object_key(key)?;
        self.inner
            .contains(&Self::compressed_key(key))
            .and_then(|compressed| {
                if compressed {
                    Ok(true)
                } else {
                    self.inner.contains(key)
                }
            })
    }

    fn put_raw_if_absent(&self, key: &str, source: &Path) -> Result<bool, StorageError> {
        validate_object_key(key)?;
        let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(source.to_owned()));
        }
        self.inner.put_if_absent(key, source)
    }

    fn supports_range_get(&self) -> bool {
        self.inner.supports_range_get()
    }

    fn get_range(&self, key: &str, offset: u64, length: u64) -> Result<Vec<u8>, StorageError> {
        validate_object_key(key)?;
        self.inner.get_range(key, offset, length)
    }

    fn precompressed_minimum_bytes(&self) -> Option<u64> {
        self.prepare_on_import.then_some(self.minimum_bytes)
    }

    fn precompressed_level(&self) -> i32 {
        self.level
    }

    fn supports_streaming_put(&self) -> bool {
        self.prepare_on_import && self.inner.supports_streaming_put()
    }

    fn put_precompressed(
        &self,
        key: &str,
        raw_source: &Path,
        prepared_source: Option<&Path>,
        precompression_attempted: bool,
        raw_bytes: u64,
    ) -> Result<u64, StorageError> {
        validate_object_key(key)?;
        let metadata = fs::symlink_metadata(raw_source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() || metadata.len() != raw_bytes {
            return Err(StorageError::SourceNotRegularFile(raw_source.to_owned()));
        }
        if !precompression_attempted {
            return self.put(key, raw_source);
        }
        if let Some(prepared_source) = prepared_source {
            let prepared = fs::symlink_metadata(prepared_source).map_err(StorageError::Io)?;
            if !prepared.file_type().is_file() {
                return Err(StorageError::SourceNotRegularFile(
                    prepared_source.to_owned(),
                ));
            }
            if prepared.len() >= raw_bytes {
                return Err(StorageError::Backend(
                    "prepared compressed object is not smaller than its raw source".into(),
                ));
            }
            self.inner
                .put(&Self::compressed_key(key), prepared_source)?;
            return Ok(raw_bytes);
        }
        if precompression_attempted && self.inner.supports_streaming_put() {
            let compressed_key = Self::compressed_key(key);
            let compressed_bytes = self.put_compressed_stream(&compressed_key, raw_source)?;
            if compressed_bytes < raw_bytes {
                return Ok(raw_bytes);
            }
            self.inner.delete(&compressed_key)?;
        }
        self.inner.put(key, raw_source).map(|_| raw_bytes)
    }

    fn put_precompressed_if_absent(
        &self,
        key: &str,
        raw_source: &Path,
        prepared_source: Option<&Path>,
        precompression_attempted: bool,
        raw_bytes: u64,
    ) -> Result<bool, StorageError> {
        validate_object_key(key)?;
        if !precompression_attempted {
            let raw_metadata = fs::symlink_metadata(raw_source).map_err(StorageError::Io)?;
            if raw_metadata.len() < self.minimum_bytes {
                return self.inner.put_if_absent(key, raw_source);
            }
            // Skip re-compressing and re-uploading immutable CAS blobs that are
            // already durable in either raw or compressed form.
            if self.contains(key)? {
                return Ok(false);
            }
            return self
                .put_precompressed(key, raw_source, None, false, raw_bytes)
                .map(|_| true);
        }
        if let Some(prepared_source) = prepared_source {
            let prepared = fs::symlink_metadata(prepared_source).map_err(StorageError::Io)?;
            if !prepared.file_type().is_file() {
                return Err(StorageError::SourceNotRegularFile(
                    prepared_source.to_owned(),
                ));
            }
            if prepared.len() >= raw_bytes {
                return Err(StorageError::Backend(
                    "prepared compressed object is not smaller than its raw source".into(),
                ));
            }
            // The compressed representation is itself an immutable CAS
            // object. Let the backend's conditional write decide the race so
            // GCS/S3-compatible stores avoid a separate HEAD request. A
            // legacy raw representation, when present, remains readable and
            // may be replaced by the compressed representation here.
            return self
                .inner
                .put_if_absent(&Self::compressed_key(key), prepared_source);
        }
        // A streaming compressor cannot currently express a conditional
        // request through every backend; avoid re-streaming existing blobs.
        if self.contains(key)? {
            return Ok(false);
        }
        self.put_precompressed(key, raw_source, None, true, raw_bytes)
            .map(|_| true)
    }

    fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
        validate_object_key(key)?;
        let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(source.to_owned()));
        }
        if metadata.len() < self.minimum_bytes {
            return self.inner.put(key, source);
        }
        let (temporary, compressed_bytes) = self.compress_file(source)?;
        let result = if compressed_bytes < metadata.len() {
            self.inner.put(&Self::compressed_key(key), &temporary)
        } else {
            self.inner.put(key, source)
        };
        let _ = fs::remove_file(&temporary);
        result.map(|_| metadata.len())
    }

    fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
        validate_object_key(key)?;
        let compressed = Self::temporary_path("compressed-fetch");
        match self.inner.get(&Self::compressed_key(key), &compressed) {
            Ok(_) => {
                if let Some(parent) = destination.parent() {
                    fs::create_dir_all(parent).map_err(StorageError::Io)?;
                }
                // Keep the decompressed staging file beside its destination.
                // The node state directory can be a separate PVC from /tmp,
                // and renaming a file across those filesystems returns EXDEV.
                let temporary = temp_sibling(destination);
                let result = (|| {
                    let input = File::open(&compressed).map_err(StorageError::Io)?;
                    let mut decoder = zstd::stream::read::Decoder::new(input)
                        .map_err(|error| StorageError::Backend(error.to_string()))?;
                    let mut output = File::create(&temporary).map_err(StorageError::Io)?;
                    let bytes = copy_sparse(&mut decoder, &mut output).map_err(StorageError::Io)?;
                    output.sync_all().map_err(StorageError::Io)?;
                    drop(output);
                    fs::rename(&temporary, destination).map_err(StorageError::Io)?;
                    Ok(bytes)
                })();
                let _ = fs::remove_file(&temporary);
                let _ = fs::remove_file(&compressed);
                result
            }
            Err(StorageError::ObjectNotFound(_)) => {
                let _ = fs::remove_file(&compressed);
                self.inner.get(key, destination)
            }
            Err(error) => {
                let _ = fs::remove_file(&compressed);
                Err(error)
            }
        }
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        validate_object_key(key)?;
        let compressed_result = self.inner.delete(&Self::compressed_key(key));
        match compressed_result {
            Ok(()) | Err(StorageError::ObjectNotFound(_)) => self.inner.delete(key),
            Err(error) => Err(error),
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        validate_object_key_prefix(prefix)?;
        let compressed = self
            .inner
            .list(&Self::compressed_prefix(prefix))?
            .into_iter()
            .filter_map(|key| key.strip_prefix(Self::KEY_PREFIX).map(str::to_owned));
        let mut keys = compressed
            .chain(self.inner.list(prefix)?)
            .collect::<Vec<_>>();
        keys.sort();
        keys.dedup();
        Ok(keys)
    }
}

/// Filesystem implementation of [`ObjectStore`] for local development and
/// single-node migration. The same object keys can be used by an OSS adapter.
#[derive(Clone, Debug)]
pub struct FilesystemObjectStore {
    root: PathBuf,
    sync_on_get: bool,
}

impl FilesystemObjectStore {
    /// Creates an object store rooted at `root` with full `fsync` on both
    /// `put` and `get`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            sync_on_get: true,
        }
    }

    /// Creates a high-performance local-dev object store rooted at `root` that
    /// keeps `put` durable (`fsync`) while skipping redundant `fsync` on `get`
    /// so APFS/XFS/Btrfs `reflink` restores complete in sub-millisecond time.
    #[must_use]
    pub fn new_local_fast(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            sync_on_get: false,
        }
    }

    /// Returns the object root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn object_path(&self, key: &str) -> Result<PathBuf, StorageError> {
        validate_object_key(key)?;
        Ok(self.root.join(key))
    }
}

impl ObjectStore for FilesystemObjectStore {
    fn contains(&self, key: &str) -> Result<bool, StorageError> {
        Ok(self.object_path(key)?.is_file())
    }

    fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
        let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(source.to_owned()));
        }
        let destination = self.object_path(key)?;
        copy_atomic(source, &destination)?;
        Ok(metadata.len())
    }

    fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
        let source = self.object_path(key)?;
        let metadata = fs::metadata(&source).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                StorageError::ObjectNotFound(key.to_owned())
            } else {
                StorageError::Io(error)
            }
        })?;
        copy_atomic_with_sync(&source, destination, self.sync_on_get)?;
        Ok(metadata.len())
    }

    fn supports_range_get(&self) -> bool {
        true
    }

    fn get_range(&self, key: &str, offset: u64, length: u64) -> Result<Vec<u8>, StorageError> {
        let path = self.object_path(key)?;
        let file = File::open(&path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                StorageError::ObjectNotFound(key.to_owned())
            } else {
                StorageError::Io(error)
            }
        })?;
        let file_len = file.metadata().map_err(StorageError::Io)?.len();
        let end = offset
            .checked_add(length)
            .ok_or_else(|| StorageError::Backend("object range offset overflow".into()))?;
        if end > file_len {
            return Err(StorageError::Backend(format!(
                "object range [{offset}..{end}) exceeds object length {file_len} for key {key}"
            )));
        }
        if length == 0 {
            return Ok(Vec::new());
        }
        let expected_len = usize::try_from(length)
            .map_err(|_| StorageError::Backend("object range length exceeds usize".into()))?;
        let mut buf = vec![0_u8; expected_len];
        #[cfg(unix)]
        file.read_exact_at(&mut buf, offset)
            .map_err(StorageError::Io)?;
        #[cfg(not(unix))]
        {
            let mut file = file;
            file.seek(SeekFrom::Start(offset))
                .map_err(StorageError::Io)?;
            file.read_exact(&mut buf).map_err(StorageError::Io)?;
        }
        Ok(buf)
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        let path = self.object_path(key)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(StorageError::Io(error)),
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        validate_object_key_prefix(prefix)?;
        let root = self.root.join(prefix);
        let mut keys = Vec::new();
        list_files(&self.root, &root, &mut keys)?;
        keys.sort();
        Ok(keys)
    }
}

/// S3-compatible remote object store used by cloud workers.
///
/// The synchronous [`ObjectStore`] contract is kept for the Firecracker
/// lifecycle by reusing one shared Tokio runtime and one pooled async `reqwest`
/// HTTP client (inside `rust-s3`) across the lifetime of this store and its
/// clones. AWS S3, AWS S3 Express One Zone (virtual-hosted style), OSS,
/// `MinIO`, and other S3-compatible services are supported. Small conditional
/// writes use `If-None-Match: *` directly without a prior `HEAD` probe, large
/// blobs use bounded concurrent multipart uploads, and large immutable blobs
/// use bounded concurrent striped range downloads.
#[derive(Clone, Debug)]
pub struct S3ObjectStore {
    bucket: Arc<s3::Bucket>,
    runtime: Arc<Runtime>,
    concurrent_downloads: usize,
}

struct S3ChannelAsyncReader {
    receiver: tokio::sync::mpsc::Receiver<io::Result<bytes::Bytes>>,
    pending: bytes::Bytes,
}

impl tokio::io::AsyncRead for S3ChannelAsyncReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        loop {
            if !self.pending.is_empty() {
                let to_copy = self.pending.len().min(buf.remaining());
                buf.put_slice(&self.pending.split_to(to_copy));
                return std::task::Poll::Ready(Ok(()));
            }
            match self.receiver.poll_recv(cx) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(None) => return std::task::Poll::Ready(Ok(())),
                std::task::Poll::Ready(Some(Err(error))) => {
                    return std::task::Poll::Ready(Err(error));
                }
                std::task::Poll::Ready(Some(Ok(chunk))) => {
                    self.pending = chunk;
                }
            }
        }
    }
}

#[cfg(unix)]
struct PwriteAsyncWriter {
    file: Arc<File>,
    offset: u64,
    written: u64,
}

#[cfg(unix)]
impl tokio::io::AsyncWrite for PwriteAsyncWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.file.write_all_at(buf, self.offset) {
            Ok(()) => {
                let len = buf.len() as u64;
                self.offset = self.offset.saturating_add(len);
                self.written = self.written.saturating_add(len);
                std::task::Poll::Ready(Ok(buf.len()))
            }
            Err(error) => std::task::Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl S3ObjectStore {
    const MULTIPART_CONCURRENCY: usize = 4;

    /// Creates an S3-compatible store from endpoint, bucket, and credentials.
    ///
    /// When credentials are omitted, rust-s3 resolves its AWS-compatible
    /// environment, web-identity, shared-profile, and (with the
    /// `http-credentials` feature) container metadata credential chain. A
    /// cloud provider's native workload identity is supported only when it
    /// exposes one of those AWS-compatible sources. GCP Workload Identity
    /// does not by itself produce S3 credentials for this adapter.
    ///
    /// Endpoints whose host contains `s3express-` (AWS S3 Express One Zone
    /// directory buckets) use virtual-hosted-style addressing; all other
    /// endpoints use path-style addressing for compatibility with `MinIO`,
    /// `S3Mock`, custom endpoints, and regional AWS S3 endpoints.
    ///
    /// # Errors
    ///
    /// Returns an error when the endpoint, bucket, credentials, region, or
    /// Tokio runtime cannot be initialized.
    pub fn new(
        endpoint: &str,
        bucket: &str,
        region: &str,
        access_key: Option<&str>,
        secret_key: Option<&str>,
        session_token: Option<&str>,
    ) -> Result<Self, StorageError> {
        if endpoint.trim().is_empty() || bucket.trim().is_empty() {
            return Err(StorageError::Backend(
                "remote object store endpoint and bucket must not be empty".into(),
            ));
        }
        let endpoint = endpoint.trim_end_matches('/').to_owned();
        let use_path_style = !Self::is_s3_express_endpoint(&endpoint);
        let region = s3::Region::Custom {
            region: region.to_owned(),
            endpoint,
        };
        let credentials = match (access_key, secret_key) {
            (Some(access_key), Some(secret_key)) => s3::creds::Credentials::new(
                Some(access_key),
                Some(secret_key),
                None,
                session_token,
                None,
            ),
            (None, None) => s3::creds::Credentials::default(),
            (Some(_), None) | (None, Some(_)) => {
                return Err(StorageError::Backend(
                    "object-store access and secret keys must be provided together".into(),
                ));
            }
        }
        .map_err(|error| StorageError::Backend(error.to_string()))?;
        let runtime =
            Arc::new(Runtime::new().map_err(|error| StorageError::Backend(error.to_string()))?);
        let bucket = s3::Bucket::new(bucket, region, credentials)
            .map_err(|error| StorageError::Backend(error.to_string()))?;
        let bucket = if use_path_style {
            bucket.with_path_style()
        } else {
            bucket
        };
        Ok(Self {
            bucket: Arc::new(*bucket),
            runtime,
            concurrent_downloads: DEFAULT_S3_CONCURRENT_DOWNLOADS,
        })
    }

    /// Configures maximum concurrent striped range downloads used by [`ObjectStore::get`]
    /// for large immutable blobs. Values below 1 are clamped to 1.
    #[must_use]
    pub fn with_concurrent_downloads(mut self, concurrent_downloads: usize) -> Self {
        self.concurrent_downloads = concurrent_downloads.max(1);
        self
    }

    /// Returns the configured maximum concurrent download stripes for large blobs.
    #[must_use]
    pub fn concurrent_downloads(&self) -> usize {
        self.concurrent_downloads
    }

    fn endpoint_host(endpoint: &str) -> &str {
        let without_scheme = endpoint
            .split_once("://")
            .map_or(endpoint, |(_, rest)| rest);
        let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority
            .rsplit_once('@')
            .map_or(authority, |(_, rest)| rest);
        if host_port.starts_with('[') {
            host_port
                .split_once(']')
                .map_or(host_port, |(ipv6, _)| ipv6)
                .trim_start_matches('[')
        } else {
            host_port
                .split_once(':')
                .map_or(host_port, |(host, _)| host)
        }
    }

    fn is_s3_express_endpoint(endpoint: &str) -> bool {
        Self::endpoint_host(endpoint)
            .to_ascii_lowercase()
            .contains("s3express-")
    }

    fn check_status(status: u16, operation: &str) -> Result<(), StorageError> {
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(StorageError::Backend(format!(
                "S3 {operation} returned HTTP status {status}"
            )))
        }
    }

    fn is_not_found_error(error: &s3::error::S3Error) -> bool {
        matches!(error, s3::error::S3Error::HttpFailWithBody(404, _))
    }

    fn is_precondition_failed_error(error: &s3::error::S3Error) -> bool {
        match error {
            s3::error::S3Error::HttpFailWithBody(412, _) => true,
            s3::error::S3Error::HttpFailWithBody(_, body) => {
                body.contains("<Code>PreconditionFailed</Code>")
            }
            _ => false,
        }
    }

    async fn read_multipart_chunk(file: &mut tokio::fs::File) -> Result<Vec<u8>, StorageError> {
        use tokio::io::AsyncReadExt;

        let mut chunk = Vec::with_capacity(s3::bucket::CHUNK_SIZE);
        let mut limited = file.take(s3::bucket::CHUNK_SIZE as u64);
        limited
            .read_to_end(&mut chunk)
            .await
            .map_err(StorageError::Io)?;
        Ok(chunk)
    }

    fn put_multipart(
        &self,
        key: &str,
        source: &Path,
        conditional: bool,
    ) -> Result<bool, StorageError> {
        let bucket = Arc::clone(&self.bucket);
        let key = key.to_owned();
        let source = source.to_owned();
        self.runtime.block_on(async move {
            let message = bucket
                .initiate_multipart_upload(&key, "application/octet-stream")
                .await
                .map_err(|error| StorageError::Backend(error.to_string()))?;
            let upload_path = message.key;
            let upload_id = message.upload_id;
            let result: Result<bool, StorageError> = async {
                let mut file = tokio::fs::File::open(&source)
                    .await
                    .map_err(StorageError::Io)?;
                let mut next_part = 1_u32;
                let mut uploaded_parts = Vec::new();
                let mut in_flight = tokio::task::JoinSet::new();
                loop {
                    while in_flight.len() >= Self::MULTIPART_CONCURRENCY {
                        if let Some(joined) = in_flight.join_next().await {
                            let part = joined.map_err(|error| {
                                StorageError::Backend(format!(
                                    "S3 multipart upload task failed: {error}"
                                ))
                            })??;
                            uploaded_parts.push(part);
                        }
                    }
                    let chunk = Self::read_multipart_chunk(&mut file).await?;
                    if chunk.is_empty() {
                        break;
                    }
                    let part_number = next_part;
                    next_part = next_part.checked_add(1).ok_or_else(|| {
                        StorageError::Backend("S3 multipart part count overflow".into())
                    })?;
                    let bucket = Arc::clone(&bucket);
                    let path = upload_path.clone();
                    let upload_id = upload_id.clone();
                    in_flight.spawn(async move {
                        bucket
                            .put_multipart_chunk(
                                chunk,
                                &path,
                                part_number,
                                &upload_id,
                                "application/octet-stream",
                            )
                            .await
                            .map_err(|error| StorageError::Backend(error.to_string()))
                    });
                }
                while let Some(joined) = in_flight.join_next().await {
                    let part = joined.map_err(|error| {
                        StorageError::Backend(format!("S3 multipart upload task failed: {error}"))
                    })??;
                    uploaded_parts.push(part);
                }
                if uploaded_parts.is_empty() {
                    return Err(StorageError::Backend(
                        "S3 multipart upload source became empty".into(),
                    ));
                }
                uploaded_parts.sort_by_key(|part| part.part_number);
                let complete_response = if conditional {
                    let mut complete_bucket = (*bucket).clone();
                    complete_bucket.add_header("if-none-match", "*");
                    complete_bucket
                        .complete_multipart_upload(&upload_path, &upload_id, uploaded_parts)
                        .await
                } else {
                    bucket
                        .complete_multipart_upload(&upload_path, &upload_id, uploaded_parts)
                        .await
                };
                match complete_response {
                    Ok(response) => match response.status_code() {
                        200..=299 => Ok(true),
                        412 if conditional => Ok(false),
                        status => Err(StorageError::Backend(format!(
                            "S3 complete multipart upload returned HTTP status {status}"
                        ))),
                    },
                    Err(error) if conditional && Self::is_precondition_failed_error(&error) => {
                        Ok(false)
                    }
                    Err(error) => Err(StorageError::Backend(error.to_string())),
                }
            }
            .await;
            if !matches!(result, Ok(true)) {
                let _ = bucket.abort_upload(&upload_path, &upload_id).await;
            }
            result
        })
    }

    #[cfg(unix)]
    async fn download_large_object_striped(
        bucket: Arc<s3::Bucket>,
        key: String,
        destination: PathBuf,
        total_size: u64,
        concurrency: usize,
    ) -> Result<u64, StorageError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&destination)
            .map_err(StorageError::Io)?;
        file.set_len(total_size).map_err(StorageError::Io)?;
        let file = Arc::new(file);

        let mut stripes = Vec::new();
        let mut offset = 0_u64;
        while offset < total_size {
            let len = (total_size - offset).min(S3_PARALLEL_DOWNLOAD_STRIPE_BYTES);
            stripes.push((offset, len));
            offset += len;
        }
        let stripes = Arc::new(stripes);
        let next_stripe = Arc::new(AtomicUsize::new(0));
        let workers = concurrency.min(stripes.len()).max(1);
        let mut join_set = tokio::task::JoinSet::new();

        for _ in 0..workers {
            let bucket = Arc::clone(&bucket);
            let key = key.clone();
            let file = Arc::clone(&file);
            let stripes = Arc::clone(&stripes);
            let next_stripe = Arc::clone(&next_stripe);
            join_set.spawn(async move {
                loop {
                    let idx = next_stripe.fetch_add(1, Ordering::Relaxed);
                    let Some(&(start, expected_len)) = stripes.get(idx) else {
                        break;
                    };
                    let end_inclusive = start + expected_len - 1;
                    let mut writer = PwriteAsyncWriter {
                        file: Arc::clone(&file),
                        offset: start,
                        written: 0,
                    };
                    let status = match bucket
                        .get_object_range_to_writer(&key, start, Some(end_inclusive), &mut writer)
                        .await
                    {
                        Ok(status) => status,
                        Err(error) if Self::is_not_found_error(&error) => {
                            return Err(StorageError::ObjectNotFound(key));
                        }
                        Err(error) => return Err(StorageError::Backend(error.to_string())),
                    };
                    if status == 404 {
                        return Err(StorageError::ObjectNotFound(key));
                    }
                    if status != 200 && status != 206 {
                        return Err(StorageError::Backend(format!(
                            "S3 striped read [{start}..={end_inclusive}] returned HTTP status {status}"
                        )));
                    }
                    if writer.written != expected_len {
                        return Err(StorageError::Backend(format!(
                            "S3 striped read [{start}..+{expected_len}) returned {} bytes",
                            writer.written
                        )));
                    }
                }
                Ok::<(), StorageError>(())
            });
        }

        while let Some(joined) = join_set.join_next().await {
            let task_result = joined.map_err(|error| {
                StorageError::Backend(format!("S3 download task failed: {error}"))
            })?;
            task_result?;
        }

        file.sync_all().map_err(StorageError::Io)?;
        Ok(total_size)
    }
}

impl ObjectStore for S3ObjectStore {
    fn contains(&self, key: &str) -> Result<bool, StorageError> {
        validate_object_key(key)?;
        let bucket = Arc::clone(&self.bucket);
        let key = key.to_owned();
        self.runtime.block_on(async move {
            match bucket.head_object(&key).await {
                Ok((_, 200..=299)) => Ok(true),
                Ok((_, 404)) => Ok(false),
                Ok((_, status)) => Err(StorageError::Backend(format!(
                    "S3 head returned HTTP status {status}"
                ))),
                Err(error) if Self::is_not_found_error(&error) => Ok(false),
                Err(error) => Err(StorageError::Backend(error.to_string())),
            }
        })
    }

    fn put_if_absent(&self, key: &str, source: &Path) -> Result<bool, StorageError> {
        validate_object_key(key)?;
        let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(source.to_owned()));
        }
        if metadata.len() >= s3::bucket::CHUNK_SIZE as u64 {
            // S3 multipart uploads only evaluate `If-None-Match: *` during
            // `CompleteMultipartUpload`. Probe once via the pooled connection
            // so already-durable large blobs skip redundant multi-megabyte
            // uploads, while still applying `If-None-Match: *` on completion
            // to resolve concurrent writer races atomically.
            if self.contains(key)? {
                return Ok(false);
            }
            self.put_multipart(key, source, true)
        } else {
            let bytes = fs::read(source).map_err(StorageError::Io)?;
            let mut conditional_bucket = (*self.bucket).clone();
            conditional_bucket.add_header("if-none-match", "*");
            let key = key.to_owned();
            self.runtime.block_on(async move {
                match conditional_bucket.put_object(&key, &bytes).await {
                    Ok(response) => match response.status_code() {
                        200..=299 => Ok(true),
                        412 => Ok(false),
                        status => Err(StorageError::Backend(format!(
                            "S3 conditional put returned HTTP status {status}"
                        ))),
                    },
                    Err(error) if Self::is_precondition_failed_error(&error) => Ok(false),
                    Err(error) => Err(StorageError::Backend(error.to_string())),
                }
            })
        }
    }

    fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
        validate_object_key(key)?;
        let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(source.to_owned()));
        }
        if metadata.len() >= s3::bucket::CHUNK_SIZE as u64 {
            self.put_multipart(key, source, false)?;
        } else {
            let bytes = fs::read(source).map_err(StorageError::Io)?;
            let bucket = Arc::clone(&self.bucket);
            let key = key.to_owned();
            self.runtime.block_on(async move {
                let response = bucket
                    .put_object(&key, &bytes)
                    .await
                    .map_err(|error| StorageError::Backend(error.to_string()))?;
                Self::check_status(response.status_code(), "put")
            })?;
        }
        Ok(metadata.len())
    }

    fn supports_streaming_put(&self) -> bool {
        true
    }

    fn put_reader(&self, key: &str, reader: Box<dyn Read + Send>) -> Result<u64, StorageError> {
        validate_object_key(key)?;
        let (sender, receiver) = tokio::sync::mpsc::channel::<io::Result<bytes::Bytes>>(8);
        std::thread::scope(|scope| {
            let producer = scope.spawn(move || -> io::Result<u64> {
                let mut reader = reader;
                with_io_buf(|buffer| {
                    let mut bytes = 0_u64;
                    loop {
                        match reader.read(buffer) {
                            Ok(0) => break,
                            Ok(read) => {
                                if sender
                                    .blocking_send(Ok(bytes::Bytes::copy_from_slice(
                                        &buffer[..read],
                                    )))
                                    .is_err()
                                {
                                    return Err(io::Error::new(
                                        io::ErrorKind::BrokenPipe,
                                        "S3 upload closed",
                                    ));
                                }
                                bytes = bytes.saturating_add(read as u64);
                            }
                            Err(error) => {
                                let _ = sender.blocking_send(Err(io::Error::new(
                                    error.kind(),
                                    error.to_string(),
                                )));
                                return Err(error);
                            }
                        }
                    }
                    Ok(bytes)
                })
            });
            let bucket = Arc::clone(&self.bucket);
            let key = key.to_owned();
            let upload_result = self.runtime.block_on(async move {
                let mut async_reader = S3ChannelAsyncReader {
                    receiver,
                    pending: bytes::Bytes::new(),
                };
                let response = bucket
                    .put_object_stream_builder(&key)
                    .with_max_concurrent_chunks(Self::MULTIPART_CONCURRENCY)
                    .execute_stream(&mut async_reader)
                    .await
                    .map_err(|error| StorageError::Backend(error.to_string()))?;
                Self::check_status(response.status_code(), "streaming put")?;
                Ok::<_, StorageError>(response.uploaded_bytes() as u64)
            });
            let producer_result = producer
                .join()
                .map_err(|_| StorageError::Backend("S3 streaming producer panicked".into()))?;
            match (upload_result, producer_result) {
                (Ok(uploaded), Ok(streamed)) => Ok(streamed.max(uploaded)),
                (_, Err(io_err)) if io_err.kind() != io::ErrorKind::BrokenPipe => {
                    Err(StorageError::Io(io_err))
                }
                (Err(upload_err), _) => Err(upload_err),
                (Ok(_), Err(io_err)) => Err(StorageError::Io(io_err)),
            }
        })
    }

    fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
        validate_object_key(key)?;
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(StorageError::Io)?;
        }
        let temporary = destination.with_extension(format!(
            "s3-{}",
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let bucket = Arc::clone(&self.bucket);
        let key = key.to_owned();
        let temporary_for_async = temporary.clone();
        let concurrent_downloads = self.concurrent_downloads;
        let result = self.runtime.block_on(async move {
            #[cfg(unix)]
            if concurrent_downloads > 1 && key.contains("blobs/") {
                match bucket.head_object(&key).await {
                    Ok((head, 200..=299)) => {
                        let total_size = head
                            .content_length
                            .and_then(|len| u64::try_from(len).ok())
                            .unwrap_or(0);
                        if total_size >= S3_PARALLEL_DOWNLOAD_STRIPE_BYTES.saturating_mul(2) {
                            return Self::download_large_object_striped(
                                bucket,
                                key,
                                temporary_for_async,
                                total_size,
                                concurrent_downloads,
                            )
                            .await;
                        }
                    }
                    Ok((_, 404)) => {
                        return Err(StorageError::ObjectNotFound(key));
                    }
                    Err(error) if Self::is_not_found_error(&error) => {
                        return Err(StorageError::ObjectNotFound(key));
                    }
                    Ok(_) | Err(_) => {}
                }
            }
            let _ = concurrent_downloads;
            let mut file = tokio::fs::File::create(&temporary_for_async)
                .await
                .map_err(StorageError::Io)?;
            let status = match bucket.get_object_to_writer(&key, &mut file).await {
                Ok(status) => status,
                Err(error) if Self::is_not_found_error(&error) => {
                    return Err(StorageError::ObjectNotFound(key));
                }
                Err(error) => return Err(StorageError::Backend(error.to_string())),
            };
            if status == 404 {
                return Err(StorageError::ObjectNotFound(key));
            }
            Self::check_status(status, "get")?;
            file.sync_all().await.map_err(StorageError::Io)?;
            let size = file.metadata().await.map_err(StorageError::Io)?.len();
            Ok::<_, StorageError>(size)
        });
        match result {
            Ok(size) => {
                fs::rename(&temporary, destination).map_err(StorageError::Io)?;
                Ok(size)
            }
            Err(error) => {
                let _ = fs::remove_file(&temporary);
                Err(error)
            }
        }
    }

    fn supports_range_get(&self) -> bool {
        true
    }

    fn get_range(&self, key: &str, offset: u64, length: u64) -> Result<Vec<u8>, StorageError> {
        validate_object_key(key)?;
        if length == 0 {
            return Ok(Vec::new());
        }
        let end_inclusive = offset
            .checked_add(length - 1)
            .ok_or_else(|| StorageError::Backend("S3 range offset overflow".into()))?;
        let expected_len = usize::try_from(length)
            .map_err(|_| StorageError::Backend("S3 range length exceeds usize".into()))?;
        let bucket = Arc::clone(&self.bucket);
        let key = key.to_owned();
        self.runtime.block_on(async move {
            let mut buf = Vec::with_capacity(expected_len);
            let status = match bucket
                .get_object_range_to_writer(&key, offset, Some(end_inclusive), &mut buf)
                .await
            {
                Ok(status) => status,
                Err(error) if Self::is_not_found_error(&error) => {
                    return Err(StorageError::ObjectNotFound(key));
                }
                Err(error) => return Err(StorageError::Backend(error.to_string())),
            };
            if status == 404 {
                return Err(StorageError::ObjectNotFound(key));
            }
            if status != 200 && status != 206 {
                return Err(StorageError::Backend(format!(
                    "S3 range get returned HTTP status {status}"
                )));
            }
            if buf.len() != expected_len {
                return Err(StorageError::Backend(format!(
                    "S3 range get [{offset}..={end_inclusive}] returned {} bytes, expected {expected_len}",
                    buf.len()
                )));
            }
            Ok(buf)
        })
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        validate_object_key(key)?;
        let bucket = Arc::clone(&self.bucket);
        let key = key.to_owned();
        self.runtime.block_on(async move {
            match bucket.delete_object(&key).await {
                Ok(response) if response.status_code() == 404 => Ok(()),
                Ok(response) => Self::check_status(response.status_code(), "delete"),
                Err(error) if Self::is_not_found_error(&error) => Ok(()),
                Err(error) => Err(StorageError::Backend(error.to_string())),
            }
        })
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        validate_object_key_prefix(prefix)?;
        let bucket = Arc::clone(&self.bucket);
        let prefix = prefix.to_owned();
        let mut keys: Vec<String> = self.runtime.block_on(async move {
            let pages = bucket
                .list(prefix, None)
                .await
                .map_err(|error| StorageError::Backend(error.to_string()))?;
            Ok::<_, StorageError>(
                pages
                    .into_iter()
                    .flat_map(|page| page.contents.into_iter().map(|object| object.key))
                    .collect(),
            )
        })?;
        keys.sort();
        Ok(keys)
    }
}

/// Native Google Cloud Storage object store.
///
/// This adapter uses the official Google Cloud Rust client and Application
/// Default Credentials. In GKE, the recommended credential source is
/// Workload Identity. Unlike the S3-compatible adapter, it does not require
/// HMAC keys or an S3 credential bridge. The synchronous [`ObjectStore`]
/// contract is kept for the Firecracker lifecycle by reusing one Tokio
/// runtime and one pooled GCS client for the lifetime of this store.
#[derive(Debug)]
pub struct GcsObjectStore {
    bucket: String,
    runtime: Runtime,
    storage: Storage,
    control: StorageControl,
    concurrent_downloads: usize,
}

struct GcsChannelSource {
    receiver: tokio::sync::mpsc::Receiver<io::Result<bytes::Bytes>>,
}

impl StreamingSource for GcsChannelSource {
    type Error = io::Error;

    async fn next(&mut self) -> Option<Result<bytes::Bytes, Self::Error>> {
        loop {
            match self.receiver.recv().await {
                Some(Ok(bytes)) if bytes.is_empty() => {}
                other => return other,
            }
        }
    }
}

impl GcsObjectStore {
    /// Creates a native GCS store using ADC and the given endpoint.
    ///
    /// The endpoint normally is `https://storage.googleapis.com`. The bucket
    /// is addressed as `projects/_/buckets/{bucket}`, so no project id is
    /// needed by the worker.
    ///
    /// # Errors
    ///
    /// Returns an error when the endpoint, bucket, Tokio runtime, or ADC
    /// client cannot be initialized.
    pub fn new(endpoint: &str, bucket: &str) -> Result<Self, StorageError> {
        if endpoint.trim().is_empty() || bucket.trim().is_empty() {
            return Err(StorageError::Backend(
                "GCS endpoint and bucket must not be empty".into(),
            ));
        }
        validate_component(bucket)?;
        let endpoint = endpoint.trim_end_matches('/').to_owned();
        let runtime = Runtime::new().map_err(|error| StorageError::Backend(error.to_string()))?;
        let (storage, control) = runtime.block_on(async {
            let storage = Storage::builder()
                .with_endpoint(endpoint.clone())
                .build()
                .await
                .map_err(|error| StorageError::Backend(error.to_string()))?;
            let control = StorageControl::builder()
                .with_endpoint(endpoint)
                .build()
                .await
                .map_err(|error| StorageError::Backend(error.to_string()))?;
            Ok::<_, StorageError>((storage, control))
        })?;
        Ok(Self {
            bucket: format!("projects/_/buckets/{bucket}"),
            runtime,
            storage,
            control,
            concurrent_downloads: DEFAULT_GCS_CONCURRENT_DOWNLOADS,
        })
    }

    /// Configures maximum concurrent striped range downloads used by [`ObjectStore::get`]
    /// for large immutable blobs. Values below 1 are clamped to 1.
    #[must_use]
    pub fn with_concurrent_downloads(mut self, concurrent_downloads: usize) -> Self {
        self.concurrent_downloads = concurrent_downloads.max(1);
        self
    }

    /// Returns the configured maximum concurrent download stripes for large blobs.
    #[must_use]
    pub fn concurrent_downloads(&self) -> usize {
        self.concurrent_downloads
    }

    #[cfg(unix)]
    async fn download_large_object_striped(
        client: Storage,
        bucket: String,
        key: String,
        destination: PathBuf,
        total_size: u64,
        concurrency: usize,
    ) -> Result<u64, StorageError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&destination)
            .map_err(StorageError::Io)?;
        file.set_len(total_size).map_err(StorageError::Io)?;
        let file = Arc::new(file);

        let mut stripes = Vec::new();
        let mut offset = 0_u64;
        while offset < total_size {
            let len = (total_size - offset).min(GCS_PARALLEL_DOWNLOAD_STRIPE_BYTES);
            stripes.push((offset, len));
            offset += len;
        }
        let stripes = Arc::new(stripes);
        let next_stripe = Arc::new(AtomicUsize::new(0));
        let workers = concurrency.min(stripes.len()).max(1);
        let mut join_set = tokio::task::JoinSet::new();

        for _ in 0..workers {
            let client = client.clone();
            let bucket = bucket.clone();
            let key = key.clone();
            let file = Arc::clone(&file);
            let stripes = Arc::clone(&stripes);
            let next_stripe = Arc::clone(&next_stripe);
            join_set.spawn(async move {
                loop {
                    let idx = next_stripe.fetch_add(1, Ordering::Relaxed);
                    let Some(&(start, expected_len)) = stripes.get(idx) else {
                        break;
                    };
                    let mut response = client
                        .read_object(bucket.clone(), key.clone())
                        .set_read_range(ReadRange::segment(start, expected_len))
                        .send()
                        .await
                        .map_err(|error| {
                            if Self::is_not_found(&error) {
                                StorageError::ObjectNotFound(key.clone())
                            } else {
                                StorageError::Backend(error.to_string())
                            }
                        })?;
                    let mut write_offset = start;
                    let mut written = 0_u64;
                    while let Some(chunk) = response.next().await {
                        let chunk =
                            chunk.map_err(|error| StorageError::Backend(error.to_string()))?;
                        file.write_all_at(&chunk, write_offset)
                            .map_err(StorageError::Io)?;
                        let chunk_len = u64::try_from(chunk.len()).map_err(|_| {
                            StorageError::Backend("GCS stripe chunk length overflow".into())
                        })?;
                        write_offset += chunk_len;
                        written += chunk_len;
                    }
                    if written != expected_len {
                        return Err(StorageError::Backend(format!(
                            "GCS striped read [{start}..+{expected_len}) returned {written} bytes"
                        )));
                    }
                }
                Ok::<(), StorageError>(())
            });
        }

        while let Some(joined) = join_set.join_next().await {
            let task_result = joined.map_err(|error| {
                StorageError::Backend(format!("GCS download task failed: {error}"))
            })?;
            task_result?;
        }

        file.sync_all().map_err(StorageError::Io)?;
        Ok(total_size)
    }

    fn object_name(key: &str) -> Result<&str, StorageError> {
        validate_object_key(key)?;
        Ok(key)
    }

    fn is_not_found(error: &google_cloud_storage::Error) -> bool {
        if error
            .status()
            .is_some_and(|status| status.code == GcsRpcCode::NotFound)
        {
            return true;
        }
        if error.http_status_code() == Some(404) {
            return true;
        }
        let message = error.to_string().to_ascii_lowercase();
        message.contains("not_found")
            || message.contains("not found")
            || message.contains("no such object")
            || message.contains("code=5")
            || message.contains("404")
    }

    fn is_precondition_failed(error: &google_cloud_storage::Error) -> bool {
        if error.status().is_some_and(|status| {
            matches!(
                status.code,
                GcsRpcCode::FailedPrecondition | GcsRpcCode::AlreadyExists
            )
        }) {
            return true;
        }
        if error.http_status_code() == Some(412) {
            return true;
        }
        let message = error.to_string().to_ascii_lowercase();
        message.contains("412")
            || message.contains("failed_precondition")
            || message.contains("precondition")
            || message.contains("conditionnotmet")
    }
}

impl ObjectStore for GcsObjectStore {
    fn contains(&self, key: &str) -> Result<bool, StorageError> {
        let key = Self::object_name(key)?.to_owned();
        let client = self.control.clone();
        let bucket = self.bucket.clone();
        self.runtime.block_on(async move {
            match client
                .get_object()
                .set_bucket(bucket)
                .set_object(key)
                .send()
                .await
            {
                Ok(_) => Ok(true),
                Err(error) if Self::is_not_found(&error) => Ok(false),
                Err(error) => Err(StorageError::Backend(error.to_string())),
            }
        })
    }

    fn put_if_absent(&self, key: &str, source: &Path) -> Result<bool, StorageError> {
        let key = Self::object_name(key)?.to_owned();
        let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(source.to_owned()));
        }
        let source = source.to_owned();
        let client = self.storage.clone();
        let bucket = self.bucket.clone();
        let result = self.runtime.block_on(async move {
            let file = tokio::fs::File::open(source)
                .await
                .map_err(StorageError::Io)?;
            Box::pin(
                client
                    .write_object(bucket, key, file)
                    .set_if_generation_match(0)
                    .send_unbuffered(),
            )
            .await
            .map(|_| true)
            .map_err(|error| {
                if Self::is_precondition_failed(&error) {
                    StorageError::ObjectAlreadyExists
                } else {
                    StorageError::Backend(error.to_string())
                }
            })
        });
        match result {
            Ok(inserted) => Ok(inserted),
            Err(StorageError::ObjectAlreadyExists) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
        let key = Self::object_name(key)?;
        let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(source.to_owned()));
        }
        let source = source.to_owned();
        let payload_len = metadata.len();
        let client = self.storage.clone();
        let bucket = self.bucket.clone();
        self.runtime.block_on(async move {
            let file = tokio::fs::File::open(source)
                .await
                .map_err(StorageError::Io)?;
            Box::pin(client.write_object(bucket, key, file).send_unbuffered())
                .await
                .map_err(|error| StorageError::Backend(error.to_string()))
        })?;
        Ok(payload_len)
    }

    fn supports_streaming_put(&self) -> bool {
        true
    }

    fn put_reader(&self, key: &str, reader: Box<dyn Read + Send>) -> Result<u64, StorageError> {
        let key = Self::object_name(key)?.to_owned();
        let (sender, receiver) = tokio::sync::mpsc::channel::<io::Result<bytes::Bytes>>(8);
        std::thread::scope(|scope| {
            let producer = scope.spawn(move || -> io::Result<u64> {
                struct GcsStreamAbortGuard {
                    sender: tokio::sync::mpsc::Sender<io::Result<bytes::Bytes>>,
                    completed: bool,
                }
                impl Drop for GcsStreamAbortGuard {
                    fn drop(&mut self) {
                        if !self.completed {
                            let _ = self.sender.blocking_send(Err(io::Error::other(
                                "GCS streaming producer aborted unexpectedly",
                            )));
                        }
                    }
                }
                let mut abort_guard = GcsStreamAbortGuard {
                    sender: sender.clone(),
                    completed: false,
                };
                let mut reader = reader;
                let result: Result<u64, io::Error> = with_io_buf(|buffer| {
                    let mut bytes = 0_u64;
                    loop {
                        let read = reader.read(buffer)?;
                        if read == 0 {
                            break;
                        }
                        sender
                            .blocking_send(Ok(bytes::Bytes::copy_from_slice(&buffer[..read])))
                            .map_err(|_| {
                                io::Error::new(io::ErrorKind::BrokenPipe, "GCS upload closed")
                            })?;
                        bytes = bytes.saturating_add(read as u64);
                    }
                    Ok(bytes)
                });
                abort_guard.completed = true;
                if let Err(error) = &result {
                    let _ = abort_guard
                        .sender
                        .blocking_send(Err(io::Error::new(error.kind(), error.to_string())));
                }
                result
            });
            let client = self.storage.clone();
            let bucket = self.bucket.clone();
            let result = self.runtime.block_on(async move {
                let source = GcsChannelSource { receiver };
                Box::pin(client.write_object(bucket, key, source).send_buffered())
                    .await
                    .map_err(|error| StorageError::Backend(error.to_string()))
            });
            let producer_result = producer
                .join()
                .map_err(|_| StorageError::Backend("GCS streaming producer panicked".into()))?
                .map_err(StorageError::Io)?;
            result.map(|_| producer_result)
        })
    }

    fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
        let key = Self::object_name(key)?.to_owned();
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(StorageError::Io)?;
        }
        let temporary = destination.with_extension(format!(
            "gcs-{}",
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let client = self.storage.clone();
        let control = self.control.clone();
        let bucket = self.bucket.clone();
        let temporary_for_async = temporary.clone();
        let concurrent_downloads = self.concurrent_downloads;
        let result = self.runtime.block_on(async move {
            #[cfg(unix)]
            if concurrent_downloads > 1 && key.contains("blobs/") {
                match control
                    .get_object()
                    .set_bucket(bucket.clone())
                    .set_object(key.clone())
                    .send()
                    .await
                {
                    Ok(object) => {
                        let total_size = u64::try_from(object.size).unwrap_or(0);
                        if total_size >= GCS_PARALLEL_DOWNLOAD_STRIPE_BYTES.saturating_mul(2) {
                            return Self::download_large_object_striped(
                                client,
                                bucket,
                                key,
                                temporary_for_async,
                                total_size,
                                concurrent_downloads,
                            )
                            .await;
                        }
                    }
                    Err(error) if Self::is_not_found(&error) => {
                        return Err(StorageError::ObjectNotFound(key));
                    }
                    Err(_) => {}
                }
            }
            let _ = (&control, concurrent_downloads);
            let mut response = client
                .read_object(bucket, key.clone())
                .send()
                .await
                .map_err(|error| {
                    if Self::is_not_found(&error) {
                        StorageError::ObjectNotFound(key)
                    } else {
                        StorageError::Backend(error.to_string())
                    }
                })?;
            let mut file = File::create(&temporary_for_async).map_err(StorageError::Io)?;
            let mut bytes = 0_u64;
            while let Some(chunk) = response.next().await {
                let chunk = chunk.map_err(|error| StorageError::Backend(error.to_string()))?;
                file.write_all(&chunk).map_err(StorageError::Io)?;
                bytes += chunk.len() as u64;
            }
            file.sync_all().map_err(StorageError::Io)?;
            Ok::<_, StorageError>(bytes)
        });
        match result {
            Ok(bytes) => {
                fs::rename(&temporary, destination).map_err(StorageError::Io)?;
                Ok(bytes)
            }
            Err(error) => {
                let _ = fs::remove_file(&temporary);
                Err(error)
            }
        }
    }

    fn supports_range_get(&self) -> bool {
        true
    }

    fn get_range(&self, key: &str, offset: u64, length: u64) -> Result<Vec<u8>, StorageError> {
        let key = Self::object_name(key)?.to_owned();
        if length == 0 {
            return Ok(Vec::new());
        }
        let expected_len = usize::try_from(length)
            .map_err(|_| StorageError::Backend("GCS range length exceeds usize".into()))?;
        let client = self.storage.clone();
        let bucket = self.bucket.clone();
        self.runtime.block_on(async move {
            let mut response = client
                .read_object(bucket, key.clone())
                .set_read_range(ReadRange::segment(offset, length))
                .send()
                .await
                .map_err(|error| {
                    if Self::is_not_found(&error) {
                        StorageError::ObjectNotFound(key)
                    } else {
                        StorageError::Backend(error.to_string())
                    }
                })?;
            let mut output = Vec::with_capacity(expected_len);
            while let Some(chunk) = response.next().await {
                let chunk = chunk.map_err(|error| StorageError::Backend(error.to_string()))?;
                output.extend_from_slice(&chunk);
            }
            if output.len() != expected_len {
                return Err(StorageError::Backend(format!(
                    "GCS range read [{offset}..+{length}) returned {} bytes, expected {expected_len}",
                    output.len()
                )));
            }
            Ok(output)
        })
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        let key = Self::object_name(key)?;
        let client = self.control.clone();
        let bucket = self.bucket.clone();
        self.runtime.block_on(async move {
            let result = client
                .delete_object()
                .set_bucket(bucket)
                .set_object(key)
                .send()
                .await;
            match result {
                Ok(()) => Ok(()),
                Err(error) if Self::is_not_found(&error) => Ok(()),
                Err(error) => Err(StorageError::Backend(error.to_string())),
            }
        })
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        validate_object_key_prefix(prefix)?;
        let client = self.control.clone();
        let bucket = self.bucket.clone();
        let prefix = prefix.to_owned();
        let mut keys = self.runtime.block_on(async move {
            let mut items = client
                .list_objects()
                .set_parent(bucket)
                .set_prefix(prefix)
                .by_item();
            let mut keys = Vec::new();
            while let Some(item) = items.next().await {
                let object = item.map_err(|error| StorageError::Backend(error.to_string()))?;
                keys.push(object.name);
            }
            Ok::<_, StorageError>(keys)
        })?;
        keys.sort();
        Ok(keys)
    }
}

/// Durable CAS and checkpoint-manifest operations over an [`ObjectStore`].
///
/// The adapter keeps the remote contract independent from HTTP and cloud SDKs.
/// A production OSS implementation only needs to implement [`ObjectStore`],
/// while the local `LayerStore` remains available for single-node operation.
#[derive(Clone, Debug)]
pub struct ObjectArtifactBackend<S> {
    store: S,
    known_remote: Option<Arc<LockFreeMap<Digest, u64>>>,
}

impl<S> ObjectArtifactBackend<S> {
    /// Wraps an object-store implementation.
    #[must_use]
    pub fn new(store: S) -> Self {
        Self {
            store,
            known_remote: None,
        }
    }

    /// Enables a process-local lock-free positive existence cache (`papaya`)
    /// per ADR-008. Digests confirmed durable by upload or fetch skip repeated
    /// remote probes and are invalidated on `remove_blob` or backend errors.
    #[must_use]
    pub fn with_positive_existence_cache(mut self) -> Self {
        self.known_remote = Some(Arc::new(LockFreeMap::new()));
        self
    }

    /// Returns the wrapped object store.
    #[must_use]
    pub fn store(&self) -> &S {
        &self.store
    }

    fn known_remote_bytes(&self, digest: &Digest) -> Option<u64> {
        self.known_remote
            .as_ref()
            .and_then(|cache| cache.pin().get(digest).copied())
    }

    fn mark_known_remote(&self, digest: &Digest, bytes: u64) {
        if let Some(cache) = &self.known_remote {
            cache.pin().insert(digest.clone(), bytes);
        }
    }

    fn invalidate_known_remote(&self, digest: &Digest) {
        if let Some(cache) = &self.known_remote {
            cache.pin().remove(digest);
        }
    }
}

/// Artifact operations required by a node-local cache and checkpoint runtime.
#[allow(clippy::missing_errors_doc)]
pub trait ArtifactBackend: Send + Sync + fmt::Debug {
    /// Returns `true` when this backend accepts durable remote writes (`publish_*`,
    /// `remove_*`, remote GC). Read-only peer-fallback backends without an upstream
    /// remote object store return `false`.
    fn supports_remote_writes(&self) -> bool {
        true
    }

    /// Publishes a content-addressed blob.
    fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError>;

    /// Publishes an immutable CAS blob whose digest and byte length were
    /// already verified by the caller.
    ///
    /// Backends that verify `source` by re-hashing in [`Self::publish_blob`]
    /// can override this to validate file metadata and skip a redundant
    /// SHA-256 pass.
    fn publish_verified_blob(
        &self,
        digest: &Digest,
        source: &Path,
        expected_bytes: u64,
    ) -> Result<BlobRef, StorageError> {
        let _ = expected_bytes;
        self.publish_blob(digest, source)
    }

    /// Fetches a blob into a local cache path.
    fn fetch_blob(&self, digest: &Digest, destination: &Path) -> Result<BlobRef, StorageError>;

    /// Reports whether this backend supports byte-range reads via [`Self::fetch_blob_range`].
    fn supports_range_fetch(&self) -> bool {
        false
    }

    /// Fetches `length` bytes starting at `offset` from raw CAS blob `digest`.
    fn fetch_blob_range(
        &self,
        digest: &Digest,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, StorageError> {
        let _ = (digest, offset, length);
        Err(StorageError::Backend("range fetch not supported".into()))
    }

    /// Fetches `length` bytes starting at `offset` from raw CAS blob `digest`
    /// and invokes `verify` on the returned bytes before accepting them.
    ///
    /// Multi-source backends (such as [`PeerFallbackBackend`]) override this to
    /// fail over automatically to the next peer or remote backend whenever a
    /// peer serves corrupted chunk bytes.
    fn fetch_blob_range_verified(
        &self,
        digest: &Digest,
        offset: u64,
        length: u64,
        verify: &mut dyn FnMut(&[u8]) -> Result<(), StorageError>,
    ) -> Result<Vec<u8>, StorageError> {
        let bytes = self.fetch_blob_range(digest, offset, length)?;
        verify(&bytes)?;
        Ok(bytes)
    }

    /// Publishes an immutable checkpoint manifest.
    fn publish_manifest(&self, manifest: &CheckpointManifest) -> Result<(), StorageError>;

    /// Returns the transport preparation threshold exposed by the underlying
    /// object store, when one is available.
    fn precompressed_minimum_bytes(&self) -> Option<u64> {
        None
    }

    /// Returns the zstd compression level exposed by the underlying object
    /// store when preparing transport bytes during CAS import.
    fn precompressed_level(&self) -> i32 {
        DEFAULT_COMPRESSION_LEVEL
    }

    /// Returns whether prepared transport bytes can be produced directly into
    /// the remote upload stream without a staging file.
    fn precompressed_streaming(&self) -> bool {
        false
    }

    /// Publishes all blobs and then commits the manifest as one checkpoint
    /// publication. Backends with a staging/lease primitive should override
    /// this method so remote GC cannot collect a blob between its upload and
    /// manifest commit.
    fn publish_checkpoint(
        &self,
        manifest: &CheckpointManifest,
        blobs: &[BlobUpload],
    ) -> Result<(), StorageError> {
        for blob in blobs {
            self.publish_blob(&blob.digest, &blob.source)?;
        }
        self.publish_manifest(manifest)
    }

    /// Fetches an immutable checkpoint manifest.
    fn fetch_manifest(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<CheckpointManifest, StorageError>;

    /// Removes one checkpoint manifest.
    fn remove_manifest(&self, sandbox_id: &str, checkpoint_id: &str) -> Result<(), StorageError>;

    /// Removes one content-addressed blob. Missing blobs are treated as
    /// already deleted.
    fn remove_blob(&self, digest: &Digest) -> Result<(), StorageError>;

    /// Lists remote content-addressed blobs for mark-and-sweep GC.
    ///
    /// Remote backends that derive digests directly from object keys without
    /// downloading blob payloads may return `bytes: 0`.
    fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError>;

    /// Lists manifests being published but not committed yet. These entries
    /// are retained by remote GC to close the upload/manifest race window.
    fn list_pending_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
        Ok(Vec::new())
    }

    /// Lists all checkpoint manifests for reconciliation and GC.
    fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError>;

    /// Publishes an immutable raw CAS blob bypassing outer transport
    /// compression so HTTP Range-GETs address exact byte offsets (used by
    /// seekable chunked memory and chunked lazy rootfs blobs).
    fn publish_raw_blob(
        &self,
        digest: &Digest,
        source: &Path,
        expected_bytes: u64,
    ) -> Result<BlobRef, StorageError> {
        self.publish_verified_blob(digest, source, expected_bytes)
    }

    /// Publishes a sidecar [`RootfsChunkIndex`] for cross-node lazy rootfs.
    fn publish_rootfs_chunk_index(&self, index: &RootfsChunkIndex) -> Result<(), StorageError> {
        let _ = index;
        Ok(())
    }

    /// Fetches a sidecar [`RootfsChunkIndex`] for `rootfs_digest`, returning
    /// `Ok(None)` when no chunk index has been published for that rootfs.
    fn fetch_rootfs_chunk_index(
        &self,
        rootfs_digest: &Digest,
    ) -> Result<Option<RootfsChunkIndex>, StorageError> {
        let _ = rootfs_digest;
        Ok(None)
    }

    /// Lists all published sidecar [`RootfsChunkIndex`] records so remote GC
    /// retains chunked rootfs blobs alongside live base rootfs blobs.
    fn list_rootfs_chunk_indices(&self) -> Result<Vec<RootfsChunkIndex>, StorageError> {
        Ok(Vec::new())
    }
}

impl<S: ObjectStore> ObjectArtifactBackend<S> {
    /// Publishes a CAS object whose digest was verified during checkpoint
    /// import. The source is an immutable CAS path, so a second full hash pass
    /// is unnecessary here. The length check still catches truncation or
    /// replacement before the remote write starts.
    fn publish_verified_cas_blob(&self, blob: &BlobUpload) -> Result<BlobRef, StorageError> {
        let digest = &blob.digest;
        let source = &blob.source;
        let expected_bytes = blob.bytes;
        let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(source.to_owned()));
        }
        if metadata.len() != expected_bytes {
            return Err(StorageError::Backend(format!(
                "CAS object length changed before remote publication: expected {expected_bytes}, got {}",
                metadata.len()
            )));
        }
        if self.known_remote_bytes(digest) == Some(expected_bytes) {
            return Ok(BlobRef {
                digest: digest.clone(),
                bytes: expected_bytes,
            });
        }
        let key = blob_key(digest);
        let result = if blob.raw_transport {
            self.store.put_raw_if_absent(&key, source)
        } else {
            self.store.put_precompressed_if_absent(
                &key,
                source,
                blob.precompressed_source.as_deref(),
                blob.precompression_attempted,
                expected_bytes,
            )
        };
        match result {
            Ok(_) => {
                self.mark_known_remote(digest, expected_bytes);
                Ok(BlobRef {
                    digest: digest.clone(),
                    bytes: expected_bytes,
                })
            }
            Err(error) => {
                self.invalidate_known_remote(digest);
                Err(error)
            }
        }
    }
}

impl<S: ObjectStore> ArtifactBackend for ObjectArtifactBackend<S> {
    fn precompressed_minimum_bytes(&self) -> Option<u64> {
        self.store.precompressed_minimum_bytes()
    }

    fn precompressed_level(&self) -> i32 {
        self.store.precompressed_level()
    }

    fn precompressed_streaming(&self) -> bool {
        self.store.supports_streaming_put()
    }

    fn supports_range_fetch(&self) -> bool {
        self.store.supports_range_get()
    }

    fn fetch_blob_range(
        &self,
        digest: &Digest,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, StorageError> {
        self.store
            .get_range(&blob_key(digest), offset, length)
            .inspect_err(|_| self.invalidate_known_remote(digest))
    }

    fn publish_verified_blob(
        &self,
        digest: &Digest,
        source: &Path,
        expected_bytes: u64,
    ) -> Result<BlobRef, StorageError> {
        let blob = BlobUpload {
            digest: digest.clone(),
            source: source.to_owned(),
            bytes: expected_bytes,
            precompressed_source: None,
            precompression_attempted: false,
            raw_transport: false,
        };
        self.publish_verified_cas_blob(&blob)
    }

    fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
        let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(source.to_owned()));
        }
        if let Some(known_bytes) = self.known_remote_bytes(digest)
            && metadata.len() == known_bytes
        {
            return Ok(BlobRef {
                digest: digest.clone(),
                bytes: known_bytes,
            });
        }
        let actual = file_blob_ref(source)?;
        if actual.digest != *digest {
            return Err(StorageError::CorruptBlob {
                expected: digest.clone(),
                actual: actual.digest,
            });
        }
        let key = blob_key(digest);
        match self.store.put_if_absent(&key, source) {
            Ok(_) => {
                self.mark_known_remote(digest, actual.bytes);
                Ok(BlobRef {
                    digest: digest.clone(),
                    bytes: actual.bytes,
                })
            }
            Err(error) => {
                self.invalidate_known_remote(digest);
                Err(error)
            }
        }
    }

    fn fetch_blob(&self, digest: &Digest, destination: &Path) -> Result<BlobRef, StorageError> {
        let _stored_bytes = match self.store.get(&blob_key(digest), destination) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.invalidate_known_remote(digest);
                return Err(error);
            }
        };
        let actual = file_blob_ref(destination)?;
        if actual.digest != *digest {
            self.invalidate_known_remote(digest);
            return Err(StorageError::CorruptBlob {
                expected: digest.clone(),
                actual: actual.digest,
            });
        }
        self.mark_known_remote(digest, actual.bytes);
        Ok(BlobRef {
            digest: digest.clone(),
            bytes: actual.bytes,
        })
    }

    fn publish_manifest(&self, manifest: &CheckpointManifest) -> Result<(), StorageError> {
        validate_component(&manifest.sandbox_id)?;
        validate_component(&manifest.checkpoint_id)?;
        let key = manifest_key(manifest);
        validate_manifest(
            manifest,
            &manifest.sandbox_id,
            &manifest.checkpoint_id,
            Path::new(&key),
        )?;
        let temporary = temporary_file("manifest")?;
        let encoded = serde_json::to_vec_pretty(manifest).map_err(StorageError::Json)?;
        fs::write(&temporary, encoded).map_err(StorageError::Io)?;
        let result = self.store.put(&key, &temporary).map(|_| ());
        let _ = fs::remove_file(temporary);
        result
    }

    fn publish_checkpoint(
        &self,
        manifest: &CheckpointManifest,
        blobs: &[BlobUpload],
    ) -> Result<(), StorageError> {
        validate_component(&manifest.sandbox_id)?;
        validate_component(&manifest.checkpoint_id)?;
        let lease_key = checkpoint_lease_key(manifest);
        let temporary = temporary_file("checkpoint-lease")?;
        let encoded = serde_json::to_vec_pretty(manifest).map_err(StorageError::Json)?;
        fs::write(&temporary, encoded).map_err(StorageError::Io)?;
        self.store.put(&lease_key, &temporary)?;
        let result = (|| {
            // Blob uploads are independent while the lease protects the
            // checkpoint from remote GC. ObjectStore is Send + Sync so cloud
            // adapters can use their pooled clients concurrently.
            // A manifest can reference one immutable object from several
            // roles, especially when a small VM state and memory image are
            // identical. Publish each digest once while retaining a prepared
            // transport source when one duplicate has it.
            let mut unique_blobs = BTreeMap::new();
            for blob in blobs {
                unique_blobs
                    .entry(blob.digest.clone())
                    .and_modify(|existing: &mut &BlobUpload| {
                        if (!existing.raw_transport && blob.raw_transport)
                            || (!existing.raw_transport
                                && existing.precompressed_source.is_none()
                                && blob.precompressed_source.is_some())
                        {
                            *existing = blob;
                        }
                    })
                    .or_insert(blob);
            }
            let unique_list: Vec<&BlobUpload> = unique_blobs.into_values().collect();
            let worker_count = unique_list.len().min(MAX_REMOTE_IO_WORKERS);
            if worker_count <= 1 {
                for blob in &unique_list {
                    self.publish_verified_cas_blob(blob)?;
                }
            } else {
                let next_index = AtomicUsize::new(0);
                let worker_results = std::thread::scope(|scope| {
                    let handles = (0..worker_count)
                        .map(|_| {
                            scope.spawn(|| -> Result<(), StorageError> {
                                loop {
                                    let idx = next_index.fetch_add(1, Ordering::Relaxed);
                                    let Some(blob) = unique_list.get(idx) else {
                                        break;
                                    };
                                    self.publish_verified_cas_blob(blob)?;
                                }
                                Ok(())
                            })
                        })
                        .collect::<Vec<_>>();
                    handles
                        .into_iter()
                        .map(|handle| {
                            handle.join().unwrap_or_else(|_| {
                                Err(StorageError::Backend(
                                    "checkpoint blob upload thread panicked".into(),
                                ))
                            })
                        })
                        .collect::<Vec<_>>()
                });
                for result in worker_results {
                    result?;
                }
            }
            self.publish_manifest(manifest)
        })();
        let _ = fs::remove_file(temporary);
        if result.is_ok() {
            self.store.delete(&lease_key)?;
        } else {
            let _ = self.store.delete(&lease_key);
        }
        result
    }

    fn fetch_manifest(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<CheckpointManifest, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let temporary = temporary_file("manifest-fetch")?;
        let key = format!("manifests/{sandbox_id}/{checkpoint_id}.json");
        let result = self.store.get(&key, &temporary).and_then(|_| {
            let bytes = fs::read(&temporary).map_err(StorageError::Io)?;
            let manifest: CheckpointManifest =
                serde_json::from_slice(&bytes).map_err(StorageError::Json)?;
            validate_manifest(&manifest, sandbox_id, checkpoint_id, &temporary)?;
            Ok(manifest)
        });
        let _ = fs::remove_file(temporary);
        result
    }

    fn remove_manifest(&self, sandbox_id: &str, checkpoint_id: &str) -> Result<(), StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        self.store
            .delete(&format!("manifests/{sandbox_id}/{checkpoint_id}.json"))?;
        self.store.delete(&format!(
            "staging/checkpoints/{sandbox_id}/{checkpoint_id}.json"
        ))
    }

    fn remove_blob(&self, digest: &Digest) -> Result<(), StorageError> {
        self.invalidate_known_remote(digest);
        self.store.delete(&blob_key(digest))
    }

    fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
        let mut digests = BTreeSet::new();
        for key in self.store.list("blobs/sha256/")? {
            digests.insert(digest_from_blob_key(&key)?);
        }
        Ok(digests
            .into_iter()
            .map(|digest| BlobRef { digest, bytes: 0 })
            .collect())
    }

    fn list_pending_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
        let mut manifests = Vec::new();
        for key in self.store.list("staging/checkpoints/")? {
            let temporary = temporary_file("lease-list")?;
            let result = self.store.get(&key, &temporary).and_then(|_| {
                let bytes = fs::read(&temporary).map_err(StorageError::Io)?;
                serde_json::from_slice(&bytes).map_err(StorageError::Json)
            });
            let _ = fs::remove_file(temporary);
            match result {
                Ok(manifest) => manifests.push(manifest),
                Err(StorageError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {}
                Err(
                    StorageError::ObjectNotFound(_)
                    | StorageError::BlobNotFound(_)
                    | StorageError::ManifestNotFound { .. },
                ) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(manifests)
    }

    fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
        let mut manifests = Vec::new();
        for key in self.store.list("manifests/")? {
            let temporary = temporary_file("manifest-list")?;
            let result = self.store.get(&key, &temporary).and_then(|_| {
                let bytes = fs::read(&temporary).map_err(StorageError::Io)?;
                serde_json::from_slice(&bytes).map_err(StorageError::Json)
            });
            let _ = fs::remove_file(temporary);
            match result {
                Ok(manifest) => manifests.push(manifest),
                Err(StorageError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {}
                Err(
                    StorageError::ObjectNotFound(_)
                    | StorageError::BlobNotFound(_)
                    | StorageError::ManifestNotFound { .. },
                ) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(manifests)
    }

    fn publish_raw_blob(
        &self,
        digest: &Digest,
        source: &Path,
        expected_bytes: u64,
    ) -> Result<BlobRef, StorageError> {
        self.publish_verified_cas_blob(&BlobUpload {
            digest: digest.clone(),
            source: source.to_owned(),
            bytes: expected_bytes,
            precompressed_source: None,
            precompression_attempted: false,
            raw_transport: true,
        })
    }

    fn publish_rootfs_chunk_index(&self, index: &RootfsChunkIndex) -> Result<(), StorageError> {
        validate_rootfs_chunk_index(index)?;
        let key = rootfs_chunk_index_key(&index.rootfs_digest);
        let temporary = temporary_file("rootfs-chunk-index")?;
        let encoded = serde_json::to_vec(index).map_err(StorageError::Json)?;
        fs::write(&temporary, encoded).map_err(StorageError::Io)?;
        // Monotonic sidecar enrichment: attaching a `working_set` replaces the
        // bare sidecar via `put`, while a bare publish uses `put_if_absent` so
        // it never clobbers an already-published `working_set`.
        let result = if index.effective_working_set().is_some() {
            self.store.put(&key, &temporary).map(|_| ())
        } else {
            self.store.put_if_absent(&key, &temporary).map(|_| ())
        };
        let _ = fs::remove_file(temporary);
        result
    }

    fn fetch_rootfs_chunk_index(
        &self,
        rootfs_digest: &Digest,
    ) -> Result<Option<RootfsChunkIndex>, StorageError> {
        let key = rootfs_chunk_index_key(rootfs_digest);
        let temporary = temporary_file("rootfs-chunk-index-fetch")?;
        let result = match self.store.get(&key, &temporary) {
            Ok(_) => {
                let bytes = fs::read(&temporary).map_err(StorageError::Io)?;
                let index: RootfsChunkIndex =
                    serde_json::from_slice(&bytes).map_err(StorageError::Json)?;
                if index.rootfs_digest == *rootfs_digest {
                    validate_rootfs_chunk_index(&index)?;
                    Ok(Some(index))
                } else {
                    Err(StorageError::Backend(format!(
                        "rootfs chunk index digest mismatch: expected {}, got {}",
                        rootfs_digest, index.rootfs_digest
                    )))
                }
            }
            Err(StorageError::Io(err)) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(StorageError::ObjectNotFound(_) | StorageError::BlobNotFound(_)) => Ok(None),
            Err(err) => Err(err),
        };
        let _ = fs::remove_file(temporary);
        result
    }

    fn list_rootfs_chunk_indices(&self) -> Result<Vec<RootfsChunkIndex>, StorageError> {
        let mut indices = Vec::new();
        for key in self.store.list("rootfs-chunks/sha256/")? {
            let temporary = temporary_file("rootfs-chunk-index-list")?;
            let result = self.store.get(&key, &temporary).and_then(|_| {
                let bytes = fs::read(&temporary).map_err(StorageError::Io)?;
                serde_json::from_slice::<RootfsChunkIndex>(&bytes).map_err(StorageError::Json)
            });
            let _ = fs::remove_file(temporary);
            match result {
                Ok(index) => indices.push(index),
                Err(StorageError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {}
                Err(StorageError::ObjectNotFound(_) | StorageError::BlobNotFound(_)) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(indices)
    }
}

fn rootfs_chunk_index_key(digest: &Digest) -> String {
    format!(
        "rootfs-chunks/sha256/{}/{}.json",
        &digest.0[..2],
        &digest.0[2..]
    )
}

fn validate_rootfs_chunk_index(index: &RootfsChunkIndex) -> Result<(), StorageError> {
    if index.schema_version != ROOTFS_CHUNK_INDEX_SCHEMA_VERSION {
        return Err(StorageError::Backend(format!(
            "unsupported rootfs chunk index schema version {}",
            index.schema_version
        )));
    }
    if index.logical_bytes == 0 {
        return Err(StorageError::Backend(
            "rootfs chunk index logical_bytes must be non-zero".into(),
        ));
    }
    validate_memory_chunk_index(&index.chunk_index, index.logical_bytes)?;
    if let Some(ws) = &index.working_set {
        validate_working_set_profile(ws, &index.chunk_index)?;
    }
    Ok(())
}

fn blob_key(digest: &Digest) -> String {
    format!("blobs/sha256/{}/{}", &digest.0[..2], &digest.0[2..])
}

fn manifest_key(manifest: &CheckpointManifest) -> String {
    format!(
        "manifests/{}/{}.json",
        manifest.sandbox_id, manifest.checkpoint_id
    )
}

fn checkpoint_lease_key(manifest: &CheckpointManifest) -> String {
    format!(
        "staging/checkpoints/{}/{}.json",
        manifest.sandbox_id, manifest.checkpoint_id
    )
}

fn digest_from_blob_key(key: &str) -> Result<Digest, StorageError> {
    let rest = key
        .strip_prefix("blobs/sha256/")
        .ok_or_else(|| StorageError::InvalidObjectKey(key.to_owned()))?;
    let rest = rest.strip_suffix(".zst").unwrap_or(rest);
    if let Some((prefix, suffix)) = rest.split_once('/') {
        if suffix.contains('/') || prefix.len() != 2 || suffix.len() != 62 {
            return Err(StorageError::InvalidObjectKey(key.to_owned()));
        }
        Digest::parse(format!("{prefix}{suffix}"))
    } else if rest.len() == DIGEST_HEX_BYTES {
        Digest::parse(rest)
    } else {
        Err(StorageError::InvalidObjectKey(key.to_owned()))
    }
}

/// Local cache and GC policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LayerStoreConfig {
    pub hot_cache_capacity_bytes: u64,
    pub warm_cache_capacity_bytes: u64,
    pub gc_grace: Duration,
}

impl Default for LayerStoreConfig {
    fn default() -> Self {
        Self {
            hot_cache_capacity_bytes: 512 * 1024 * 1024,
            warm_cache_capacity_bytes: 8 * 1024 * 1024 * 1024,
            gc_grace: Duration::from_secs(300),
        }
    }
}

/// Result of one GC pass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GcReport {
    pub scanned_blobs: u64,
    pub deleted_blobs: u64,
    pub retained_blobs: u64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct RefIndex {
    blobs: BTreeMap<Digest, u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct MigrationPinLease {
    sandbox_id: String,
    checkpoint_id: String,
    expires_unix_ms: u64,
    digests: Vec<Digest>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ExchangePinLease {
    pin_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_unix_ms: Option<u64>,
    digests: Vec<Digest>,
}

/// Content-addressed immutable blobs with hot and warm local cache tiers.
#[derive(Clone, Debug)]
pub struct LayerStore {
    root: PathBuf,
    config: LayerStoreConfig,
    /// Retained for API compatibility with [`Self::with_memory_delta_chunk_bytes`];
    /// incremental memory layers now pack all dirty extents into one CAS blob.
    #[allow(dead_code)]
    memory_delta_chunk_bytes: u64,
    max_memory_layers: Option<usize>,
    chunked_lazy_memory: bool,
    chunked_lazy_rootfs: bool,
    rootfs_chunk_min_bytes: u64,
    memory_chunk_bytes: u32,
    remote_prefetch_chunks: usize,
    remote_eager_prefetch_mib: Option<usize>,
    remote: Option<Arc<dyn ArtifactBackend>>,
    clone_backend: Arc<dyn WritableCloneBackend>,
    clone_stats: Arc<DiskCloneStats>,
    layout_ready: Arc<AtomicBool>,
    /// Tri-state probe cache for `FICLONE` reflink support in `<root>/writable`:
    /// `0 = unknown`, `1 = unsupported (e.g. ext4)`, `2 = supported (XFS/Btrfs/APFS)`.
    reflink_support: Arc<AtomicU8>,
    gc_active: Arc<AtomicBool>,
    verified_cache: Arc<LockFreeMap<Digest, VerifiedFingerprint>>,
    source_import_cache: Arc<LockFreeMap<PathBuf, PersistedSourceImport>>,
    verified_persist_lock: Arc<Mutex<()>>,
    /// Serializes read-modify-write updates to `pins/<owner>.json` so concurrent
    /// `pin(owner, d1)` / `pin(owner, d2)` / `unpin_owner(owner)` calls never
    /// lose a pinned digest.
    pin_lock: Arc<Mutex<()>>,
    /// Node-level lock-free shared lazy-memory cache keyed by `chunked_blob` digest.
    ///
    /// Concurrent sandboxes restoring from the same Golden Snapshot or checkpoint
    /// share one `Arc<LazyChunkedMemory>` and one sparse write-through cache file,
    /// coalescing remote Range-GETs across sandboxes and keeping chunks warm across
    /// individual sandbox drops until [`Self::gc`] evicts unreferenced entries.
    lazy_memory_cache: Arc<LockFreeMap<Digest, Arc<LazyChunkedMemory>>>,
    /// `TinyLFU` frequency sketch for immutable cache objects. The sketch is
    /// deliberately process-local because cache files can outlive a worker
    /// restart and their on-disk mtime is not a reliable access signal.
    cache_frequency: Arc<Mutex<FrequencySketch>>,
    /// Access frequencies for lazy chunked memories. Keeping this separate
    /// from the file cache avoids changing the lock-free restore fast path.
    lazy_cache_frequency: Arc<Mutex<FrequencySketch>>,
    /// Reference-counted in-memory pin table protecting local CAS objects
    /// queued for asynchronous remote checkpoint publication from cache
    /// eviction or local GC until remote upload completes.
    upload_pinned_digests: Arc<Mutex<BTreeMap<Digest, usize>>>,
    /// Persistent set of digests belonging to shared Template base images and
    /// Golden Snapshots. Retains a dedicated cache eviction class above
    /// ordinary one-shot sandbox blobs (surviving worker restarts even when
    /// the in-memory `FrequencySketch` is cold).
    template_protected_digests: Arc<Mutex<BTreeSet<Digest>>>,
    default_runtime_compat: Option<RuntimeCompatFingerprint>,
    /// Optional unified host `NVMe` cache budget shared across `LayerStore` and
    /// `mabox-vfs` (`TenantReadCache`) (Issue #85).
    nvme_budget: Option<Arc<SharedNvmeCacheBudget>>,
}

/// Summary of a node-local template artifact pre-warm operation.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrewarmTemplateReport {
    /// `true` when every requested artifact was already locally cached and verified.
    pub already_warm: bool,
    /// Number of distinct blobs fetched or reconstructed during this pre-warm.
    pub blobs_fetched: usize,
    /// Logical bytes fetched or materialized during this pre-warm.
    pub bytes_fetched: u64,
    /// `true` when Golden Snapshot guest memory is locally materialized for
    /// zero-copy `file_map_private` restores.
    pub memory_warmed: bool,
    /// Canonical cache-affinity keys (`cp:<src>/<ckpt>`, `cas:<sha256>`) now
    /// locally ready on this node.
    pub warmed_affinity_keys: Vec<String>,
}

#[derive(Debug)]
struct ImportedBlob {
    blob: BlobRef,
    precompressed_source: Option<PathBuf>,
    precompression_attempted: bool,
}

#[derive(Debug)]
struct ImportedMemoryLayer {
    layer: MemoryLayerRef,
    packed_precompressed_source: Option<PathBuf>,
    packed_precompression_attempted: bool,
}

struct AutoCompactMemoryParams<'a> {
    sandbox_id: &'a str,
    checkpoint_id: &'a str,
    base_layer: &'a BlobRef,
    writable_layer: &'a BlobRef,
    writable_delta: Option<&'a DiskDeltaRef>,
    vm_state: &'a BlobRef,
    parent_memory: BlobRef,
    parent_memory_chunk_index: Option<MemoryChunkIndex>,
    memory_layers: Vec<MemoryLayerRef>,
    imported_layer_precompressed: (Option<PathBuf>, bool),
    runtime_compat: Option<&'a RuntimeCompatFingerprint>,
    build_chunk_index_now: bool,
}

struct AutoCompactMemoryOutcome {
    memory: BlobRef,
    memory_chunk_index: Option<MemoryChunkIndex>,
    memory_layers: Vec<MemoryLayerRef>,
    new_memory_bytes: u64,
    compacted_base_precompressed: Option<(Option<PathBuf>, bool)>,
    layer_precompressed: BTreeMap<Digest, (Option<PathBuf>, bool)>,
    new_temp_precompressed: Vec<PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum DeltaCompactionPlan {
    CompactSuffix {
        suffix_start: usize,
    },
    CompactSharedPrefix {
        prefix_end: usize,
        compact_tail: bool,
    },
}

#[derive(Debug)]
struct ImportedWritableLayer {
    writable_layer: BlobRef,
    writable_delta: Option<DiskDeltaRef>,
    packed_precompressed_source: Option<PathBuf>,
    packed_precompression_attempted: bool,
}

#[derive(Default)]
struct TempFileCleanup {
    paths: Vec<PathBuf>,
}

impl TempFileCleanup {
    fn track(&mut self, path: Option<PathBuf>) {
        if let Some(path) = path {
            self.paths.push(path);
        }
    }

    fn track_all(&mut self, paths: Vec<PathBuf>) {
        self.paths.extend(paths);
    }
}

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = fs::remove_file(path);
        }
    }
}

impl LayerStore {
    /// Creates a store handle. Directories are created lazily.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::with_config(root, LayerStoreConfig::default())
    }

    /// Creates a store handle with explicit policy.
    #[must_use]
    pub fn with_config(root: impl Into<PathBuf>, config: LayerStoreConfig) -> Self {
        let root = root.into();
        let (verified_cache, source_import_cache) = Self::load_verified_index(&root);
        let template_protected = Self::load_template_protected(&root);
        let cross_fs_cache = root.join("cross-fs-cache");
        Self {
            root,
            config,
            memory_delta_chunk_bytes: DEFAULT_MEMORY_DELTA_CHUNK_BYTES,
            max_memory_layers: Some(DEFAULT_MAX_MEMORY_LAYERS),
            chunked_lazy_memory: false,
            chunked_lazy_rootfs: false,
            rootfs_chunk_min_bytes: DEFAULT_ROOTFS_CHUNK_MIN_BYTES,
            memory_chunk_bytes: DEFAULT_MEMORY_CHUNK_BYTES,
            remote_prefetch_chunks: DEFAULT_REMOTE_PREFETCH_CHUNKS,
            remote_eager_prefetch_mib: None,
            remote: None,
            clone_backend: Arc::new(ReflinkWritableCloneBackend::with_cross_fs_cache_dir(
                cross_fs_cache,
            )),
            clone_stats: Arc::new(DiskCloneStats::default()),
            layout_ready: Arc::new(AtomicBool::new(false)),
            reflink_support: Arc::new(AtomicU8::new(0)),
            gc_active: Arc::new(AtomicBool::new(false)),
            verified_cache: Arc::new(verified_cache),
            source_import_cache: Arc::new(source_import_cache),
            verified_persist_lock: Arc::new(Mutex::new(())),
            pin_lock: Arc::new(Mutex::new(())),
            lazy_memory_cache: Arc::new(LockFreeMap::new()),
            cache_frequency: Arc::new(Mutex::new(FrequencySketch::new(4096))),
            lazy_cache_frequency: Arc::new(Mutex::new(FrequencySketch::new(1024))),
            upload_pinned_digests: Arc::new(Mutex::new(BTreeMap::new())),
            template_protected_digests: Arc::new(Mutex::new(template_protected)),
            default_runtime_compat: None,
            nvme_budget: None,
        }
    }

    /// Creates a store handle backed by a fast local-filesystem
    /// [`FilesystemObjectStore`] under `<root>/objects` via the exact same
    /// [`ArtifactBackend`] interface used by cloud S3/GCS backends.
    ///
    /// Local artifacts stay uncompressed to eliminate redundant CPU work on
    /// local NVMe/APFS/XFS volumes and leverage copy-on-write reflinks.
    #[must_use]
    pub fn open_local_fs(root: impl Into<PathBuf>) -> Self {
        Self::open_local_fs_with_config(root, LayerStoreConfig::default())
    }

    /// Creates a fast local-filesystem [`LayerStore`] with an explicit
    /// [`LayerStoreConfig`] (hot/warm cache budgets and GC grace window).
    #[must_use]
    pub fn open_local_fs_with_config(root: impl Into<PathBuf>, config: LayerStoreConfig) -> Self {
        let root = root.into();
        let object_store = FilesystemObjectStore::new_local_fast(root.join("objects"));
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(object_store));
        Self::with_backend(root, config, backend)
    }

    /// Creates a local cache backed by a durable artifact backend.
    ///
    /// Local files remain the hot and warm cache. Missing blobs and manifests
    /// are fetched from `remote`, while newly committed content is published
    /// before the operation returns. This keeps the Firecracker runtime API
    /// independent from S3, OSS, GCS, or an internal object service.
    #[must_use]
    pub fn with_backend(
        root: impl Into<PathBuf>,
        config: LayerStoreConfig,
        remote: Arc<dyn ArtifactBackend>,
    ) -> Self {
        let root = root.into();
        let (verified_cache, source_import_cache) = Self::load_verified_index(&root);
        let template_protected = Self::load_template_protected(&root);
        let cross_fs_cache = root.join("cross-fs-cache");
        Self {
            root,
            config,
            memory_delta_chunk_bytes: DEFAULT_MEMORY_DELTA_CHUNK_BYTES,
            max_memory_layers: Some(DEFAULT_MAX_MEMORY_LAYERS),
            chunked_lazy_memory: false,
            chunked_lazy_rootfs: false,
            rootfs_chunk_min_bytes: DEFAULT_ROOTFS_CHUNK_MIN_BYTES,
            memory_chunk_bytes: DEFAULT_MEMORY_CHUNK_BYTES,
            remote_prefetch_chunks: DEFAULT_REMOTE_PREFETCH_CHUNKS,
            remote_eager_prefetch_mib: None,
            remote: Some(remote),
            clone_backend: Arc::new(ReflinkWritableCloneBackend::with_cross_fs_cache_dir(
                cross_fs_cache,
            )),
            clone_stats: Arc::new(DiskCloneStats::default()),
            layout_ready: Arc::new(AtomicBool::new(false)),
            reflink_support: Arc::new(AtomicU8::new(0)),
            gc_active: Arc::new(AtomicBool::new(false)),
            verified_cache: Arc::new(verified_cache),
            source_import_cache: Arc::new(source_import_cache),
            verified_persist_lock: Arc::new(Mutex::new(())),
            pin_lock: Arc::new(Mutex::new(())),
            lazy_memory_cache: Arc::new(LockFreeMap::new()),
            cache_frequency: Arc::new(Mutex::new(FrequencySketch::new(4096))),
            lazy_cache_frequency: Arc::new(Mutex::new(FrequencySketch::new(1024))),
            upload_pinned_digests: Arc::new(Mutex::new(BTreeMap::new())),
            template_protected_digests: Arc::new(Mutex::new(template_protected)),
            default_runtime_compat: None,
            nvme_budget: None,
        }
    }

    /// Attaches a unified host `NVMe` cache budget shared across `LayerStore` and
    /// `mabox-vfs` (`TenantReadCache`) so idle domains never strand `NVMe`
    /// capacity while enforcing a single host-wide capacity ceiling (Issue #85).
    #[must_use]
    pub fn with_shared_nvme_budget(mut self, budget: Arc<SharedNvmeCacheBudget>) -> Self {
        let mut reclaimer_store = self.clone();
        reclaimer_store.nvme_budget = None;
        budget.register_reclaimer(
            NvmeCacheDomain::LayerStore,
            Arc::new(move |reclaim_bytes| {
                Some(reclaimer_store.evict_cache_bytes_for_budget(reclaim_bytes, &[]))
            }),
        );
        budget.set_usage_only(NvmeCacheDomain::LayerStore, self.cached_nvme_bytes());
        self.nvme_budget = Some(budget);
        self
    }

    /// Returns the attached unified host `NVMe` cache budget, if configured.
    #[must_use]
    pub fn shared_nvme_budget(&self) -> Option<Arc<SharedNvmeCacheBudget>> {
        self.nvme_budget.clone()
    }

    /// Configures a custom [`WritableCloneBackend`] for materializing private
    /// writable rootfs files.
    #[must_use]
    pub fn with_writable_clone_backend(mut self, backend: Arc<dyn WritableCloneBackend>) -> Self {
        self.clone_backend = backend;
        self
    }

    /// Returns a lock-free snapshot of writable rootfs clone telemetry.
    #[must_use]
    pub fn disk_clone_stats(&self) -> DiskCloneStatsSnapshot {
        self.clone_stats.snapshot()
    }

    /// Enables or disables publishing a seekable [`MemoryChunkIndex`] alongside
    /// base memory checkpoints for cross-node lazy UFFD range fetches.
    #[must_use]
    pub fn with_chunked_lazy_memory(mut self, enabled: bool) -> Self {
        self.chunked_lazy_memory = enabled;
        self
    }

    /// Enables or disables automatically publishing a seekable 256 KiB zstd
    /// [`RootfsChunkIndex`] alongside base rootfs layers for cross-node `ublk`
    /// lazy rootfs boot and restore.
    #[must_use]
    pub fn with_chunked_lazy_rootfs(mut self, enabled: bool) -> Self {
        self.chunked_lazy_rootfs = enabled;
        self
    }

    /// Configures the minimum base rootfs byte size before publishing a
    /// [`RootfsChunkIndex`]. Defaults to [`DEFAULT_ROOTFS_CHUNK_MIN_BYTES`].
    #[must_use]
    pub fn with_rootfs_chunk_min_bytes(mut self, min_bytes: u64) -> Self {
        self.rootfs_chunk_min_bytes = min_bytes;
        self
    }

    /// Configures how many logical look-ahead chunk slots are coalesced into one
    /// remote HTTP Range-GET request on a lazy UFFD page fault.
    #[must_use]
    pub fn with_remote_prefetch_chunks(mut self, chunks: usize) -> Self {
        self.remote_prefetch_chunks = chunks;
        self
    }

    /// Configures the compressed wire budget (in MiB) eagerly pre-warmed by
    /// parallel background Range-GET workers when opening a cold remote lazy
    /// memory view. `0` explicitly disables all background prefetch (pure
    /// on-demand, including directed working-set replay). When unset, blind
    /// offset-0 prefetch stays off while snapshots carrying a recorded
    /// [`WorkingSetProfile`] automatically stream their bounded working set.
    #[must_use]
    pub fn with_remote_eager_prefetch_mib(mut self, mib: usize) -> Self {
        self.remote_eager_prefetch_mib = Some(mib);
        self
    }

    /// Configures the chunk size in bytes used when building a
    /// [`MemoryChunkIndex`]. Zero values are ignored.
    #[must_use]
    pub fn with_memory_chunk_bytes(mut self, bytes: u32) -> Self {
        if bytes > 0 {
            self.memory_chunk_bytes = bytes;
        }
        self
    }

    /// Returns a store configured with a specific sparse memory delta chunk
    /// size. The setting is useful for local A/B experiments and applies only
    /// to newly imported incremental checkpoints.
    #[must_use]
    pub fn with_memory_delta_chunk_bytes(mut self, bytes: u64) -> Self {
        if bytes > 0 {
            self.memory_delta_chunk_bytes = bytes;
        }
        self
    }

    /// Configures the maximum number of incremental memory layers retained on a
    /// checkpoint before incremental commits automatically compact them.
    ///
    /// When `max >= 1` and `memory_layers.len() > max`, automatic compaction
    /// keeps `manifest.memory` and `manifest.memory_chunk_index` pinned to the
    /// parent/template base and follows the ADR-019 Pareto frontier:
    /// - Preserves `shared` ancestor layers inherited across forks or pinned at
    ///   milestone snapshots unless their dead-page ratio reaches `>= 75%`
    ///   (or deterministically compacts the shared prefix into one shared CAS
    ///   blob when the shared prefix itself fills `max`).
    /// - Preserves unpinned cold layers that are `>= 4x` larger than the merged
    ///   suffix and `< 50%` shadowed, bounding unpinned read amplification to
    ///   `<= 1.33x` and amortized write amplification to `O(log_4 N)`.
    ///
    /// Pass `Some(0)` to flatten into a standalone base memory blob on every
    /// incremental commit, or `None` to disable automatic compaction.
    #[must_use]
    pub fn with_max_memory_layers(mut self, max: Option<usize>) -> Self {
        self.max_memory_layers = max;
        self
    }

    /// Configures the default [`RuntimeCompatFingerprint`] stamped on every
    /// newly committed [`CheckpointManifest`] (ADR-012).
    #[must_use]
    pub fn with_runtime_compat(mut self, compat: Option<RuntimeCompatFingerprint>) -> Self {
        self.default_runtime_compat = compat;
        self
    }

    /// Returns the store root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns `true` when the immutable CAS object for `digest` is already
    /// materialized in this node's local object directory.
    #[must_use]
    pub fn has_local_object(&self, digest: &Digest) -> bool {
        self.object_path(digest).is_file()
    }

    /// Probes once whether `<root>/writable` supports O(1) `FICLONE` reflinks
    /// (`true` on XFS/Btrfs/APFS, `false` on `ext4`/tmpfs) and caches the result.
    #[must_use]
    pub fn writable_dir_supports_reflink(&self) -> bool {
        match self.reflink_support.load(Ordering::Acquire) {
            1 => return false,
            2 => return true,
            _ => {}
        }
        let supported = (|| -> bool {
            if self.ensure_layout().is_err() {
                return false;
            }
            let writable_dir = self.root.join("writable");
            let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let src = writable_dir.join(format!(".reflink-probe-src-{pid}-{counter}"));
            let dst = writable_dir.join(format!(".reflink-probe-dst-{pid}-{counter}"));
            let ok =
                fs::write(&src, [0_u8; 4096]).is_ok() && reflink_copy::reflink(&src, &dst).is_ok();
            let _ = fs::remove_file(&src);
            let _ = fs::remove_file(&dst);
            ok
        })();
        self.reflink_support
            .store(if supported { 2 } else { 1 }, Ordering::Release);
        supported
    }

    fn rootfs_chunk_index_path(&self, rootfs_digest: &Digest) -> PathBuf {
        self.root
            .join("rootfs-chunks")
            .join(format!("{rootfs_digest}.json"))
    }

    /// Builds (if not already present locally or remotely) and publishes a
    /// seekable 256 KiB zstd [`RootfsChunkIndex`] for an immutable local base
    /// rootfs CAS object.
    ///
    /// Returns `Ok(None)` when no remote backend is configured or when the
    /// rootfs blob is smaller than `rootfs_chunk_min_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if the local rootfs blob is missing/corrupt,
    /// chunking fails, or remote upload fails.
    pub fn build_and_publish_rootfs_chunk_index(
        &self,
        rootfs_digest: &Digest,
    ) -> Result<Option<RootfsChunkIndex>, StorageError> {
        let Some(remote) = self.writable_remote() else {
            return Ok(None);
        };
        if !remote.supports_range_fetch() {
            return Ok(None);
        }
        self.ensure_layout()?;
        let local_index_path = self.rootfs_chunk_index_path(rootfs_digest);
        if let Ok(raw) = fs::read(&local_index_path)
            && let Ok(cached) = serde_json::from_slice::<RootfsChunkIndex>(&raw)
            && cached.rootfs_digest == *rootfs_digest
            && validate_rootfs_chunk_index(&cached).is_ok()
        {
            return Ok(Some(cached));
        }
        if let Some(existing) = remote.fetch_rootfs_chunk_index(rootfs_digest)? {
            let encoded = serde_json::to_vec(&existing).map_err(StorageError::Json)?;
            let _ = write_atomic(&local_index_path, &encoded);
            return Ok(Some(existing));
        }
        let base = self.verify_unlocked(rootfs_digest)?;
        if base.bytes < self.rootfs_chunk_min_bytes || base.bytes == 0 {
            return Ok(None);
        }
        let started_at = Instant::now();
        let object_path = self.object_path(rootfs_digest);
        let chunk_index = self.build_memory_chunk_index_unlocked(&object_path, base.bytes)?;
        let chunked_path = self.object_path(&chunk_index.chunked_blob.digest);
        remote.publish_raw_blob(
            &chunk_index.chunked_blob.digest,
            &chunked_path,
            chunk_index.chunked_blob.bytes,
        )?;
        let rootfs_index = RootfsChunkIndex {
            schema_version: ROOTFS_CHUNK_INDEX_SCHEMA_VERSION,
            rootfs_digest: rootfs_digest.clone(),
            logical_bytes: base.bytes,
            chunk_index,
            working_set: None,
        };
        remote.publish_rootfs_chunk_index(&rootfs_index)?;
        let encoded = serde_json::to_vec(&rootfs_index).map_err(StorageError::Json)?;
        write_atomic(&local_index_path, &encoded)?;
        emit_checkpoint_timing(
            "rootfs",
            rootfs_digest.as_str(),
            "rootfs_chunk_index_publish",
            started_at.elapsed(),
        );
        Ok(Some(rootfs_index))
    }

    /// Opens a node-wide shared [`LazyChunkedRootfs`] for `rootfs_digest` when
    /// a remote Range-GET backend and a published [`RootfsChunkIndex`] are
    /// available.
    ///
    /// Returns `Ok(None)` when no remote Range-GET backend is configured or no
    /// chunk index exists for `rootfs_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if fetching or validating the chunk index or
    /// initializing the local sparse cache file fails.
    pub fn open_lazy_rootfs(
        &self,
        rootfs_digest: &Digest,
    ) -> Result<Option<LazyChunkedRootfs>, StorageError> {
        self.open_lazy_rootfs_with_working_set(rootfs_digest, None)
    }

    /// Opens a node-wide shared [`LazyChunkedRootfs`] for `rootfs_digest`,
    /// applying an optional checkpoint-level [`WorkingSetProfile`] override (or
    /// falling back to the [`RootfsChunkIndex`]'s attached working set, or
    /// blind offset-`0` ext4 metadata prefetch when none is present).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if fetching or validating the chunk index,
    /// validating the working set, or initializing the local sparse cache fails.
    pub fn open_lazy_rootfs_with_working_set(
        &self,
        rootfs_digest: &Digest,
        working_set_override: Option<&WorkingSetProfile>,
    ) -> Result<Option<LazyChunkedRootfs>, StorageError> {
        let Some(remote) = &self.remote else {
            return Ok(None);
        };
        if !remote.supports_range_fetch() {
            return Ok(None);
        }
        self.ensure_layout()?;
        let local_index_path = self.rootfs_chunk_index_path(rootfs_digest);
        let index = if let Ok(raw) = fs::read(&local_index_path)
            && let Ok(cached) = serde_json::from_slice::<RootfsChunkIndex>(&raw)
            && cached.rootfs_digest == *rootfs_digest
            && validate_rootfs_chunk_index(&cached).is_ok()
        {
            cached
        } else {
            let Some(fetched) = remote.fetch_rootfs_chunk_index(rootfs_digest)? else {
                return Ok(None);
            };
            validate_rootfs_chunk_index(&fetched)?;
            let encoded = serde_json::to_vec(&fetched).map_err(StorageError::Json)?;
            let _ = write_atomic(&local_index_path, &encoded);
            fetched
        };
        let validated_override = match working_set_override.filter(|ws| !ws.is_empty()) {
            Some(ws) if validate_working_set_profile(ws, &index.chunk_index).is_ok() => {
                Some(ws.clone())
            }
            _ => None,
        };
        let active_ws = validated_override
            .as_ref()
            .or_else(|| index.effective_working_set());
        let eager_budget = active_ws.map_or(DEFAULT_ROOTFS_EAGER_PREFETCH_BYTES, |ws| {
            DEFAULT_ROOTFS_EAGER_PREFETCH_BYTES.max(ws.packed_wire_bytes())
        });
        let lazy = self.open_or_create_lazy_chunked_with_tuning(
            index.logical_bytes,
            &index.chunk_index,
            remote,
            self.remote_prefetch_chunks
                .clamp(1, DEFAULT_ROOTFS_REMOTE_PREFETCH_CHUNKS),
            eager_budget,
            active_ws,
        )?;
        Ok(Some(LazyChunkedRootfs {
            index,
            lazy,
            working_set_override: validated_override,
        }))
    }

    /// Packs recorded hot chunk indices from an existing [`MemoryChunkIndex`]
    /// into a single contiguous CAS blob (`WorkingSetPackedBlob`) in exact
    /// first-access order without re-compressing already-encoded chunks.
    ///
    /// All-zero chunks (`blob_len == 0`) are skipped from the packed wire blob
    /// (since zero chunks resolve locally at zero wire cost) while remaining
    /// valid in `hot_chunk_indices`. The packed blob's SHA-256 is computed and
    /// committed atomically to local CAS.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `chunk_index` is invalid, its backing
    /// `chunked_blob` cannot be verified/resolved, or staging/CAS I/O fails.
    #[allow(clippy::too_many_lines)]
    pub fn pack_working_set_from_chunk_index(
        &self,
        chunk_index: &MemoryChunkIndex,
        hot_chunk_indices: &[u32],
        hot_page_offsets: &[u64],
        max_working_set_bytes: u64,
    ) -> Result<WorkingSetProfile, StorageError> {
        self.ensure_layout()?;
        let logical_bytes = chunk_index
            .chunks
            .iter()
            .fold(0_u64, |acc, c| acc.saturating_add(u64::from(c.raw_len)));
        validate_memory_chunk_index(chunk_index, logical_bytes)?;
        let chunk_bytes = chunk_index.chunk_bytes;
        let max_chunks = usize::try_from(max_working_set_bytes.div_ceil(u64::from(chunk_bytes)))
            .unwrap_or(usize::MAX);
        let max_pages = usize::try_from(max_working_set_bytes.div_ceil(4096)).unwrap_or(usize::MAX);

        let ordered_chunks: Vec<u32> = dedup_preserve_order_u32(hot_chunk_indices, max_chunks)
            .into_iter()
            .filter(|&ci| usize::try_from(ci).is_ok_and(|idx| idx < chunk_index.chunks.len()))
            .collect();
        let ordered_pages: Vec<u64> = dedup_preserve_order_u64(hot_page_offsets, max_pages)
            .into_iter()
            .filter(|&off| off < logical_bytes)
            .collect();

        if ordered_chunks.is_empty() {
            return Ok(WorkingSetProfile {
                schema_version: WORKING_SET_SCHEMA_VERSION,
                chunk_bytes,
                hot_chunk_indices: Vec::new(),
                hot_page_offsets: ordered_pages,
                packed_blob: None,
            });
        }

        let (verified_chunked, chunked_path) =
            self.verify_and_resolve_unlocked(&chunk_index.chunked_blob.digest)?;
        if verified_chunked.bytes != chunk_index.chunked_blob.bytes {
            return Err(StorageError::Backend(format!(
                "verified chunked blob size {} does not match chunk index size {}",
                verified_chunked.bytes, chunk_index.chunked_blob.bytes
            )));
        }
        let chunked_file = SnapshotFile::open(&chunked_path)?;
        let temp_packed = self.temp_path("working-set-pack")?;

        let packed_result = (|| -> Result<Option<WorkingSetPackedBlob>, StorageError> {
            let mut output = File::create(&temp_packed).map_err(StorageError::Io)?;
            let mut hasher = Sha256::new();
            let mut blob_offset = 0_u64;
            let mut total_raw_bytes = 0_u64;
            let mut entries = Vec::with_capacity(ordered_chunks.len());
            let mut scratch = Vec::new();

            for &ci in &ordered_chunks {
                let idx = usize::try_from(ci).map_err(|_| {
                    StorageError::Backend("working set chunk index overflow".into())
                })?;
                let chunk = &chunk_index.chunks[idx];
                if chunk.blob_len == 0 {
                    continue;
                }
                let raw_sha256 = chunk.raw_sha256.clone().ok_or_else(|| {
                    StorageError::Backend(format!("non-zero backing chunk {ci} missing raw_sha256"))
                })?;
                let blob_len_usize = usize::try_from(chunk.blob_len).map_err(|_| {
                    StorageError::Backend("working set chunk blob_len overflow".into())
                })?;
                scratch.resize(blob_len_usize, 0);
                chunked_file.read_exact_at(&mut scratch[..blob_len_usize], chunk.blob_offset)?;
                output
                    .write_all(&scratch[..blob_len_usize])
                    .map_err(StorageError::Io)?;
                hasher.update(&scratch[..blob_len_usize]);

                entries.push(WorkingSetChunkEntry {
                    chunk_index: ci,
                    blob_offset,
                    blob_len: chunk.blob_len,
                    raw_len: chunk.raw_len,
                    compressed: chunk.compressed,
                    raw_sha256,
                });
                blob_offset = blob_offset
                    .checked_add(u64::from(chunk.blob_len))
                    .ok_or_else(|| {
                        StorageError::Backend("working set packed blob offset overflow".into())
                    })?;
                total_raw_bytes = total_raw_bytes
                    .checked_add(u64::from(chunk.raw_len))
                    .ok_or_else(|| {
                        StorageError::Backend("working set total_raw_bytes overflow".into())
                    })?;
            }

            if entries.is_empty() {
                drop(output);
                let _ = fs::remove_file(&temp_packed);
                return Ok(None);
            }

            output.flush().map_err(StorageError::Io)?;
            if self.remote.is_none() {
                output.sync_all().map_err(StorageError::Io)?;
            }
            drop(output);

            let digest = Digest(hex_encode(&hasher.finalize()));
            let object = self.object_path(&digest);
            Self::commit_object(&temp_packed, &object)?;
            self.promote_hot_without_eviction(&digest)?;
            self.record_verified(&digest, &object, blob_offset);
            Ok(Some(WorkingSetPackedBlob {
                blob: BlobRef {
                    digest,
                    bytes: blob_offset,
                },
                total_raw_bytes,
                entries,
            }))
        })();
        if packed_result.is_err() {
            let _ = fs::remove_file(&temp_packed);
        }
        let packed_blob = packed_result?;
        let profile = WorkingSetProfile {
            schema_version: WORKING_SET_SCHEMA_VERSION,
            chunk_bytes,
            hot_chunk_indices: ordered_chunks,
            hot_page_offsets: ordered_pages,
            packed_blob,
        };
        validate_working_set_profile(&profile, chunk_index)?;
        Ok(profile)
    }

    /// Packs recorded hot chunks directly from a raw local memory or rootfs
    /// image file into a contiguous zstd-compressed CAS blob
    /// ([`WorkingSetPackedBlob`]) in exact first-access order.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `chunk_bytes == 0`, reading `raw_path`
    /// fails, compression fails, or committing to CAS fails.
    #[allow(clippy::too_many_lines)]
    pub fn pack_working_set_from_raw_file(
        &self,
        raw_path: &Path,
        logical_bytes: u64,
        chunk_bytes: u32,
        hot_chunk_indices: &[u32],
        hot_page_offsets: &[u64],
        max_working_set_bytes: u64,
    ) -> Result<WorkingSetProfile, StorageError> {
        self.ensure_layout()?;
        if chunk_bytes == 0 {
            return Err(StorageError::Backend(
                "working set chunk_bytes must be non-zero".into(),
            ));
        }
        let chunk_size_u64 = u64::from(chunk_bytes);
        let chunk_count = logical_bytes.div_ceil(chunk_size_u64);
        let max_chunks =
            usize::try_from(max_working_set_bytes.div_ceil(chunk_size_u64)).unwrap_or(usize::MAX);
        let max_pages = usize::try_from(max_working_set_bytes.div_ceil(4096)).unwrap_or(usize::MAX);

        let ordered_chunks: Vec<u32> = dedup_preserve_order_u32(hot_chunk_indices, max_chunks)
            .into_iter()
            .filter(|&ci| u64::from(ci) < chunk_count)
            .collect();
        let ordered_pages: Vec<u64> = dedup_preserve_order_u64(hot_page_offsets, max_pages)
            .into_iter()
            .filter(|&off| off < logical_bytes)
            .collect();

        if ordered_chunks.is_empty() {
            return Ok(WorkingSetProfile {
                schema_version: WORKING_SET_SCHEMA_VERSION,
                chunk_bytes,
                hot_chunk_indices: Vec::new(),
                hot_page_offsets: ordered_pages,
                packed_blob: None,
            });
        }

        let level = self
            .remote
            .as_ref()
            .map_or(DEFAULT_COMPRESSION_LEVEL, |remote| {
                remote.precompressed_level()
            });
        let raw_file = SnapshotFile::open(raw_path)?;
        let temp_packed = self.temp_path("working-set-raw-pack")?;

        let packed_result = (|| -> Result<Option<WorkingSetPackedBlob>, StorageError> {
            let mut output = File::create(&temp_packed).map_err(StorageError::Io)?;
            let mut compressor = zstd::bulk::Compressor::new(level)
                .map_err(|err| StorageError::Backend(err.to_string()))?;
            let chunk_size = usize::try_from(chunk_bytes).map_err(|_| {
                StorageError::Backend("working set chunk_bytes exceeds usize".into())
            })?;
            let mut buf = vec![0_u8; chunk_size];
            let mut hasher = Sha256::new();
            let mut blob_offset = 0_u64;
            let mut total_raw_bytes = 0_u64;
            let mut entries = Vec::with_capacity(ordered_chunks.len());

            for &ci in &ordered_chunks {
                let offset = u64::from(ci).checked_mul(chunk_size_u64).ok_or_else(|| {
                    StorageError::Backend("working set chunk logical offset overflow".into())
                })?;
                if offset >= logical_bytes {
                    continue;
                }
                let raw_len =
                    u32::try_from((logical_bytes - offset).min(chunk_size_u64)).map_err(|_| {
                        StorageError::Backend("working set chunk raw_len overflow".into())
                    })?;
                let raw_len_usize = usize::try_from(raw_len).map_err(|_| {
                    StorageError::Backend("working set chunk raw_len overflow".into())
                })?;
                let slice = &mut buf[..raw_len_usize];
                raw_file.read_exact_at(slice, offset)?;
                let chunk = write_seekable_memory_chunk(
                    slice,
                    raw_len,
                    &mut blob_offset,
                    &mut compressor,
                    &mut output,
                    &mut hasher,
                )?;
                if chunk.blob_len == 0 {
                    continue;
                }
                let raw_sha256 = chunk.raw_sha256.ok_or_else(|| {
                    StorageError::Backend(
                        "non-zero encoded working set chunk missing digest".into(),
                    )
                })?;
                entries.push(WorkingSetChunkEntry {
                    chunk_index: ci,
                    blob_offset: chunk.blob_offset,
                    blob_len: chunk.blob_len,
                    raw_len: chunk.raw_len,
                    compressed: chunk.compressed,
                    raw_sha256,
                });
                total_raw_bytes =
                    total_raw_bytes
                        .checked_add(u64::from(raw_len))
                        .ok_or_else(|| {
                            StorageError::Backend("working set total_raw_bytes overflow".into())
                        })?;
            }

            if entries.is_empty() {
                drop(output);
                let _ = fs::remove_file(&temp_packed);
                return Ok(None);
            }

            output.flush().map_err(StorageError::Io)?;
            if self.remote.is_none() {
                output.sync_all().map_err(StorageError::Io)?;
            }
            drop(output);

            let digest = Digest(hex_encode(&hasher.finalize()));
            let object = self.object_path(&digest);
            Self::commit_object(&temp_packed, &object)?;
            self.promote_hot_without_eviction(&digest)?;
            self.record_verified(&digest, &object, blob_offset);
            Ok(Some(WorkingSetPackedBlob {
                blob: BlobRef {
                    digest,
                    bytes: blob_offset,
                },
                total_raw_bytes,
                entries,
            }))
        })();
        if packed_result.is_err() {
            let _ = fs::remove_file(&temp_packed);
        }
        let packed_blob = packed_result?;
        let profile = WorkingSetProfile {
            schema_version: WORKING_SET_SCHEMA_VERSION,
            chunk_bytes,
            hot_chunk_indices: ordered_chunks,
            hot_page_offsets: ordered_pages,
            packed_blob,
        };
        validate_working_set_profile_standalone(&profile, logical_bytes)?;
        Ok(profile)
    }

    /// Packs recorded hot rootfs chunks for `rootfs_digest` into a contiguous
    /// CAS blob, attaches the [`WorkingSetProfile`] onto the sidecar
    /// [`RootfsChunkIndex`], and publishes both locally and to the remote
    /// backend (if configured).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if no [`RootfsChunkIndex`] exists or cannot be
    /// built, or if packing/publication fails.
    pub fn pack_and_attach_rootfs_working_set(
        &self,
        rootfs_digest: &Digest,
        hot_chunk_indices: &[u32],
        max_rootfs_bytes: u64,
    ) -> Result<RootfsChunkIndex, StorageError> {
        self.ensure_layout()?;
        let local_index_path = self.rootfs_chunk_index_path(rootfs_digest);
        let mut rootfs_index = if let Ok(raw) = fs::read(&local_index_path)
            && let Ok(cached) = serde_json::from_slice::<RootfsChunkIndex>(&raw)
            && cached.rootfs_digest == *rootfs_digest
            && validate_rootfs_chunk_index(&cached).is_ok()
        {
            cached
        } else if let Some(remote) = &self.remote
            && let Some(fetched) = remote.fetch_rootfs_chunk_index(rootfs_digest)?
        {
            validate_rootfs_chunk_index(&fetched)?;
            fetched
        } else if let Some(built) = self.build_and_publish_rootfs_chunk_index(rootfs_digest)? {
            built
        } else {
            return Err(StorageError::Backend(format!(
                "no RootfsChunkIndex available for rootfs {rootfs_digest}"
            )));
        };

        let profile = self.pack_working_set_from_chunk_index(
            &rootfs_index.chunk_index,
            hot_chunk_indices,
            &[],
            max_rootfs_bytes,
        )?;
        if let Some(remote) = self.writable_remote()
            && let Some(packed) = &profile.packed_blob
        {
            let packed_path = self.object_path(&packed.blob.digest);
            remote.publish_raw_blob(&packed.blob.digest, &packed_path, packed.blob.bytes)?;
        }
        rootfs_index.working_set = (!profile.is_empty()).then_some(profile);
        validate_rootfs_chunk_index(&rootfs_index)?;
        let encoded = serde_json::to_vec(&rootfs_index).map_err(StorageError::Json)?;
        write_atomic(&local_index_path, &encoded)?;
        if let Some(remote) = self.writable_remote() {
            remote.publish_rootfs_chunk_index(&rootfs_index)?;
        }
        Ok(rootfs_index)
    }

    /// Packs recorded guest-memory and/or rootfs working sets into contiguous
    /// CAS blobs, attaches them to `CheckpointManifest` / `MemoryChunkIndex`
    /// (and optionally the base rootfs sidecar [`RootfsChunkIndex`]), publishes
    /// the raw working-set blobs and updated manifest to the remote backend,
    /// and returns the updated [`CheckpointManifest`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if loading the checkpoint, packing chunks,
    /// validating profiles, or publishing blobs/manifests fails.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn pack_and_attach_checkpoint_working_set(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        memory_hot_chunks: &[u32],
        memory_hot_pages: &[u64],
        max_memory_bytes: u64,
        rootfs_hot_chunks: &[u32],
        rootfs_chunk_bytes: Option<u32>,
        max_rootfs_bytes: u64,
    ) -> Result<CheckpointManifest, StorageError> {
        let mut manifest = self.load_checkpoint(sandbox_id, checkpoint_id)?;
        let mut blobs_to_publish: Vec<BlobRef> = Vec::new();

        if (!memory_hot_chunks.is_empty() || !memory_hot_pages.is_empty()) && max_memory_bytes > 0 {
            if let Some(chunk_index) = manifest.memory_chunk_index.as_mut() {
                let mut derived_chunks = memory_hot_chunks.to_vec();
                if derived_chunks.is_empty() && chunk_index.chunk_bytes > 0 {
                    let cb = u64::from(chunk_index.chunk_bytes);
                    for &page_off in memory_hot_pages {
                        if let Ok(ci) = u32::try_from(page_off / cb) {
                            derived_chunks.push(ci);
                        }
                    }
                }
                let profile = self.pack_working_set_from_chunk_index(
                    chunk_index,
                    &derived_chunks,
                    memory_hot_pages,
                    max_memory_bytes,
                )?;
                if let Some(packed) = &profile.packed_blob {
                    blobs_to_publish.push(packed.blob.clone());
                }
                chunk_index.working_set = (!profile.is_empty()).then_some(profile);
            } else if self.object_path(&manifest.memory.digest).is_file() {
                let cb = self.memory_chunk_bytes.max(1);
                let mut derived_chunks = memory_hot_chunks.to_vec();
                if derived_chunks.is_empty() {
                    let cb_u64 = u64::from(cb);
                    for &page_off in memory_hot_pages {
                        if let Ok(ci) = u32::try_from(page_off / cb_u64) {
                            derived_chunks.push(ci);
                        }
                    }
                }
                let raw_path = self.object_path(&manifest.memory.digest);
                let profile = self.pack_working_set_from_raw_file(
                    &raw_path,
                    manifest.memory.bytes,
                    cb,
                    &derived_chunks,
                    memory_hot_pages,
                    max_memory_bytes,
                )?;
                if let Some(packed) = &profile.packed_blob {
                    blobs_to_publish.push(packed.blob.clone());
                }
                if !profile.is_empty() {
                    manifest
                        .working_set
                        .get_or_insert_with(CheckpointWorkingSet::default)
                        .memory = Some(profile);
                }
            }
        }

        if !rootfs_hot_chunks.is_empty() && max_rootfs_bytes > 0 {
            let rootfs_blob_ref = if manifest.writable_delta.is_some() {
                manifest.base_layer.clone()
            } else {
                manifest.writable_layer.clone()
            };
            let local_index_path = self.rootfs_chunk_index_path(&rootfs_blob_ref.digest);
            let existing_rootfs_idx = if let Ok(raw) = fs::read(&local_index_path)
                && let Ok(cached) = serde_json::from_slice::<RootfsChunkIndex>(&raw)
                && cached.rootfs_digest == rootfs_blob_ref.digest
                && validate_rootfs_chunk_index(&cached).is_ok()
            {
                Some(cached)
            } else if let Some(remote) = &self.remote {
                remote
                    .fetch_rootfs_chunk_index(&rootfs_blob_ref.digest)?
                    .filter(|idx| validate_rootfs_chunk_index(idx).is_ok())
            } else {
                None
            };

            let rootfs_profile = if let Some(ref rootfs_idx) = existing_rootfs_idx {
                let profile = self.pack_working_set_from_chunk_index(
                    &rootfs_idx.chunk_index,
                    rootfs_hot_chunks,
                    &[],
                    max_rootfs_bytes,
                )?;
                Some(profile)
            } else if self.object_path(&rootfs_blob_ref.digest).is_file() {
                let cb = rootfs_chunk_bytes.unwrap_or(self.memory_chunk_bytes).max(1);
                let raw_path = self.object_path(&rootfs_blob_ref.digest);
                let profile = self.pack_working_set_from_raw_file(
                    &raw_path,
                    rootfs_blob_ref.bytes,
                    cb,
                    rootfs_hot_chunks,
                    &[],
                    max_rootfs_bytes,
                )?;
                Some(profile)
            } else {
                None
            };

            if let Some(profile) = rootfs_profile
                && !profile.is_empty()
            {
                if let Some(packed) = &profile.packed_blob {
                    blobs_to_publish.push(packed.blob.clone());
                }
                // Also persist onto the sidecar RootfsChunkIndex when it has no
                // working set yet so standalone `open_lazy_rootfs` benefits too.
                if let Some(mut rootfs_idx) = existing_rootfs_idx
                    && rootfs_idx.working_set.is_none()
                    && validate_working_set_profile(&profile, &rootfs_idx.chunk_index).is_ok()
                {
                    if let Some(remote) = self.writable_remote()
                        && let Some(packed) = &profile.packed_blob
                    {
                        let packed_path = self.object_path(&packed.blob.digest);
                        remote.publish_raw_blob(
                            &packed.blob.digest,
                            &packed_path,
                            packed.blob.bytes,
                        )?;
                    }
                    rootfs_idx.working_set = Some(profile.clone());
                    let encoded = serde_json::to_vec(&rootfs_idx).map_err(StorageError::Json)?;
                    let _ = write_atomic(&local_index_path, &encoded);
                    if let Some(remote) = self.writable_remote() {
                        let _ = remote.publish_rootfs_chunk_index(&rootfs_idx);
                    }
                }
                manifest
                    .working_set
                    .get_or_insert_with(CheckpointWorkingSet::default)
                    .rootfs = Some(profile);
            }
        }

        if manifest
            .working_set
            .as_ref()
            .is_some_and(CheckpointWorkingSet::is_empty)
        {
            manifest.working_set = None;
        }

        let path = self.manifest_path(sandbox_id, checkpoint_id);
        validate_manifest(&manifest, sandbox_id, checkpoint_id, &path)?;

        if let Some(remote) = self.writable_remote() {
            for blob in &blobs_to_publish {
                let source = self.object_path(&blob.digest);
                remote.publish_raw_blob(&blob.digest, &source, blob.bytes)?;
            }
            remote.publish_manifest(&manifest)?;
        }

        let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
        write_atomic(&path, &encoded)?;
        Ok(manifest)
    }

    /// Reads and verifies all packed extents from `delta` and invokes `apply`
    /// for each `(logical_offset, bytes)` range. Used to replay a checkpoint's
    /// `writable_delta` onto a fresh `ublk` `CoW` overlay without downloading
    /// the multi-GiB base rootfs image.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `delta` is malformed, its packed blob is
    /// missing or corrupt, or `apply` returns an I/O error.
    pub fn replay_disk_delta<F>(
        &self,
        delta: &DiskDeltaRef,
        mut apply: F,
    ) -> Result<(), StorageError>
    where
        F: FnMut(u64, &[u8]) -> io::Result<()>,
    {
        validate_disk_delta(delta, delta.logical_bytes)?;
        let Some(packed) = &delta.packed_blob else {
            return Ok(());
        };
        let (verified, packed_path) = self.verify_and_resolve_unlocked(&packed.digest)?;
        if verified.bytes != packed.bytes {
            return Err(StorageError::Backend(format!(
                "verified disk delta packed blob size {} does not match manifest size {}",
                verified.bytes, packed.bytes
            )));
        }
        let mut packed_file = File::open(&packed_path).map_err(StorageError::Io)?;
        with_io_buf(|buf| -> Result<(), StorageError> {
            for extent in &delta.extents {
                packed_file
                    .seek(SeekFrom::Start(extent.blob_offset_bytes))
                    .map_err(StorageError::Io)?;
                let mut remaining = extent.length_bytes;
                let mut logical_cursor = extent.offset_bytes;
                while remaining > 0 {
                    let take =
                        usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
                    packed_file
                        .read_exact(&mut buf[..take])
                        .map_err(StorageError::Io)?;
                    apply(logical_cursor, &buf[..take]).map_err(StorageError::Io)?;
                    logical_cursor = logical_cursor.saturating_add(take as u64);
                    remaining = remaining.saturating_sub(take as u64);
                }
            }
            Ok(())
        })
    }

    fn import_cow_overlay_delta_unlocked(
        &self,
        base: &BlobRef,
        overlay_path: &Path,
        dirty_ranges: &[(u64, u64)],
    ) -> Result<ImportedWritableLayer, StorageError> {
        let mut dirty_bytes = 0_u64;
        let mut normalized_ranges = Vec::with_capacity(dirty_ranges.len());
        for &(offset, len) in dirty_ranges {
            if len == 0 {
                continue;
            }
            let end = offset
                .checked_add(len)
                .ok_or_else(|| StorageError::Backend("cow overlay dirty extent overflow".into()))?;
            if end > base.bytes {
                return Err(StorageError::Backend(format!(
                    "cow overlay dirty extent [{offset}..{end}) exceeds base size {}",
                    base.bytes
                )));
            }
            dirty_bytes = dirty_bytes.checked_add(len).ok_or_else(|| {
                StorageError::Backend("cow overlay total dirty bytes overflow".into())
            })?;
            normalized_ranges.push((offset, len));
        }

        if dirty_bytes == 0 {
            return Ok(ImportedWritableLayer {
                writable_layer: base.clone(),
                writable_delta: Some(DiskDeltaRef {
                    logical_bytes: base.bytes,
                    block_bytes: DISK_DELTA_BLOCK_BYTES,
                    packed_blob: None,
                    extents: Vec::new(),
                }),
                packed_precompressed_source: None,
                packed_precompression_attempted: false,
            });
        }

        let mut overlay_file = File::open(overlay_path).map_err(StorageError::Io)?;
        let imported = self.pack_file_extents_to_cas(
            &mut overlay_file,
            &normalized_ranges,
            dirty_bytes,
            "cow-disk-delta-pack",
        )?;
        let packed_blob = imported.blob;
        let mut blob_offset = 0_u64;
        let mut extents = Vec::with_capacity(normalized_ranges.len());
        for (ext_offset, ext_len) in normalized_ranges {
            extents.push(DiskDeltaExtent {
                offset_bytes: ext_offset,
                length_bytes: ext_len,
                blob_offset_bytes: blob_offset,
            });
            blob_offset = blob_offset.checked_add(ext_len).ok_or_else(|| {
                StorageError::Backend("cow disk delta packed blob offset overflow".into())
            })?;
        }
        Ok(ImportedWritableLayer {
            writable_layer: base.clone(),
            writable_delta: Some(DiskDeltaRef {
                logical_bytes: base.bytes,
                block_bytes: DISK_DELTA_BLOCK_BYTES,
                packed_blob: Some(packed_blob),
                extents,
            }),
            packed_precompressed_source: imported.precompressed_source,
            packed_precompression_attempted: imported.precompression_attempted,
        })
    }

    /// Commits a local full checkpoint directly from a `ublk` `CoW` overlay file
    /// and its dirty block extents without requiring the multi-GiB `base`
    /// rootfs blob to exist locally on disk.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if packing extents, importing VM state/memory,
    /// or persisting the manifest/WAL fails.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn commit_checkpoint_from_cow_extents_local_with_compat(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        base: &BlobRef,
        overlay_path: &Path,
        dirty_ranges: &[(u64, u64)],
        snapshot_path: &Path,
        memory_path: &Path,
        runtime_compat: Option<RuntimeCompatFingerprint>,
    ) -> Result<CheckpointLocalCommit, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        self.ensure_layout()?;
        let has_writable_remote = self.has_remote();
        let mut temp_cleanup = TempFileCleanup::default();
        let mut local_pins: Vec<Digest> = Vec::new();

        let commit_res = (|| -> Result<CheckpointLocalCommit, StorageError> {
            let import_started_at = Instant::now();
            let imported_writable =
                self.import_cow_overlay_delta_unlocked(base, overlay_path, dirty_ranges)?;
            temp_cleanup.track(imported_writable.packed_precompressed_source.clone());
            if has_writable_remote
                && let Some(packed) = imported_writable
                    .writable_delta
                    .as_ref()
                    .and_then(|d| d.packed_blob.as_ref())
            {
                self.pin_upload_digests(std::slice::from_ref(&packed.digest));
                local_pins.push(packed.digest.clone());
            }
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "cow_writable_import",
                import_started_at.elapsed(),
            );

            let vm_state = self.put_immutable_file_unlocked_with_remote(snapshot_path, false)?;
            temp_cleanup.track(vm_state.precompressed_source.clone());
            if has_writable_remote {
                self.pin_upload_digests(std::slice::from_ref(&vm_state.blob.digest));
                local_pins.push(vm_state.blob.digest.clone());
            }

            let memory =
                self.put_immutable_file_unlocked_with_options(memory_path, false, false)?;
            temp_cleanup.track(memory.precompressed_source.clone());
            if has_writable_remote {
                self.pin_upload_digests(std::slice::from_ref(&memory.blob.digest));
                local_pins.push(memory.blob.digest.clone());
            }

            let manifest = CheckpointManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                sandbox_id: sandbox_id.to_owned(),
                checkpoint_id: checkpoint_id.to_owned(),
                base_layer: base.clone(),
                writable_layer: imported_writable.writable_layer,
                writable_delta: imported_writable.writable_delta,
                vm_state: vm_state.blob,
                memory: memory.blob,
                memory_chunk_index: None,
                memory_layers: Vec::new(),
                working_set: None,
                runtime_compat: runtime_compat.or_else(|| self.default_runtime_compat.clone()),
                created_at_unix_ms: unix_now_ms(),
            };
            let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
            write_atomic(&self.manifest_path(sandbox_id, checkpoint_id), &encoded)?;

            let pending_upload = if has_writable_remote {
                let blobs = manifest_digests(&manifest);
                self.pin_upload_digests(&blobs);
                self.unpin_upload_digests(&local_pins);
                local_pins.clone_from(&blobs);
                let writable_bytes = manifest
                    .writable_delta
                    .as_ref()
                    .and_then(|d| d.packed_blob.as_ref())
                    .map_or(0, |b| b.bytes);
                let estimated_bytes = manifest
                    .vm_state
                    .bytes
                    .saturating_add(manifest.memory.bytes)
                    .saturating_add(writable_bytes);
                let pending = PendingRemoteUpload {
                    sandbox_id: sandbox_id.to_owned(),
                    checkpoint_id: checkpoint_id.to_owned(),
                    blobs,
                    estimated_bytes,
                    needs_memory_chunk_index: self.chunked_lazy_memory,
                    raw_blob_digest: None,
                    enqueued_at_unix_ms: unix_now_ms(),
                };
                self.write_pending_remote_upload(&pending)?;
                Some(pending)
            } else {
                self.record_local_only_manifest(
                    sandbox_id,
                    checkpoint_id,
                    &manifest_digests(&manifest),
                )?;
                None
            };
            Ok(CheckpointLocalCommit {
                manifest,
                pending_upload,
            })
        })();

        drop(temp_cleanup);
        if commit_res.is_err() && !local_pins.is_empty() && has_writable_remote {
            self.unpin_upload_digests(&local_pins);
        }
        commit_res
    }

    /// Returns the local filesystem path for immutable CAS blob `digest` if it
    /// is currently resident in this node's local CAS (never hits peers/remote).
    #[must_use]
    pub fn local_object_path(&self, digest: &Digest) -> Option<PathBuf> {
        let path = self.object_path(digest);
        path.is_file().then_some(path)
    }

    /// Returns the local `NVMe` cache path for a previously cached peer byte range
    /// `[start, end_inclusive]` of CAS blob `digest` (Issue #85 Phase 1/2).
    #[must_use]
    pub fn local_peer_range_path(
        &self,
        digest: &Digest,
        start: u64,
        end_inclusive: u64,
    ) -> Option<PathBuf> {
        let path = self.peer_range_path(digest, start, end_inclusive);
        path.is_file().then_some(path)
    }

    /// Returns whether this store's configured upstream remote backend supports
    /// byte-range reads (`HTTP 206 Range` / S3 Range GET).
    #[must_use]
    pub fn remote_supports_range_fetch(&self) -> bool {
        self.remote
            .as_ref()
            .is_some_and(|remote| remote.supports_range_fetch())
    }

    /// Fetches byte range `[start, start + length)` of immutable CAS blob
    /// `digest` from the configured upstream remote backend, caches it
    /// atomically under `<root>/cache/peer-ranges/`, and enforces the unified
    /// host `NVMe` cache budget (used by Tier-2 `CacheOnly` nodes on HTTP 206
    /// singleflight miss).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] when no remote backend is configured, range
    /// arithmetic overflows, the upstream fetch fails, or local persistence fails.
    pub fn fetch_and_cache_peer_range(
        &self,
        digest: &Digest,
        start: u64,
        length: u64,
    ) -> Result<(Vec<u8>, PathBuf), StorageError> {
        if length == 0 {
            return Err(StorageError::Backend(
                "peer range length must be non-zero".into(),
            ));
        }
        let end_inclusive = start
            .checked_add(length - 1)
            .ok_or_else(|| StorageError::Backend("peer range offset overflow".into()))?;
        let path = self.peer_range_path(digest, start, end_inclusive);
        if path.is_file()
            && let Ok(existing) = fs::read(&path)
            && existing.len() as u64 == length
        {
            return Ok((existing, path));
        }
        let Some(remote) = &self.remote else {
            return Err(StorageError::ObjectNotFound(blob_key(digest)));
        };
        let bytes = remote.fetch_blob_range(digest, start, length)?;
        if bytes.is_empty() {
            return Err(StorageError::ObjectNotFound(blob_key(digest)));
        }
        let actual_end = start
            .checked_add((bytes.len() as u64).saturating_sub(1))
            .ok_or_else(|| StorageError::Backend("peer range end overflow".into()))?;
        let cache_path = self.peer_range_path(digest, start, actual_end);
        self.ensure_layout()?;
        write_atomic(&cache_path, &bytes)?;
        if self.nvme_budget.is_some() {
            self.sync_shared_nvme_budget(&[]);
        } else {
            let max_range_bytes = self.config.warm_cache_capacity_bytes;
            let _ = self.trim_peer_range_cache(max_range_bytes);
        }
        Ok((bytes, cache_path))
    }

    /// Reads the raw JSON bytes of a checkpoint manifest strictly from this
    /// node's local manifest directory (never hits peers/remote).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on invalid path components or local I/O failure.
    pub fn load_local_manifest_bytes(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let path = self.manifest_path(sandbox_id, checkpoint_id);
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(StorageError::Io(error)),
        }
    }

    /// Loads checkpoint manifest JSON bytes from local storage or, on miss,
    /// fetches and caches the manifest from the configured remote backend
    /// (used by Tier-2 `CacheOnly` nodes with `allow_upstream_fetch = true`).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on invalid path components or backend/I/O error.
    pub fn load_or_fetch_manifest_bytes(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        if let Some(bytes) = self.load_local_manifest_bytes(sandbox_id, checkpoint_id)? {
            return Ok(Some(bytes));
        }
        match self.load_checkpoint(sandbox_id, checkpoint_id) {
            Ok(_) => self.load_local_manifest_bytes(sandbox_id, checkpoint_id),
            Err(StorageError::ManifestNotFound { .. } | StorageError::ObjectNotFound(_)) => {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    fn verified_index_path(root: &Path) -> PathBuf {
        root.join("verified-cache.json")
    }

    fn load_verified_index(
        root: &Path,
    ) -> (
        LockFreeMap<Digest, VerifiedFingerprint>,
        LockFreeMap<PathBuf, PersistedSourceImport>,
    ) {
        let verified_map = LockFreeMap::new();
        let source_map = LockFreeMap::new();
        let path = Self::verified_index_path(root);
        let Ok(bytes) = fs::read(&path) else {
            return (verified_map, source_map);
        };
        let Ok(index) = serde_json::from_slice::<PersistedVerifiedIndex>(&bytes) else {
            return (verified_map, source_map);
        };
        {
            let v_guard = verified_map.pin();
            for (digest, fp) in index.verified_blobs {
                v_guard.insert(digest, fp);
            }
        }
        {
            let s_guard = source_map.pin();
            for (src_path, entry) in index.source_imports {
                s_guard.insert(src_path, entry);
            }
        }
        (verified_map, source_map)
    }

    fn persist_verified_index(&self) {
        if !self.root.is_dir() {
            return;
        }
        let Ok(_guard) = self.verified_persist_lock.lock() else {
            return;
        };
        let mut verified_blobs = BTreeMap::new();
        {
            let guard = self.verified_cache.pin();
            for (digest, fp) in &guard {
                verified_blobs.insert(digest.clone(), *fp);
            }
        }
        let mut source_imports = BTreeMap::new();
        {
            let guard = self.source_import_cache.pin();
            for (path, entry) in &guard {
                source_imports.insert(path.clone(), entry.clone());
            }
        }
        let index = PersistedVerifiedIndex {
            verified_blobs,
            source_imports,
        };
        let Ok(encoded) = serde_json::to_vec(&index) else {
            return;
        };
        let target = Self::verified_index_path(&self.root);
        let temp = self.root.join(format!(
            ".verified-cache-{}-{}.tmp",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        if fs::write(&temp, encoded).is_ok() {
            if fs::rename(&temp, &target).is_err() {
                let _ = fs::remove_file(&temp);
            }
        } else {
            let _ = fs::remove_file(&temp);
        }
    }

    fn record_verified(&self, digest: &Digest, path: &Path, bytes: u64) {
        if bytes >= VERIFIED_CACHE_MIN_BYTES
            && let Ok(metadata) = fs::metadata(path)
            && metadata.len() == bytes
        {
            let fp = VerifiedFingerprint::from_metadata(&metadata);
            let changed = self.verified_cache.pin().insert(digest.clone(), fp) != Some(&fp);
            if changed {
                self.persist_verified_index();
            }
        }
    }

    fn record_source_import(
        &self,
        source: &Path,
        fingerprint: VerifiedFingerprint,
        digest: &Digest,
        bytes: u64,
    ) {
        if bytes < VERIFIED_CACHE_MIN_BYTES {
            return;
        }
        let key = fs::canonicalize(source).unwrap_or_else(|_| source.to_path_buf());
        let entry = PersistedSourceImport {
            fingerprint,
            digest: digest.clone(),
            bytes,
        };
        let changed = self.source_import_cache.pin().insert(key, entry.clone()) != Some(&entry);
        if changed {
            self.persist_verified_index();
        }
    }

    fn invalidate_verified(&self, digest: &Digest) {
        let removed_verified = self.verified_cache.pin().remove(digest).is_some();
        let mut removed_source = false;
        {
            let guard = self.source_import_cache.pin();
            let stale_keys: Vec<PathBuf> = guard
                .iter()
                .filter(|(_, entry)| entry.digest == *digest)
                .map(|(path, _)| path.clone())
                .collect();
            for key in stale_keys {
                if guard.remove(&key).is_some() {
                    removed_source = true;
                }
            }
        }
        if removed_verified || removed_source {
            self.persist_verified_index();
        }
    }

    /// Imports bytes into the CAS.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the blob cannot be committed.
    pub fn put_bytes(&self, bytes: &[u8]) -> Result<BlobRef, StorageError> {
        self.put_bytes_unlocked(bytes)
    }

    fn put_bytes_unlocked(&self, bytes: &[u8]) -> Result<BlobRef, StorageError> {
        self.put_bytes_unlocked_with_remote(bytes, true)
    }

    fn put_bytes_unlocked_with_remote(
        &self,
        bytes: &[u8],
        publish_remote: bool,
    ) -> Result<BlobRef, StorageError> {
        self.put_bytes_unlocked_with_options(bytes, publish_remote, true, true)
    }

    fn put_bytes_unlocked_with_options(
        &self,
        bytes: &[u8],
        publish_remote: bool,
        sync_local: bool,
        enforce_cache: bool,
    ) -> Result<BlobRef, StorageError> {
        self.ensure_layout()?;
        let digest = Digest::from_bytes(bytes);
        let object = self.object_path(&digest);
        if object.is_file() {
            touch_object_mtime(&object);
        } else {
            let temp = self.temp_path("blob")?;
            let mut file = File::create(&temp).map_err(StorageError::Io)?;
            file.write_all(bytes).map_err(StorageError::Io)?;
            if sync_local {
                file.sync_all().map_err(StorageError::Io)?;
            }
            Self::commit_object(&temp, &object)?;
        }
        if publish_remote && let Some(remote) = self.writable_remote() {
            remote.publish_verified_blob(&digest, &object, bytes.len() as u64)?;
        }
        if enforce_cache && (publish_remote || !self.has_remote()) {
            self.promote_hot_with_protected(&digest, &[])?;
        } else {
            self.promote_hot_without_eviction(&digest)?;
        }
        self.record_verified(&digest, &object, bytes.len() as u64);
        Ok(BlobRef {
            digest,
            bytes: bytes.len() as u64,
        })
    }

    /// Imports a regular, non-symlink file into the CAS (and publishes it to the
    /// configured remote backend when present).
    ///
    /// # Errors
    ///
    /// Returns an error when the source is not a regular file or import fails.
    pub fn put_file(&self, source: &Path) -> Result<BlobRef, StorageError> {
        self.put_file_unlocked(source)
    }

    /// Imports a regular, non-symlink file into the node-local CAS without
    /// publishing it to any configured remote backend.
    ///
    /// Used on read-only launch paths (e.g., local static `/rootfs.ext4`) so
    /// starting a sandbox never triggers implicit remote object-store writes.
    /// If a remote checkpoint is later published, `commit_checkpoint` /
    /// `publish_checkpoint_remote` uploads `base_layer` on demand.
    ///
    /// # Errors
    ///
    /// Returns an error when the source is not a regular file or import fails.
    pub fn put_file_local_only(&self, source: &Path) -> Result<BlobRef, StorageError> {
        self.put_file_unlocked_with_remote(source, false)
    }

    /// Publishes an already-committed local CAS blob to the configured writable
    /// remote backend (if any) and promotes it into the hot tier.
    ///
    /// Returns `Ok(true)` when a writable remote backend is configured and the
    /// blob was published, or `Ok(false)` when the store is local-only (or the
    /// remote is read-only). Used by engine-agnostic asynchronous CAS writeback
    /// so container volumes and checkpoints commit locally in milliseconds and
    /// replicate to object storage off the hot path.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::BlobNotFound`] if the blob is not present locally,
    /// or an I/O / remote backend error if upload fails.
    pub fn publish_local_blob_remote(&self, digest: &Digest) -> Result<bool, StorageError> {
        let Some(remote) = self.writable_remote() else {
            return Ok(false);
        };
        let object = self.object_path(digest);
        let meta = fs::metadata(&object).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                StorageError::BlobNotFound(digest.clone())
            } else {
                StorageError::Io(err)
            }
        })?;
        remote.publish_verified_blob(digest, &object, meta.len())?;
        self.promote_hot_with_protected(digest, &[])?;
        Ok(true)
    }

    /// Publishes an already-committed local CAS blob directly under its raw key
    /// (bypassing outer transport compression) so HTTP `206 Range` reads on
    /// remote OSS address exact byte offsets (used by coalesced Pack Blobs).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::BlobNotFound`] if the blob is not present locally,
    /// or an I/O / remote backend error if upload fails.
    pub fn publish_local_raw_blob_remote(&self, digest: &Digest) -> Result<bool, StorageError> {
        let Some(remote) = self.writable_remote() else {
            return Ok(false);
        };
        let object = self.object_path(digest);
        let meta = fs::metadata(&object).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                StorageError::BlobNotFound(digest.clone())
            } else {
                StorageError::Io(err)
            }
        })?;
        remote.publish_raw_blob(digest, &object, meta.len())?;
        self.promote_hot_with_protected(digest, &[])?;
        Ok(true)
    }

    pub(crate) fn is_blob_remote_durable(&self, digest: &Digest) -> bool {
        match self.writable_remote() {
            Some(remote) => remote
                .list_blobs()
                .is_ok_and(|blobs| blobs.iter().any(|b| &b.digest == digest)),
            None => self.object_path(digest).is_file(),
        }
    }

    fn put_file_unlocked(&self, source: &Path) -> Result<BlobRef, StorageError> {
        self.put_file_unlocked_with_remote(source, true)
    }

    #[allow(clippy::too_many_lines)]
    fn put_file_unlocked_with_remote(
        &self,
        source: &Path,
        publish_remote: bool,
    ) -> Result<BlobRef, StorageError> {
        let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(source.to_owned()));
        }
        self.ensure_layout()?;

        // Fast path: if this exact source file (by device/inode/size/mtime) was
        // already imported into our immutable CAS and the CAS object's own
        // verified fingerprint still matches, skip re-hashing and copying the
        // entire (potentially multi-GiB sparse) image across daemon restarts.
        let source_fp = VerifiedFingerprint::from_metadata(&metadata);
        if metadata.len() >= VERIFIED_CACHE_MIN_BYTES {
            let source_key = fs::canonicalize(source).unwrap_or_else(|_| source.to_path_buf());
            let cached = self.source_import_cache.pin().get(&source_key).cloned();
            if let Some(entry) = cached
                && entry.fingerprint == source_fp
                && entry.bytes == metadata.len()
            {
                let object = self.object_path(&entry.digest);
                if let Ok(obj_meta) = fs::metadata(&object)
                    && obj_meta.len() == entry.bytes
                    && self.verified_cache.pin().get(&entry.digest)
                        == Some(&VerifiedFingerprint::from_metadata(&obj_meta))
                {
                    if publish_remote && let Some(remote) = self.writable_remote() {
                        remote.publish_verified_blob(&entry.digest, &object, entry.bytes)?;
                    }
                    if publish_remote || !self.has_remote() {
                        self.promote_hot_with_protected(&entry.digest, &[])?;
                    } else {
                        self.promote_hot_without_eviction(&entry.digest)?;
                    }
                    return Ok(BlobRef {
                        digest: entry.digest,
                        bytes: entry.bytes,
                    });
                }
            }
        }

        let temp = self.temp_path("blob")?;
        // Prefer an O(1) CoW reflink into our private staging path on XFS/APFS/btrfs
        // so sparse rootfs images keep 100% of their sparse holes and incur zero
        // disk writes during import. We hash the private reflinked file (`&temp`),
        // not `source`, so concurrent mutation of `source` cannot poison the CAS.
        let (digest, bytes, reflinked) = if reflink_copy::reflink(source, &temp).is_ok() {
            let mut staged = File::open(&temp).map_err(StorageError::Io)?;
            let (digest, bytes) = with_io_buf(|buffer| {
                let mut hasher = Sha256::new();
                let mut bytes = 0_u64;
                loop {
                    let read = staged.read(buffer).map_err(StorageError::Io)?;
                    if read == 0 {
                        break;
                    }
                    hasher.update(&buffer[..read]);
                    bytes = bytes.saturating_add(read as u64);
                }
                Ok::<_, StorageError>((Digest(hex_encode(&hasher.finalize())), bytes))
            })?;
            (digest, bytes, true)
        } else {
            let mut input = File::open(source).map_err(StorageError::Io)?;
            let mut output = File::create(&temp).map_err(StorageError::Io)?;
            let mut trailing_zeros = false;
            let (digest, bytes) = with_io_buf(|buffer| {
                let mut hasher = Sha256::new();
                let mut bytes = 0_u64;
                loop {
                    let read = input.read(buffer).map_err(StorageError::Io)?;
                    if read == 0 {
                        break;
                    }
                    let slice = &buffer[..read];
                    hasher.update(slice);
                    if slice.iter().all(|&b| b == 0) {
                        let skip = i64::try_from(read).map_err(|_| {
                            StorageError::Backend("sparse seek delta exceeds i64".into())
                        })?;
                        output
                            .seek(SeekFrom::Current(skip))
                            .map_err(StorageError::Io)?;
                        trailing_zeros = true;
                    } else {
                        output.write_all(slice).map_err(StorageError::Io)?;
                        trailing_zeros = false;
                    }
                    bytes = bytes.saturating_add(read as u64);
                }
                Ok::<_, StorageError>((Digest(hex_encode(&hasher.finalize())), bytes))
            })?;
            if trailing_zeros {
                output.set_len(bytes).map_err(StorageError::Io)?;
            }
            if !self.object_path(&digest).is_file() {
                output.sync_all().map_err(StorageError::Io)?;
            }
            (digest, bytes, false)
        };
        let object = self.object_path(&digest);
        if object.is_file() {
            touch_object_mtime(&object);
            let _ = fs::remove_file(&temp);
        } else {
            if reflinked {
                // Ensure the reflinked extent metadata is durable before rename.
                if let Ok(file) = File::open(&temp) {
                    let _ = file.sync_all();
                }
            }
            Self::commit_object(&temp, &object)?;
        }
        if publish_remote && let Some(remote) = self.writable_remote() {
            remote.publish_verified_blob(&digest, &object, bytes)?;
        }
        if publish_remote || !self.has_remote() {
            self.promote_hot_with_protected(&digest, &[])?;
        } else {
            self.promote_hot_without_eviction(&digest)?;
        }
        self.record_verified(&digest, &object, bytes);
        self.record_source_import(source, source_fp, &digest, bytes);
        Ok(BlobRef { digest, bytes })
    }

    /// Imports a snapshot or memory file while preserving the source path.
    ///
    /// Firecracker writes these files into the node staging directory. When
    /// that directory shares a filesystem with the CAS, linking the immutable
    /// file avoids copying hundreds of MiB through the host. The source is
    /// hashed before publication. Local-only stores sync the source here,
    /// while remote-backed stores use remote CAS publication as the
    /// durability barrier. Cross-filesystem links fall back to the durable
    /// atomic copy path.
    fn put_immutable_file_unlocked_with_remote(
        &self,
        source: &Path,
        publish_remote: bool,
    ) -> Result<ImportedBlob, StorageError> {
        self.put_immutable_file_unlocked_with_options(source, publish_remote, true)
    }

    #[allow(clippy::too_many_lines)]
    fn put_immutable_file_unlocked_with_options(
        &self,
        source: &Path,
        publish_remote: bool,
        allow_precompress: bool,
    ) -> Result<ImportedBlob, StorageError> {
        let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(source.to_owned()));
        }
        self.ensure_layout()?;
        let precompression_attempted = allow_precompress
            && self
                .remote
                .as_ref()
                .and_then(|remote| remote.precompressed_minimum_bytes())
                .is_some_and(|minimum| metadata.len() >= minimum);
        let stage_precompression = precompression_attempted
            && !self
                .remote
                .as_ref()
                .is_some_and(|remote| remote.precompressed_streaming());
        let compressed_path = stage_precompression
            .then(|| self.temp_path("compressed"))
            .transpose()?;
        let mut encoder = if let Some(path) = &compressed_path {
            let level = self
                .remote
                .as_ref()
                .map_or(DEFAULT_COMPRESSION_LEVEL, |remote| {
                    remote.precompressed_level()
                });
            let output = File::create(path).map_err(StorageError::Io)?;
            Some(
                zstd::stream::write::Encoder::new(output, level)
                    .map_err(|error| StorageError::Backend(error.to_string()))?,
            )
        } else {
            None
        };
        let mut input = File::open(source).map_err(StorageError::Io)?;
        let (digest, bytes) = with_io_buf(|buffer| {
            let mut hasher = Sha256::new();
            let mut bytes = 0_u64;
            loop {
                let read = input.read(buffer).map_err(StorageError::Io)?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
                if let Some(encoder) = encoder.as_mut() {
                    encoder
                        .write_all(&buffer[..read])
                        .map_err(StorageError::Io)?;
                }
                bytes = bytes.saturating_add(read as u64);
            }
            Ok::<_, StorageError>((Digest(hex_encode(&hasher.finalize())), bytes))
        })?;
        // With a remote artifact backend the remote CAS publication is the
        // durability barrier for this checkpoint. Calling fsync on a freshly
        // written Firecracker memory image here forces the entire guest RAM
        // to stable local storage before the upload can start. That turns a
        // 256 MiB checkpoint into a multi-second pause on network-attached
        // disks. The immutable object is still held open and uploaded before
        // its manifest is committed. Restore verifies the local copy and
        // refetches it from the remote CAS when a node reboot left it short.
        if !self.has_remote() {
            input.sync_all().map_err(StorageError::Io)?;
        }
        let precompressed_source = if let Some(encoder) = encoder {
            let output = encoder
                .finish()
                .map_err(|error| StorageError::Backend(error.to_string()))?;
            let compressed_bytes = output.metadata().map_err(StorageError::Io)?.len();
            if compressed_bytes < bytes {
                compressed_path
            } else {
                if let Some(path) = compressed_path {
                    let _ = fs::remove_file(path);
                }
                None
            }
        } else {
            None
        };
        let object = self.object_path(&digest);
        if object.is_file() {
            touch_object_mtime(&object);
        } else {
            let parent = object
                .parent()
                .ok_or_else(|| StorageError::InvalidPath(object.clone()))?;
            fs::create_dir_all(parent).map_err(StorageError::Io)?;
            match fs::hard_link(source, &object) {
                Ok(()) => {
                    if !self.has_remote() {
                        sync_parent(&object)?;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    touch_object_mtime(&object);
                }
                Err(_) => copy_atomic(source, &object)?,
            }
        }
        if publish_remote && let Some(remote) = self.writable_remote() {
            remote.publish_verified_blob(&digest, &object, bytes)?;
        }
        if publish_remote || !self.has_remote() {
            self.promote_hot_with_protected(&digest, &[])?;
        } else {
            self.promote_hot_without_eviction(&digest)?;
        }
        self.record_verified(&digest, &object, bytes);
        Ok(ImportedBlob {
            blob: BlobRef { digest, bytes },
            precompressed_source,
            precompression_attempted,
        })
    }

    fn import_memory_delta_unlocked(
        &self,
        source: &Path,
    ) -> Result<ImportedMemoryLayer, StorageError> {
        let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(source.to_owned()));
        }
        let logical_bytes = metadata.len();
        let mut input = File::open(source).map_err(StorageError::Io)?;
        let ranges = sparse_ranges(&input, logical_bytes)?;
        let mut total_dirty_bytes = 0_u64;
        for &(_, length) in &ranges {
            total_dirty_bytes = total_dirty_bytes
                .checked_add(length)
                .ok_or_else(|| StorageError::Backend("memory delta total size overflow".into()))?;
        }
        if total_dirty_bytes == 0 {
            return Ok(ImportedMemoryLayer {
                layer: MemoryLayerRef {
                    logical_bytes,
                    chunks: Vec::new(),
                    packed_blob: None,
                    shared: false,
                },
                packed_precompressed_source: None,
                packed_precompression_attempted: false,
            });
        }

        let imported = self.pack_file_extents_to_cas(
            &mut input,
            &ranges,
            total_dirty_bytes,
            "memory-delta-pack",
        )?;
        let packed_blob = imported.blob;
        let mut blob_offset = 0_u64;
        let mut chunks = Vec::with_capacity(ranges.len());
        for (offset, length) in ranges {
            chunks.push(MemoryChunkRef {
                offset_bytes: offset,
                blob: BlobRef {
                    digest: packed_blob.digest.clone(),
                    bytes: length,
                },
                blob_offset_bytes: blob_offset,
            });
            blob_offset = blob_offset.checked_add(length).ok_or_else(|| {
                StorageError::Backend("memory delta packed blob offset overflow".into())
            })?;
        }
        Ok(ImportedMemoryLayer {
            layer: MemoryLayerRef {
                logical_bytes,
                chunks,
                packed_blob: Some(packed_blob),
                shared: false,
            },
            packed_precompressed_source: imported.precompressed_source,
            packed_precompression_attempted: imported.precompression_attempted,
        })
    }

    fn import_writable_delta_unlocked(
        &self,
        base: &BlobRef,
        writable_rootfs: &Path,
    ) -> Result<ImportedWritableLayer, StorageError> {
        let metadata = fs::symlink_metadata(writable_rootfs).map_err(StorageError::Io)?;
        if !metadata.file_type().is_file() {
            return Err(StorageError::SourceNotRegularFile(
                writable_rootfs.to_owned(),
            ));
        }
        let writable_len = metadata.len();
        if writable_len != base.bytes || base.bytes == 0 {
            let writable_layer = self.put_file_unlocked_with_remote(writable_rootfs, false)?;
            return Ok(ImportedWritableLayer {
                writable_layer,
                writable_delta: None,
                packed_precompressed_source: None,
                packed_precompression_attempted: false,
            });
        }

        let base_path = self.resolve_unlocked(&base.digest)?;
        let mut base_file = File::open(&base_path).map_err(StorageError::Io)?;
        let mut writable_file = File::open(writable_rootfs).map_err(StorageError::Io)?;
        let Some(diff) = diff_files_by_block(
            &mut base_file,
            &mut writable_file,
            base.bytes,
            DISK_DELTA_BLOCK_BYTES,
            base.bytes / 2,
        )?
        else {
            drop(base_file);
            drop(writable_file);
            let writable_layer = self.put_file_unlocked_with_remote(writable_rootfs, false)?;
            return Ok(ImportedWritableLayer {
                writable_layer,
                writable_delta: None,
                packed_precompressed_source: None,
                packed_precompression_attempted: false,
            });
        };
        drop(base_file);
        let FileBlockDiff {
            ranges,
            dirty_bytes,
        } = diff;

        if dirty_bytes == 0 {
            return Ok(ImportedWritableLayer {
                writable_layer: base.clone(),
                writable_delta: Some(DiskDeltaRef {
                    logical_bytes: base.bytes,
                    block_bytes: DISK_DELTA_BLOCK_BYTES,
                    packed_blob: None,
                    extents: Vec::new(),
                }),
                packed_precompressed_source: None,
                packed_precompression_attempted: false,
            });
        }

        let imported = self.pack_file_extents_to_cas(
            &mut writable_file,
            &ranges,
            dirty_bytes,
            "disk-delta-pack",
        )?;
        let packed_blob = imported.blob;
        let mut blob_offset = 0_u64;
        let mut extents = Vec::with_capacity(ranges.len());
        for (ext_offset, ext_len) in ranges {
            extents.push(DiskDeltaExtent {
                offset_bytes: ext_offset,
                length_bytes: ext_len,
                blob_offset_bytes: blob_offset,
            });
            blob_offset = blob_offset.checked_add(ext_len).ok_or_else(|| {
                StorageError::Backend("disk delta packed blob offset overflow".into())
            })?;
        }
        Ok(ImportedWritableLayer {
            writable_layer: base.clone(),
            writable_delta: Some(DiskDeltaRef {
                logical_bytes: base.bytes,
                block_bytes: DISK_DELTA_BLOCK_BYTES,
                packed_blob: Some(packed_blob),
                extents,
            }),
            packed_precompressed_source: imported.precompressed_source,
            packed_precompression_attempted: imported.precompression_attempted,
        })
    }

    fn compact_memory_view_to_cas_unlocked(
        &self,
        view: &MemorySnapshotView,
    ) -> Result<ImportedBlob, StorageError> {
        let compact_path = self.temp_path("memory-compact")?;
        let compact_result = (|| -> Result<ImportedBlob, StorageError> {
            {
                let mut output = File::create(&compact_path).map_err(StorageError::Io)?;
                let logical_bytes = view.logical_bytes();
                with_io_buf(|buffer| -> Result<(), StorageError> {
                    let mut offset = 0_u64;
                    while offset < logical_bytes {
                        let to_read =
                            usize::try_from((logical_bytes - offset).min(buffer.len() as u64))
                                .unwrap_or(buffer.len());
                        let _ = view.read_at(offset, &mut buffer[..to_read])?;
                        output
                            .write_all(&buffer[..to_read])
                            .map_err(StorageError::Io)?;
                        offset += to_read as u64;
                    }
                    Ok(())
                })?;
                output.flush().map_err(StorageError::Io)?;
            }
            self.put_immutable_file_unlocked_with_options(
                &compact_path,
                false,
                !self.chunked_lazy_memory,
            )
        })();
        let _ = fs::remove_file(&compact_path);
        compact_result
    }

    fn compact_memory_layers_to_delta_unlocked(
        &self,
        layers: &[MemoryLayerRef],
        logical_bytes: u64,
    ) -> Result<ImportedMemoryLayer, StorageError> {
        let (layer_files, extents) = self.coalesce_memory_layers_unlocked(layers, logical_bytes)?;
        let mut total_dirty_bytes = 0_u64;
        for extent in &extents {
            let len = extent.logical_end - extent.logical_start;
            total_dirty_bytes = total_dirty_bytes.checked_add(len).ok_or_else(|| {
                StorageError::Backend("compacted memory delta total size overflow".into())
            })?;
        }
        if total_dirty_bytes == 0 {
            return Ok(ImportedMemoryLayer {
                layer: MemoryLayerRef {
                    logical_bytes,
                    chunks: Vec::new(),
                    packed_blob: None,
                    shared: false,
                },
                packed_precompressed_source: None,
                packed_precompression_attempted: false,
            });
        }

        let imported = self.pack_memory_extents_to_cas(
            &layer_files,
            &extents,
            total_dirty_bytes,
            "memory-delta-compact",
        )?;
        let packed_blob = imported.blob;
        let mut blob_offset = 0_u64;
        let mut chunks: Vec<MemoryChunkRef> = Vec::with_capacity(extents.len());
        for extent in &extents {
            let length = extent.logical_end - extent.logical_start;
            if let Some(last) = chunks.last_mut()
                && last.offset_bytes.checked_add(last.blob.bytes) == Some(extent.logical_start)
                && last.blob_offset_bytes.checked_add(last.blob.bytes) == Some(blob_offset)
            {
                last.blob.bytes = last.blob.bytes.checked_add(length).ok_or_else(|| {
                    StorageError::Backend("compacted memory chunk length overflow".into())
                })?;
            } else {
                chunks.push(MemoryChunkRef {
                    offset_bytes: extent.logical_start,
                    blob: BlobRef {
                        digest: packed_blob.digest.clone(),
                        bytes: length,
                    },
                    blob_offset_bytes: blob_offset,
                });
            }
            blob_offset = blob_offset.checked_add(length).ok_or_else(|| {
                StorageError::Backend("compacted memory delta packed blob offset overflow".into())
            })?;
        }
        Ok(ImportedMemoryLayer {
            layer: MemoryLayerRef {
                logical_bytes,
                chunks,
                packed_blob: Some(packed_blob),
                shared: false,
            },
            packed_precompressed_source: imported.precompressed_source,
            packed_precompression_attempted: imported.precompression_attempted,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn maybe_auto_compact_memory_layers_unlocked(
        &self,
        params: AutoCompactMemoryParams<'_>,
    ) -> Result<AutoCompactMemoryOutcome, StorageError> {
        let imported_layer_bytes = params.memory_layers.last().map_or(0, |layer| {
            layer.packed_blob.as_ref().map_or_else(
                || layer.chunks.iter().map(|c| c.blob.bytes).sum(),
                |b| b.bytes,
            )
        });
        let imported_layer_digest = params
            .memory_layers
            .last()
            .and_then(|layer| layer.packed_blob.as_ref())
            .map(|blob| blob.digest.clone());
        match self.max_memory_layers {
            Some(0) if !params.memory_layers.is_empty() => {
                self.flatten_memory_layers_to_base_unlocked(params)
            }
            Some(max) if params.memory_layers.len() > max => {
                let compact_started_at = Instant::now();
                let plan = plan_delta_auto_compaction(&params.memory_layers, max);
                let mut layer_precompressed = BTreeMap::new();
                let mut new_temp_precompressed = Vec::new();
                let (memory_layers, new_memory_bytes) = match plan {
                    DeltaCompactionPlan::CompactSuffix { suffix_start } => {
                        let compacted = self.compact_memory_layers_to_delta_unlocked(
                            &params.memory_layers[suffix_start..],
                            params.parent_memory.bytes,
                        )?;
                        let mut out = params.memory_layers[..suffix_start].to_vec();
                        let bytes = if compacted.layer.chunks.is_empty() {
                            0
                        } else {
                            let packed_bytes =
                                compacted.layer.packed_blob.as_ref().map_or(0, |b| b.bytes);
                            if let Some(packed) = &compacted.layer.packed_blob {
                                layer_precompressed.insert(
                                    packed.digest.clone(),
                                    (
                                        compacted.packed_precompressed_source.clone(),
                                        compacted.packed_precompression_attempted,
                                    ),
                                );
                            }
                            if let Some(path) = compacted.packed_precompressed_source {
                                new_temp_precompressed.push(path);
                            }
                            out.push(compacted.layer);
                            packed_bytes
                        };
                        (out, bytes)
                    }
                    DeltaCompactionPlan::CompactSharedPrefix {
                        prefix_end,
                        compact_tail,
                    } => {
                        let mut compacted_prefix = self.compact_memory_layers_to_delta_unlocked(
                            &params.memory_layers[..prefix_end],
                            params.parent_memory.bytes,
                        )?;
                        compacted_prefix.layer.shared = true;
                        let mut out = Vec::with_capacity(
                            1 + params.memory_layers.len().saturating_sub(prefix_end),
                        );
                        let mut new_bytes = 0_u64;
                        if !compacted_prefix.layer.chunks.is_empty() {
                            if let Some(packed) = &compacted_prefix.layer.packed_blob {
                                new_bytes = new_bytes.saturating_add(packed.bytes);
                                layer_precompressed.insert(
                                    packed.digest.clone(),
                                    (
                                        compacted_prefix.packed_precompressed_source.clone(),
                                        compacted_prefix.packed_precompression_attempted,
                                    ),
                                );
                            }
                            if let Some(path) = compacted_prefix.packed_precompressed_source {
                                new_temp_precompressed.push(path);
                            }
                            out.push(compacted_prefix.layer);
                        }
                        let tail = &params.memory_layers[prefix_end..];
                        if compact_tail {
                            let compacted_tail = self.compact_memory_layers_to_delta_unlocked(
                                tail,
                                params.parent_memory.bytes,
                            )?;
                            if !compacted_tail.layer.chunks.is_empty() {
                                if let Some(packed) = &compacted_tail.layer.packed_blob {
                                    new_bytes = new_bytes.saturating_add(packed.bytes);
                                    layer_precompressed.insert(
                                        packed.digest.clone(),
                                        (
                                            compacted_tail.packed_precompressed_source.clone(),
                                            compacted_tail.packed_precompression_attempted,
                                        ),
                                    );
                                }
                                if let Some(path) = compacted_tail.packed_precompressed_source {
                                    new_temp_precompressed.push(path);
                                }
                                out.push(compacted_tail.layer);
                            }
                        } else {
                            out.extend_from_slice(tail);
                            new_bytes = new_bytes.saturating_add(imported_layer_bytes);
                            if let Some(digest) = imported_layer_digest {
                                layer_precompressed
                                    .insert(digest, params.imported_layer_precompressed);
                            }
                        }
                        (out, new_bytes)
                    }
                };
                emit_checkpoint_timing(
                    params.sandbox_id,
                    params.checkpoint_id,
                    "memory_compact",
                    compact_started_at.elapsed(),
                );
                Ok(AutoCompactMemoryOutcome {
                    memory: params.parent_memory,
                    memory_chunk_index: params.parent_memory_chunk_index,
                    memory_layers,
                    new_memory_bytes,
                    compacted_base_precompressed: None,
                    layer_precompressed,
                    new_temp_precompressed,
                })
            }
            _ => {
                let mut layer_precompressed = BTreeMap::new();
                if let Some(digest) = imported_layer_digest {
                    layer_precompressed.insert(digest, params.imported_layer_precompressed);
                }
                Ok(AutoCompactMemoryOutcome {
                    memory: params.parent_memory,
                    memory_chunk_index: params.parent_memory_chunk_index,
                    memory_layers: params.memory_layers,
                    new_memory_bytes: imported_layer_bytes,
                    compacted_base_precompressed: None,
                    layer_precompressed,
                    new_temp_precompressed: Vec::new(),
                })
            }
        }
    }

    fn flatten_memory_layers_to_base_unlocked(
        &self,
        params: AutoCompactMemoryParams<'_>,
    ) -> Result<AutoCompactMemoryOutcome, StorageError> {
        let compact_started_at = Instant::now();
        let has_any_dirty = params
            .memory_layers
            .iter()
            .any(|layer| !layer.chunks.is_empty());
        if !has_any_dirty {
            for layer in &params.memory_layers {
                validate_memory_layer(layer, params.parent_memory.bytes)?;
            }
            emit_checkpoint_timing(
                params.sandbox_id,
                params.checkpoint_id,
                "memory_compact",
                compact_started_at.elapsed(),
            );
            return Ok(AutoCompactMemoryOutcome {
                memory: params.parent_memory,
                memory_chunk_index: params.parent_memory_chunk_index,
                memory_layers: Vec::new(),
                new_memory_bytes: 0,
                compacted_base_precompressed: None,
                layer_precompressed: BTreeMap::new(),
                new_temp_precompressed: Vec::new(),
            });
        }
        let candidate = CheckpointManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            sandbox_id: params.sandbox_id.to_owned(),
            checkpoint_id: params.checkpoint_id.to_owned(),
            base_layer: params.base_layer.clone(),
            writable_layer: params.writable_layer.clone(),
            writable_delta: params.writable_delta.cloned(),
            vm_state: params.vm_state.clone(),
            memory: params.parent_memory,
            memory_chunk_index: params.parent_memory_chunk_index,
            memory_layers: params.memory_layers,
            working_set: None,
            runtime_compat: params.runtime_compat.cloned(),
            created_at_unix_ms: unix_now_ms(),
        };
        let view = self.open_memory_snapshot_view(&candidate)?;
        let compacted = self.compact_memory_view_to_cas_unlocked(&view)?;
        emit_checkpoint_timing(
            params.sandbox_id,
            params.checkpoint_id,
            "memory_compact",
            compact_started_at.elapsed(),
        );
        let chunk_index = if params.build_chunk_index_now {
            let chunk_started_at = Instant::now();
            let index = self.build_memory_chunk_index_unlocked(
                &self.object_path(&compacted.blob.digest),
                compacted.blob.bytes,
            )?;
            emit_checkpoint_timing(
                params.sandbox_id,
                params.checkpoint_id,
                "memory_chunk_index",
                chunk_started_at.elapsed(),
            );
            Some(index)
        } else {
            None
        };
        let new_memory_bytes = compacted.blob.bytes;
        let new_temp_precompressed = compacted.precompressed_source.clone().into_iter().collect();
        Ok(AutoCompactMemoryOutcome {
            memory: compacted.blob,
            memory_chunk_index: chunk_index,
            memory_layers: Vec::new(),
            new_memory_bytes,
            compacted_base_precompressed: Some((
                compacted.precompressed_source,
                compacted.precompression_attempted,
            )),
            layer_precompressed: BTreeMap::new(),
            new_temp_precompressed,
        })
    }

    fn build_memory_chunk_index_unlocked(
        &self,
        raw_memory_path: &Path,
        logical_bytes: u64,
    ) -> Result<MemoryChunkIndex, StorageError> {
        self.ensure_layout()?;
        let chunk_bytes = self.memory_chunk_bytes.max(1);
        let chunk_size = usize::try_from(chunk_bytes)
            .map_err(|_| StorageError::Backend("memory chunk size exceeds usize".into()))?;
        let level = self
            .remote
            .as_ref()
            .map_or(DEFAULT_COMPRESSION_LEVEL, |remote| {
                remote.precompressed_level()
            });
        let temp_chunked = self.temp_path("memory-chunked")?;
        let result = (|| -> Result<MemoryChunkIndex, StorageError> {
            let mut input = File::open(raw_memory_path).map_err(StorageError::Io)?;
            let mut output = File::create(&temp_chunked).map_err(StorageError::Io)?;
            let mut compressor = zstd::bulk::Compressor::new(level)
                .map_err(|error| StorageError::Backend(error.to_string()))?;
            let mut buf = vec![0_u8; chunk_size];
            let mut chunked_hasher = Sha256::new();
            let mut chunked_offset = 0_u64;
            let mut offset = 0_u64;
            let expected_chunks =
                usize::try_from(logical_bytes.div_ceil(u64::from(chunk_bytes))).unwrap_or(0);
            let mut chunks = Vec::with_capacity(expected_chunks);

            while offset < logical_bytes {
                let raw_len = u32::try_from((logical_bytes - offset).min(u64::from(chunk_bytes)))
                    .map_err(|_| {
                    StorageError::Backend("memory chunk raw length overflow".into())
                })?;
                let raw_len_usize = usize::try_from(raw_len).map_err(|_| {
                    StorageError::Backend("memory chunk raw length overflow".into())
                })?;
                let slice = &mut buf[..raw_len_usize];
                input.read_exact(slice).map_err(StorageError::Io)?;
                let chunk = write_seekable_memory_chunk(
                    slice,
                    raw_len,
                    &mut chunked_offset,
                    &mut compressor,
                    &mut output,
                    &mut chunked_hasher,
                )?;
                chunks.push(chunk);
                offset += u64::from(raw_len);
            }

            output.flush().map_err(StorageError::Io)?;
            if self.remote.is_none() {
                output.sync_all().map_err(StorageError::Io)?;
            }
            drop(output);

            let chunked_digest = Digest(hex_encode(&chunked_hasher.finalize()));
            let object = self.object_path(&chunked_digest);
            Self::commit_object(&temp_chunked, &object)?;
            self.promote_hot_without_eviction(&chunked_digest)?;
            self.record_verified(&chunked_digest, &object, chunked_offset);
            Ok(MemoryChunkIndex {
                chunked_blob: BlobRef {
                    digest: chunked_digest,
                    bytes: chunked_offset,
                },
                chunk_bytes,
                chunks,
                working_set: None,
            })
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_chunked);
        }
        result
    }

    fn ensure_manifest_memory_local_unlocked(
        &self,
        manifest: &CheckpointManifest,
    ) -> Result<BlobRef, StorageError> {
        match self.verify_unlocked(&manifest.memory.digest) {
            Ok(verified) if verified.bytes == manifest.memory.bytes => return Ok(verified),
            Ok(verified) => {
                if self.remote.is_none() && manifest.memory_chunk_index.is_none() {
                    return Err(StorageError::Backend(format!(
                        "verified base memory size {} does not match manifest size {}",
                        verified.bytes, manifest.memory.bytes
                    )));
                }
                self.invalidate_verified(&manifest.memory.digest);
            }
            Err(local_error) => {
                if self.remote.is_none() && manifest.memory_chunk_index.is_none() {
                    return Err(local_error);
                }
                if manifest.memory_chunk_index.is_some()
                    && self.object_path(&manifest.memory.digest).is_file()
                {
                    self.invalidate_verified(&manifest.memory.digest);
                    let _ = fs::remove_file(self.object_path(&manifest.memory.digest));
                    let _ =
                        fs::remove_file(self.cache_path(CacheTier::Hot, &manifest.memory.digest));
                    let _ =
                        fs::remove_file(self.cache_path(CacheTier::Warm, &manifest.memory.digest));
                }
            }
        }

        if let Some(chunk_index) = &manifest.memory_chunk_index {
            return self.reconstruct_manifest_memory_from_chunks_unlocked(manifest, chunk_index);
        }

        let verified = self.verify_or_fetch_unlocked(&manifest.memory.digest)?;
        if verified.bytes != manifest.memory.bytes {
            return Err(StorageError::Backend(format!(
                "verified base memory size {} does not match manifest size {}",
                verified.bytes, manifest.memory.bytes
            )));
        }
        Ok(verified)
    }

    fn reconstruct_manifest_memory_from_chunks_unlocked(
        &self,
        manifest: &CheckpointManifest,
        chunk_index: &MemoryChunkIndex,
    ) -> Result<BlobRef, StorageError> {
        validate_memory_chunk_index(chunk_index, manifest.memory.bytes)?;
        let verified_chunked = self.verify_or_fetch_unlocked(&chunk_index.chunked_blob.digest)?;
        if verified_chunked.bytes != chunk_index.chunked_blob.bytes {
            return Err(StorageError::Backend(format!(
                "verified chunked memory blob size {} does not match manifest size {}",
                verified_chunked.bytes, chunk_index.chunked_blob.bytes
            )));
        }
        let chunked_path = self.resolve_unlocked(&chunk_index.chunked_blob.digest)?;
        let chunked_file = SnapshotFile::open(&chunked_path)?;
        let temp_raw = self.temp_path("memory-reconstruct")?;
        let chunk_size = usize::try_from(chunk_index.chunk_bytes)
            .map_err(|_| StorageError::Backend("memory chunk size exceeds usize".into()))?;

        let result = (|| -> Result<BlobRef, StorageError> {
            let mut output = File::create(&temp_raw).map_err(StorageError::Io)?;
            let zero_buf = vec![0_u8; chunk_size];
            let mut encoded_buf = Vec::new();
            let mut full_hasher = Sha256::new();
            let mut decompressor: Option<zstd::bulk::Decompressor<'static>> = None;

            for (idx, chunk) in chunk_index.chunks.iter().enumerate() {
                let raw_len = usize::try_from(chunk.raw_len).map_err(|_| {
                    StorageError::Backend("memory chunk raw length exceeds usize".into())
                })?;
                if chunk.blob_len == 0 {
                    output
                        .write_all(&zero_buf[..raw_len])
                        .map_err(StorageError::Io)?;
                    full_hasher.update(&zero_buf[..raw_len]);
                    continue;
                }
                let blob_len = usize::try_from(chunk.blob_len).map_err(|_| {
                    StorageError::Backend("memory chunk blob length exceeds usize".into())
                })?;
                encoded_buf.resize(blob_len, 0);
                chunked_file.read_exact_at(&mut encoded_buf, chunk.blob_offset)?;
                let raw =
                    decode_and_verify_seekable_chunk(chunk, idx, &encoded_buf, &mut decompressor)?;
                output.write_all(&raw).map_err(StorageError::Io)?;
                full_hasher.update(&raw);
            }

            let actual_full_digest = Digest(hex_encode(&full_hasher.finalize()));
            if actual_full_digest != manifest.memory.digest {
                return Err(StorageError::CorruptBlob {
                    expected: manifest.memory.digest.clone(),
                    actual: actual_full_digest,
                });
            }
            output.sync_all().map_err(StorageError::Io)?;
            drop(output);

            let object = self.object_path(&manifest.memory.digest);
            Self::commit_object(&temp_raw, &object)?;
            self.promote_hot(&manifest.memory.digest)?;
            self.record_verified(&manifest.memory.digest, &object, manifest.memory.bytes);
            Ok(manifest.memory.clone())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_raw);
        }
        result
    }

    fn pack_file_extents_to_cas(
        &self,
        input: &mut File,
        ranges: &[(u64, u64)],
        total_dirty_bytes: u64,
        temp_prefix: &str,
    ) -> Result<ImportedBlob, StorageError> {
        if total_dirty_bytes <= PACK_IN_MEMORY_MAX_BYTES {
            let total_len = usize::try_from(total_dirty_bytes)
                .map_err(|_| StorageError::Backend("delta exceeds addressable memory".into()))?;
            let mut packed_bytes = vec![0_u8; total_len];
            let mut cursor = 0_usize;
            for &(offset, length) in ranges {
                let len = usize::try_from(length).map_err(|_| {
                    StorageError::Backend("delta extent exceeds addressable memory".into())
                })?;
                input
                    .seek(SeekFrom::Start(offset))
                    .map_err(StorageError::Io)?;
                input
                    .read_exact(&mut packed_bytes[cursor..cursor + len])
                    .map_err(StorageError::Io)?;
                cursor += len;
            }
            // Remote-backed checkpoint publication is the durability barrier.
            // Skip local fsync and defer cache eviction scans when remote-backed.
            let blob = self.put_bytes_unlocked_with_options(
                &packed_bytes,
                false,
                !self.has_remote(),
                !self.has_remote(),
            )?;
            return Ok(ImportedBlob {
                blob,
                precompressed_source: None,
                precompression_attempted: false,
            });
        }

        let pack_path = self.temp_path(temp_prefix)?;
        let pack_result = (|| -> Result<ImportedBlob, StorageError> {
            {
                let mut output = File::create(&pack_path).map_err(StorageError::Io)?;
                with_io_buf(|buffer| -> Result<(), StorageError> {
                    for &(offset, length) in ranges {
                        input
                            .seek(SeekFrom::Start(offset))
                            .map_err(StorageError::Io)?;
                        let mut remaining = length;
                        while remaining > 0 {
                            let to_read = usize::try_from(remaining.min(buffer.len() as u64))
                                .unwrap_or(buffer.len());
                            input
                                .read_exact(&mut buffer[..to_read])
                                .map_err(StorageError::Io)?;
                            output
                                .write_all(&buffer[..to_read])
                                .map_err(StorageError::Io)?;
                            remaining -= to_read as u64;
                        }
                    }
                    Ok(())
                })?;
                output.flush().map_err(StorageError::Io)?;
            }
            self.put_immutable_file_unlocked_with_remote(&pack_path, false)
        })();
        let _ = fs::remove_file(&pack_path);
        pack_result
    }

    fn pack_memory_extents_to_cas(
        &self,
        layer_files: &[SnapshotFile],
        extents: &[MemoryExtent],
        total_dirty_bytes: u64,
        temp_prefix: &str,
    ) -> Result<ImportedBlob, StorageError> {
        if total_dirty_bytes <= PACK_IN_MEMORY_MAX_BYTES {
            let total_len = usize::try_from(total_dirty_bytes)
                .map_err(|_| StorageError::Backend("delta exceeds addressable memory".into()))?;
            let mut packed_bytes = vec![0_u8; total_len];
            let mut cursor = 0_usize;
            for extent in extents {
                let len =
                    usize::try_from(extent.logical_end - extent.logical_start).map_err(|_| {
                        StorageError::Backend("delta extent exceeds addressable memory".into())
                    })?;
                layer_files[extent.file_idx]
                    .read_exact_at(&mut packed_bytes[cursor..cursor + len], extent.file_offset)?;
                cursor += len;
            }
            // Remote-backed checkpoint publication is the durability barrier.
            // Skip local fsync and defer cache eviction scans when remote-backed.
            let blob = self.put_bytes_unlocked_with_options(
                &packed_bytes,
                false,
                self.remote.is_none(),
                self.remote.is_none(),
            )?;
            return Ok(ImportedBlob {
                blob,
                precompressed_source: None,
                precompression_attempted: false,
            });
        }

        let pack_path = self.temp_path(temp_prefix)?;
        let pack_result = (|| -> Result<ImportedBlob, StorageError> {
            {
                let mut output = File::create(&pack_path).map_err(StorageError::Io)?;
                with_io_buf(|buffer| -> Result<(), StorageError> {
                    for extent in extents {
                        let mut remaining = extent.logical_end - extent.logical_start;
                        let mut file_offset = extent.file_offset;
                        while remaining > 0 {
                            let to_read = usize::try_from(remaining.min(buffer.len() as u64))
                                .unwrap_or(buffer.len());
                            layer_files[extent.file_idx]
                                .read_exact_at(&mut buffer[..to_read], file_offset)?;
                            output
                                .write_all(&buffer[..to_read])
                                .map_err(StorageError::Io)?;
                            file_offset += to_read as u64;
                            remaining -= to_read as u64;
                        }
                    }
                    Ok(())
                })?;
                output.flush().map_err(StorageError::Io)?;
            }
            self.put_immutable_file_unlocked_with_remote(&pack_path, false)
        })();
        let _ = fs::remove_file(&pack_path);
        pack_result
    }

    /// Resolves a digest through hot cache, warm cache, then the durable CAS.
    ///
    /// # Errors
    ///
    /// Returns an error when the blob does not exist.
    pub fn resolve(&self, digest: &Digest) -> Result<PathBuf, StorageError> {
        self.resolve_unlocked(digest)
    }

    fn resolve_unlocked(&self, digest: &Digest) -> Result<PathBuf, StorageError> {
        self.ensure_layout()?;
        let hot = self.cache_path(CacheTier::Hot, digest);
        if hot.is_file() {
            self.record_cache_access(digest);
            return Ok(hot);
        }
        let warm = self.cache_path(CacheTier::Warm, digest);
        if warm.is_file() {
            self.promote_hot(digest)?;
            let hot = self.cache_path(CacheTier::Hot, digest);
            self.record_cache_access(digest);
            return if hot.is_file() { Ok(hot) } else { Ok(warm) };
        }
        if self.object_path(digest).is_file() {
            self.promote_hot(digest)?;
            let hot = self.cache_path(CacheTier::Hot, digest);
            self.record_cache_access(digest);
            return if hot.is_file() {
                Ok(hot)
            } else if warm.is_file() {
                Ok(warm)
            } else {
                Ok(self.object_path(digest))
            };
        } else if let Some(remote) = &self.remote {
            let object = self.object_path(digest);
            let temp = self.temp_path("remote-fetch")?;
            let fetch_result = remote.fetch_blob(digest, &temp).and_then(|fetched| {
                Self::commit_object(&temp, &object)?;
                Ok(fetched.bytes)
            });
            if fetch_result.is_err() {
                let _ = fs::remove_file(&temp);
            }
            let fetched_bytes = fetch_result?;
            self.promote_hot(digest)?;
            self.record_verified(digest, &object, fetched_bytes);
            let hot = self.cache_path(CacheTier::Hot, digest);
            self.record_cache_access(digest);
            if hot.is_file() {
                return Ok(hot);
            }
            return Ok(object);
        }
        Err(StorageError::BlobNotFound(digest.clone()))
    }

    /// Verifies that a blob exists locally (fetching from the remote artifact
    /// backend on cache miss) and returns both its verified [`BlobRef`] and
    /// cached filesystem path.
    ///
    /// # Errors
    ///
    /// Returns an error when the blob is missing locally and remotely or fails
    /// SHA-256 integrity verification.
    pub fn ensure_blob_local(&self, digest: &Digest) -> Result<(BlobRef, PathBuf), StorageError> {
        self.verify_and_resolve_unlocked(digest)
    }

    fn template_protected_path(root: &Path) -> PathBuf {
        root.join("cache").join("template-protected.json")
    }

    fn load_template_protected(root: &Path) -> BTreeSet<Digest> {
        let path = Self::template_protected_path(root);
        let Ok(bytes) = fs::read(&path) else {
            return BTreeSet::new();
        };
        serde_json::from_slice::<BTreeSet<Digest>>(&bytes).unwrap_or_default()
    }

    fn persist_template_protected(&self, set: &BTreeSet<Digest>) {
        let path = Self::template_protected_path(&self.root);
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(encoded) = serde_json::to_vec(set) {
            let _ = write_atomic(&path, &encoded);
        }
    }

    /// Marks `digests` as shared Template / Golden Snapshot blobs so cache
    /// eviction preserves them ahead of one-shot sandbox blobs across restarts.
    pub fn mark_template_protected(&self, digests: &[Digest]) {
        if digests.is_empty() {
            return;
        }
        let mut guard = self
            .template_protected_digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut changed = false;
        for digest in digests {
            if guard.insert(digest.clone()) {
                changed = true;
            }
        }
        if changed {
            self.persist_template_protected(&guard);
        }
    }

    /// Removes `digests` from the persistent Template protection set (e.g., on
    /// template deletion).
    pub fn unmark_template_protected(&self, digests: &[Digest]) {
        if digests.is_empty() {
            return;
        }
        let mut guard = self
            .template_protected_digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut changed = false;
        for digest in digests {
            if guard.remove(digest) {
                changed = true;
            }
        }
        if changed {
            self.persist_template_protected(&guard);
        }
    }

    /// Returns whether `digest` currently carries persistent Template cache
    /// retention protection.
    #[must_use]
    pub fn is_template_protected(&self, digest: &Digest) -> bool {
        let guard = self
            .template_protected_digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.contains(digest)
    }

    /// Idempotently pre-warms a Template's base rootfs and optional Golden
    /// Snapshot into the node-local Hot cache so the very first sandbox launch
    /// on this node hits zero-copy `file_map_private` + `reflink` without any
    /// warm VM RAM overhead.
    ///
    /// When `include_memory` is `true` and the Golden Snapshot carries a
    /// seekable `memory_chunk_index`, downloads only the compact compressed
    /// `chunked_blob` and reconstructs the local raw memory file in-place.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if any requested blob or manifest is missing or
    /// fails SHA-256 verification.
    #[allow(clippy::too_many_lines)]
    pub fn prewarm_template_artifacts(
        &self,
        rootfs_digest: Option<&Digest>,
        golden: Option<(&str, &str)>,
        include_memory: bool,
    ) -> Result<PrewarmTemplateReport, StorageError> {
        self.ensure_layout()?;
        let mut report = PrewarmTemplateReport {
            already_warm: true,
            blobs_fetched: 0,
            bytes_fetched: 0,
            memory_warmed: false,
            warmed_affinity_keys: Vec::new(),
        };
        let mut template_digests: Vec<Digest> = Vec::new();
        let ensure_one =
            |digest: &Digest, rep: &mut PrewarmTemplateReport| -> Result<(), StorageError> {
                let was_local = self.has_local_blob(digest);
                let (blob, _) = self.verify_and_resolve_unlocked(digest)?;
                self.promote_hot_with_protected(digest, &[digest])?;
                if !was_local {
                    rep.already_warm = false;
                    rep.blobs_fetched = rep.blobs_fetched.saturating_add(1);
                    rep.bytes_fetched = rep.bytes_fetched.saturating_add(blob.bytes);
                }
                Ok(())
            };

        // Pre-warm Golden Snapshot metadata & raw guest memory FIRST (before
        // pulling the multi-GiB base rootfs), so concurrent heartbeat scans of
        // `scan_cached_affinity_keys` never advertise `cp:<src>/<ckpt>` ready
        // until raw guest memory is already materialized for `file_map_private`.
        if let Some((source_sandbox, checkpoint_id)) = golden {
            let manifest_was_local = self.manifest_path(source_sandbox, checkpoint_id).is_file();
            let manifest = self.load_checkpoint(source_sandbox, checkpoint_id)?;
            if !manifest_was_local {
                report.already_warm = false;
            }
            if include_memory {
                let mem_was_local = self.has_local_blob(&manifest.memory.digest);
                let verified = self.ensure_manifest_memory_local_unlocked(&manifest)?;
                self.promote_hot_with_protected(
                    &manifest.memory.digest,
                    &[&manifest.memory.digest, &manifest.base_layer.digest],
                )?;
                template_digests.push(manifest.memory.digest.clone());
                if let Some(chunk_idx) = &manifest.memory_chunk_index {
                    template_digests.push(chunk_idx.chunked_blob.digest.clone());
                    if let Some(ws_digest) = chunk_idx
                        .working_set
                        .as_ref()
                        .and_then(WorkingSetProfile::packed_blob_digest)
                    {
                        template_digests.push(ws_digest.clone());
                    }
                }
                if let Some(ws) = &manifest.working_set {
                    ws.collect_digests(&mut template_digests);
                }
                if !mem_was_local {
                    report.already_warm = false;
                    report.blobs_fetched = report.blobs_fetched.saturating_add(1);
                    let wire_bytes = manifest
                        .memory_chunk_index
                        .as_ref()
                        .map_or(verified.bytes, |idx| idx.chunked_blob.bytes);
                    report.bytes_fetched = report.bytes_fetched.saturating_add(wire_bytes);
                }
                report.memory_warmed = true;
            }
            ensure_one(&manifest.vm_state.digest, &mut report)?;
            template_digests.push(manifest.vm_state.digest.clone());
            if let Some(delta) = &manifest.writable_delta {
                if let Some(packed) = &delta.packed_blob {
                    ensure_one(&packed.digest, &mut report)?;
                    template_digests.push(packed.digest.clone());
                }
            } else if manifest.writable_layer.digest != manifest.base_layer.digest {
                ensure_one(&manifest.writable_layer.digest, &mut report)?;
                template_digests.push(manifest.writable_layer.digest.clone());
            }
            for layer in &manifest.memory_layers {
                if let Some(packed) = &layer.packed_blob {
                    ensure_one(&packed.digest, &mut report)?;
                    template_digests.push(packed.digest.clone());
                } else {
                    for chunk in &layer.chunks {
                        ensure_one(&chunk.blob.digest, &mut report)?;
                        template_digests.push(chunk.blob.digest.clone());
                    }
                }
            }
            ensure_one(&manifest.base_layer.digest, &mut report)?;
            template_digests.push(manifest.base_layer.digest.clone());
            let cas_key = format!("cas:{}", manifest.base_layer.digest.as_str());
            if !report.warmed_affinity_keys.contains(&cas_key) {
                report.warmed_affinity_keys.push(cas_key);
            }
            let cp_key = format!("cp:{source_sandbox}/{checkpoint_id}");
            if !report.warmed_affinity_keys.contains(&cp_key) {
                report.warmed_affinity_keys.push(cp_key);
            }
        }

        if let Some(digest) = rootfs_digest {
            ensure_one(digest, &mut report)?;
            template_digests.push(digest.clone());
            let cas_key = format!("cas:{}", digest.as_str());
            if !report.warmed_affinity_keys.contains(&cas_key) {
                report.warmed_affinity_keys.push(cas_key);
            }
        }

        self.mark_template_protected(&template_digests);
        report.warmed_affinity_keys.sort();
        report.warmed_affinity_keys.dedup();
        Ok(report)
    }

    /// Verifies that a blob still matches its content address.
    ///
    /// # Errors
    ///
    /// Returns an error when the blob is missing or corrupted.
    pub fn verify(&self, digest: &Digest) -> Result<BlobRef, StorageError> {
        self.verify_unlocked(digest)
    }

    fn verify_unlocked(&self, digest: &Digest) -> Result<BlobRef, StorageError> {
        self.verify_and_resolve_unlocked(digest)
            .map(|(blob, _)| blob)
    }

    fn verify_and_resolve_unlocked(
        &self,
        digest: &Digest,
    ) -> Result<(BlobRef, PathBuf), StorageError> {
        let path = self.resolve_unlocked(digest)?;
        let metadata = fs::metadata(&path).map_err(StorageError::Io)?;
        let fingerprint = VerifiedFingerprint::from_metadata(&metadata);
        if metadata.len() >= VERIFIED_CACHE_MIN_BYTES
            && self.verified_cache.pin().get(digest) == Some(&fingerprint)
        {
            return Ok((
                BlobRef {
                    digest: digest.clone(),
                    bytes: metadata.len(),
                },
                path,
            ));
        }
        let mut file = File::open(&path).map_err(StorageError::Io)?;
        let (actual, bytes) = with_io_buf(|buffer| {
            let mut hasher = Sha256::new();
            let mut bytes = 0_u64;
            loop {
                let read = file.read(buffer).map_err(StorageError::Io)?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
                bytes = bytes.saturating_add(read as u64);
            }
            Ok::<_, StorageError>((Digest(hex_encode(&hasher.finalize())), bytes))
        })?;
        if actual != *digest {
            self.invalidate_verified(digest);
            return Err(StorageError::CorruptBlob {
                expected: digest.clone(),
                actual,
            });
        }
        if bytes >= VERIFIED_CACHE_MIN_BYTES {
            let changed = self
                .verified_cache
                .pin()
                .insert(digest.clone(), fingerprint)
                != Some(&fingerprint);
            if changed {
                self.persist_verified_index();
            }
        }
        Ok((
            BlobRef {
                digest: digest.clone(),
                bytes,
            },
            path,
        ))
    }

    /// Materializes a blob to a private destination atomically.
    ///
    /// # Errors
    ///
    /// Returns an error when the blob or destination is unavailable.
    pub fn materialize(&self, digest: &Digest, destination: &Path) -> Result<(), StorageError> {
        self.materialize_unlocked(digest, destination)
    }

    fn materialize_unlocked(
        &self,
        digest: &Digest,
        destination: &Path,
    ) -> Result<(), StorageError> {
        self.verify_unlocked(digest)?;
        self.materialize_verified_unlocked(digest, destination)
    }

    /// Materializes a blob after the caller has verified its digest and
    /// ensured that a remote-backed cache contains it.
    fn materialize_verified_unlocked(
        &self,
        digest: &Digest,
        destination: &Path,
    ) -> Result<(), StorageError> {
        let source = self.resolve_unlocked(digest)?;
        copy_atomic(&source, destination)
    }

    fn materialize_verified_ephemeral_unlocked(
        &self,
        digest: &Digest,
        destination: &Path,
    ) -> Result<(), StorageError> {
        let source = self.resolve_unlocked(digest)?;
        copy_ephemeral_atomic(&source, destination)
    }

    fn clone_writable_to_temp(
        &self,
        base_source: &Path,
        temp_destination: &Path,
        sync: bool,
    ) -> Result<DiskCloneOutcome, StorageError> {
        let started_at = Instant::now();
        let outcome = self
            .clone_backend
            .clone_writable(base_source, temp_destination, sync)?;
        self.clone_stats.record(outcome);
        emit_disk_clone_timing(outcome, started_at.elapsed());
        Ok(outcome)
    }

    fn clone_writable_atomic(
        &self,
        source: &Path,
        destination: &Path,
        sync: bool,
    ) -> Result<DiskCloneOutcome, StorageError> {
        let parent = destination
            .parent()
            .ok_or_else(|| StorageError::InvalidPath(destination.to_owned()))?;
        fs::create_dir_all(parent).map_err(StorageError::Io)?;
        let temp = temp_sibling(destination);
        match fs::remove_file(&temp) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(StorageError::Io(error)),
        }
        let result = (|| {
            let outcome = self.clone_writable_to_temp(source, &temp, sync)?;
            fs::rename(&temp, destination).map_err(StorageError::Io)?;
            if sync {
                sync_parent(destination)?;
            }
            Ok(outcome)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }

    fn materialize_writable_verified_ephemeral_unlocked(
        &self,
        digest: &Digest,
        destination: &Path,
    ) -> Result<(), StorageError> {
        let source = self.resolve_unlocked(digest)?;
        let _ = self.clone_writable_atomic(&source, destination, false)?;
        Ok(())
    }

    /// Creates a private writable layer from an immutable base.
    ///
    /// # Errors
    ///
    /// Returns an error when the owner or base is invalid.
    pub fn create_writable_layer(
        &self,
        owner: &str,
        base_layer: &Digest,
    ) -> Result<WritableLayer, StorageError> {
        validate_component(owner)?;
        self.verify_unlocked(base_layer)?;
        let destination = self.writable_path(owner);
        self.materialize_writable_verified_ephemeral_unlocked(base_layer, &destination)?;
        self.pin_verified_unlocked(owner, std::slice::from_ref(base_layer))?;
        Ok(WritableLayer {
            base_layer: base_layer.clone(),
            path: destination,
        })
    }

    /// Creates a private writable rootfs handle directly from any read-only
    /// POSIX `.ext4` path (`base_source`) through the configured
    /// [`WritableCloneBackend`]:
    /// - Same-filesystem -> O(1) `FICLONE` / APFS reflink.
    /// - Cross-filesystem + `mabox-ublk` -> zero-copy `ublk` `CoW` block device
    ///   backed by `pread` on `base_source` and a local `NVMe` sparse delta overlay.
    /// - Fallback without `ublk` -> atomic cached local copy + local `FICLONE`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `sandbox_id` is invalid or materializing the
    /// writable rootfs fails.
    pub fn create_writable_layer_from_path(
        &self,
        sandbox_id: &str,
        base_source: &Path,
        sync: bool,
    ) -> Result<WritableLayerHandle, StorageError> {
        validate_component(sandbox_id)?;
        let destination = self.writable_path(sandbox_id);
        let handle = self.clone_backend.clone_writable_for_sandbox(
            sandbox_id,
            base_source,
            &destination,
            sync,
        )?;
        self.clone_stats.record(handle.outcome);
        Ok(handle)
    }

    /// Ensures a cross-FS read-only `.ext4` file is cached locally under
    /// `<storage_root>/cross-fs-cache/` (read-only copy; zero writes to `base_source`).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] on I/O failure.
    pub fn ensure_cross_fs_cached_copy(&self, base_source: &Path) -> Result<PathBuf, StorageError> {
        ensure_cached_local_base_copy(base_source, &self.root.join("cross-fs-cache"))
    }

    /// Returns `(overlay_path, dirty_extents)` if `writable_path` is backed by
    /// an active `mabox-ublk` `CoW` block device.
    #[must_use]
    pub fn export_cow_dirty_extents(
        &self,
        writable_path: &Path,
    ) -> Option<(PathBuf, Vec<(u64, u64)>)> {
        self.clone_backend.export_cow_dirty_extents(writable_path)
    }

    /// Releases and cleans up any active `mabox-ublk` `CoW` block device and
    /// sparse overlay associated with `writable_path`.
    #[must_use]
    pub fn release_writable_layer(&self, writable_path: &Path) -> bool {
        self.clone_backend.release_cow_device(writable_path)
    }

    /// Returns the number of currently mounted `CoW` block devices owned by the
    /// configured [`WritableCloneBackend`].
    #[must_use]
    pub fn active_cow_device_count(&self) -> usize {
        self.clone_backend.active_cow_device_count()
    }

    /// Commits a checkpoint locally directly from a `mabox-ublk` `CoW` sparse
    /// overlay's coalesced `dirty_ranges` without reading or copying the base
    /// `.ext4` image. When `local_only` is `true` (or no writable remote store
    /// is configured), skips remote upload WAL creation (zero OSS writes).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if identifiers are invalid or packing fails.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn commit_checkpoint_from_cow_extents_with_options(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        base: &BlobRef,
        overlay_path: &Path,
        dirty_ranges: &[(u64, u64)],
        snapshot_path: &Path,
        memory_path: &Path,
        runtime_compat: Option<RuntimeCompatFingerprint>,
        local_only: bool,
    ) -> Result<CheckpointLocalCommit, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        self.ensure_layout()?;

        let mut temp_cleanup = TempFileCleanup::default();
        let mut local_pins: Vec<Digest> = Vec::new();
        let enqueue_remote = !local_only && self.has_remote();

        let commit_res = (|| -> Result<CheckpointLocalCommit, StorageError> {
            let imported_writable =
                self.import_cow_overlay_delta_unlocked(base, overlay_path, dirty_ranges)?;
            temp_cleanup.track(imported_writable.packed_precompressed_source.clone());
            if enqueue_remote
                && let Some(packed) = imported_writable
                    .writable_delta
                    .as_ref()
                    .and_then(|d| d.packed_blob.as_ref())
            {
                self.pin_upload_digests(std::slice::from_ref(&packed.digest));
                local_pins.push(packed.digest.clone());
            }

            let vm_state = self.put_immutable_file_unlocked_with_remote(snapshot_path, false)?;
            temp_cleanup.track(vm_state.precompressed_source.clone());
            if enqueue_remote {
                self.pin_upload_digests(std::slice::from_ref(&vm_state.blob.digest));
                local_pins.push(vm_state.blob.digest.clone());
            }

            let memory =
                self.put_immutable_file_unlocked_with_options(memory_path, false, false)?;
            temp_cleanup.track(memory.precompressed_source.clone());
            if enqueue_remote {
                self.pin_upload_digests(std::slice::from_ref(&memory.blob.digest));
                local_pins.push(memory.blob.digest.clone());
            }

            let manifest = CheckpointManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                sandbox_id: sandbox_id.to_owned(),
                checkpoint_id: checkpoint_id.to_owned(),
                base_layer: base.clone(),
                writable_layer: imported_writable.writable_layer,
                writable_delta: imported_writable.writable_delta,
                vm_state: vm_state.blob,
                memory: memory.blob,
                memory_chunk_index: None,
                memory_layers: Vec::new(),
                working_set: None,
                runtime_compat: runtime_compat.or_else(|| self.default_runtime_compat.clone()),
                created_at_unix_ms: unix_now_ms(),
            };
            let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
            write_atomic(&self.manifest_path(sandbox_id, checkpoint_id), &encoded)?;

            let pending_upload = if enqueue_remote {
                let blobs = manifest_digests(&manifest);
                self.pin_upload_digests(&blobs);
                self.unpin_upload_digests(&local_pins);
                local_pins.clone_from(&blobs);
                let writable_bytes = manifest
                    .writable_delta
                    .as_ref()
                    .and_then(|d| d.packed_blob.as_ref())
                    .map_or(0, |b| b.bytes);
                let estimated_bytes = manifest
                    .vm_state
                    .bytes
                    .saturating_add(manifest.memory.bytes)
                    .saturating_add(writable_bytes);
                let pending = PendingRemoteUpload {
                    sandbox_id: sandbox_id.to_owned(),
                    checkpoint_id: checkpoint_id.to_owned(),
                    blobs,
                    estimated_bytes,
                    needs_memory_chunk_index: self.chunked_lazy_memory,
                    raw_blob_digest: None,
                    enqueued_at_unix_ms: unix_now_ms(),
                };
                self.write_pending_remote_upload(&pending)?;
                self.clear_local_only_manifest(sandbox_id, checkpoint_id);
                Some(pending)
            } else {
                self.record_local_only_manifest(
                    sandbox_id,
                    checkpoint_id,
                    &manifest_digests(&manifest),
                )?;
                None
            };
            Ok(CheckpointLocalCommit {
                manifest,
                pending_upload,
            })
        })();

        drop(temp_cleanup);
        if commit_res.is_err() && !local_pins.is_empty() && enqueue_remote {
            self.unpin_upload_digests(&local_pins);
        }
        commit_res
    }

    fn writable_remote(&self) -> Option<&Arc<dyn ArtifactBackend>> {
        self.remote
            .as_ref()
            .filter(|remote| remote.supports_remote_writes())
    }

    /// Returns `true` when this store is backed by a writable remote [`ArtifactBackend`].
    #[must_use]
    pub fn has_remote(&self) -> bool {
        self.writable_remote().is_some()
    }

    /// Directory holding durable write-ahead records for checkpoints awaiting
    /// asynchronous remote object-store publication.
    #[must_use]
    pub fn pending_remote_uploads_dir(&self) -> PathBuf {
        self.root.join("pending_remote_uploads")
    }

    fn pending_upload_path(&self, sandbox_id: &str, checkpoint_id: &str) -> PathBuf {
        let mut hasher = Sha256::new();
        hasher.update(sandbox_id.as_bytes());
        hasher.update(b"/");
        hasher.update(checkpoint_id.as_bytes());
        let sum = hex_encode(&hasher.finalize());
        let short = &sum[..8];
        self.pending_remote_uploads_dir()
            .join(format!("{sandbox_id}_{checkpoint_id}_{short}.json"))
    }

    /// Increments the upload-pin reference count for each digest so cache
    /// eviction and local GC cannot delete them while remote upload is pending.
    pub fn pin_upload_digests(&self, digests: &[Digest]) {
        let mut pins = self
            .upload_pinned_digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for digest in digests {
            *pins.entry(digest.clone()).or_insert(0) += 1;
        }
    }

    /// Decrements the upload-pin reference count for each digest after remote
    /// upload completes or the checkpoint is deleted.
    pub fn unpin_upload_digests(&self, digests: &[Digest]) {
        let mut pins = self
            .upload_pinned_digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for digest in digests {
            if let Some(count) = pins.get_mut(digest) {
                if *count <= 1 {
                    pins.remove(digest);
                } else {
                    *count -= 1;
                }
            }
        }
    }

    /// Returns `true` when `digest` currently holds at least one active upload pin.
    #[must_use]
    pub fn is_upload_pinned(&self, digest: &Digest) -> bool {
        self.upload_pinned_digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(digest)
    }

    /// Persists a durable write-ahead queue entry for a pending remote upload.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if directory creation or atomic file write fails.
    pub fn write_pending_remote_upload(
        &self,
        pending: &PendingRemoteUpload,
    ) -> Result<(), StorageError> {
        validate_component(&pending.sandbox_id)?;
        validate_component(&pending.checkpoint_id)?;
        self.ensure_layout()?;
        let encoded = serde_json::to_vec_pretty(pending).map_err(StorageError::Json)?;
        write_atomic(
            &self.pending_upload_path(&pending.sandbox_id, &pending.checkpoint_id),
            &encoded,
        )
    }

    /// Removes the durable write-ahead record for `(sandbox_id, checkpoint_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if component validation or removal fails.
    pub fn remove_pending_remote_upload(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<(), StorageError> {
        self.remove_pending_remote_upload_checked(sandbox_id, checkpoint_id)
            .map(|_| ())
    }

    pub(crate) fn remove_pending_remote_upload_checked(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<bool, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        match fs::remove_file(self.pending_upload_path(sandbox_id, checkpoint_id)) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(StorageError::Io(error)),
        }
    }

    pub(crate) fn is_checkpoint_remote_durable(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> bool {
        if validate_component(sandbox_id).is_err() || validate_component(checkpoint_id).is_err() {
            return false;
        }
        match self.writable_remote() {
            Some(remote) => remote.fetch_manifest(sandbox_id, checkpoint_id).is_ok(),
            None => self.manifest_path(sandbox_id, checkpoint_id).is_file(),
        }
    }

    fn local_only_manifests_dir(&self) -> PathBuf {
        self.root.join("local_only_manifests")
    }

    fn local_only_manifest_path(&self, sandbox_id: &str, checkpoint_id: &str) -> PathBuf {
        let mut hasher = Sha256::new();
        hasher.update(sandbox_id.as_bytes());
        hasher.update(b"/");
        hasher.update(checkpoint_id.as_bytes());
        let sum = hex_encode(&hasher.finalize());
        let short = &sum[..8];
        self.local_only_manifests_dir()
            .join(format!("{sandbox_id}_{checkpoint_id}_{short}.json"))
    }

    fn record_local_only_manifest(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        digests: &[Digest],
    ) -> Result<(), StorageError> {
        fs::create_dir_all(self.local_only_manifests_dir()).map_err(StorageError::Io)?;
        let encoded = serde_json::to_vec(digests).map_err(StorageError::Json)?;
        write_atomic(
            &self.local_only_manifest_path(sandbox_id, checkpoint_id),
            &encoded,
        )
    }

    fn clear_local_only_manifest(&self, sandbox_id: &str, checkpoint_id: &str) {
        let _ = fs::remove_file(self.local_only_manifest_path(sandbox_id, checkpoint_id));
    }

    fn load_local_only_manifest_digests(&self) -> BTreeSet<Digest> {
        let mut digests = BTreeSet::new();
        let Ok(entries) = fs::read_dir(self.local_only_manifests_dir()) else {
            return digests;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read(&path)
                && let Ok(list) = serde_json::from_slice::<Vec<Digest>>(&raw)
            {
                digests.extend(list);
            }
        }
        digests
    }

    /// Scans `<root>/pending_remote_uploads/*.json` and returns all persisted
    /// checkpoints awaiting remote publication (sorted by enqueue timestamp).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on directory read or JSON parse errors.
    pub fn list_pending_remote_uploads(&self) -> Result<Vec<PendingRemoteUpload>, StorageError> {
        let dir = self.pending_remote_uploads_dir();
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        for item in fs::read_dir(&dir).map_err(StorageError::Io)? {
            let path = item.map_err(StorageError::Io)?.path();
            if !path.is_file() || path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let bytes = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(StorageError::Io(error)),
            };
            let record: PendingRemoteUpload =
                serde_json::from_slice(&bytes).map_err(StorageError::Json)?;
            entries.push(record);
        }
        entries.sort_by_key(|rec| rec.enqueued_at_unix_ms);
        Ok(entries)
    }

    /// Phase 1 of ADR-013 unified async checkpoint publication: imports
    /// `writable_rootfs`, `snapshot_path`, and `memory_path` into local
    /// immutable CAS, writes the atomic local manifest, pins referenced blobs
    /// against eviction, and persists a durable WAL record when a remote
    /// backend is configured — WITHOUT blocking on memory chunk indexing or
    /// remote object-store network I/O.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if local CAS import or manifest/WAL write fails.
    #[allow(clippy::too_many_lines)]
    pub fn commit_checkpoint_local(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_path: &Path,
    ) -> Result<CheckpointLocalCommit, StorageError> {
        self.commit_checkpoint_local_with_compat(
            sandbox_id,
            checkpoint_id,
            base_layer,
            writable_rootfs,
            snapshot_path,
            memory_path,
            None,
        )
    }

    /// Variant of [`Self::commit_checkpoint_local`] that records an explicit
    /// [`RuntimeCompatFingerprint`] (including exact `vcpu_count`, `memory_mib`,
    /// and `tap_enabled`) atomically before enqueueing async remote publication.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if local CAS import, manifest persistence, or
    /// WAL persistence fails.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn commit_checkpoint_local_with_compat(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_path: &Path,
        runtime_compat: Option<RuntimeCompatFingerprint>,
    ) -> Result<CheckpointLocalCommit, StorageError> {
        self.commit_checkpoint_local_with_options(
            sandbox_id,
            checkpoint_id,
            base_layer,
            writable_rootfs,
            snapshot_path,
            memory_path,
            runtime_compat,
            true,
        )
    }

    /// Commits a checkpoint strictly into node-local `NVMe` CAS without pinning
    /// upload digests, writing a pending-upload WAL entry, or uploading to
    /// `self.remote` (ephemeral / `LocalOnly` checkpoint durability).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if local CAS import or manifest persistence fails.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_checkpoint_local_only_with_compat(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_path: &Path,
        runtime_compat: Option<RuntimeCompatFingerprint>,
    ) -> Result<CheckpointLocalCommit, StorageError> {
        self.commit_checkpoint_local_with_options(
            sandbox_id,
            checkpoint_id,
            base_layer,
            writable_rootfs,
            snapshot_path,
            memory_path,
            runtime_compat,
            false,
        )
    }

    /// Commits a checkpoint locally into immutable CAS and atomically persists
    /// its manifest, optionally enqueueing async remote publication when
    /// `publish_remote` is `true` and a remote backend is configured.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if local CAS import, manifest persistence, or
    /// optional WAL persistence fails.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn commit_checkpoint_local_with_options(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_path: &Path,
        runtime_compat: Option<RuntimeCompatFingerprint>,
        publish_remote: bool,
    ) -> Result<CheckpointLocalCommit, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let enqueue_remote = publish_remote && self.has_remote();
        let base = self.verify_unlocked(base_layer)?;
        let mut temp_cleanup = TempFileCleanup::default();
        let mut local_pins: Vec<Digest> = vec![base.digest.clone()];
        if enqueue_remote {
            self.pin_upload_digests(std::slice::from_ref(&base.digest));
        }

        let commit_res = (|| -> Result<CheckpointLocalCommit, StorageError> {
            let import_started_at = Instant::now();
            let imported_writable = self.import_writable_delta_unlocked(&base, writable_rootfs)?;
            temp_cleanup.track(imported_writable.packed_precompressed_source.clone());
            if enqueue_remote {
                let mut w_pins = vec![imported_writable.writable_layer.digest.clone()];
                if let Some(packed) = imported_writable
                    .writable_delta
                    .as_ref()
                    .and_then(|d| d.packed_blob.as_ref())
                {
                    w_pins.push(packed.digest.clone());
                }
                self.pin_upload_digests(&w_pins);
                local_pins.extend(w_pins);
            }
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "writable_import",
                import_started_at.elapsed(),
            );

            let vm_state_started_at = Instant::now();
            let vm_state = self.put_immutable_file_unlocked_with_remote(snapshot_path, false)?;
            temp_cleanup.track(vm_state.precompressed_source.clone());
            if enqueue_remote {
                self.pin_upload_digests(std::slice::from_ref(&vm_state.blob.digest));
                local_pins.push(vm_state.blob.digest.clone());
            }
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "vm_state_import",
                vm_state_started_at.elapsed(),
            );

            let memory_started_at = Instant::now();
            let memory =
                self.put_immutable_file_unlocked_with_options(memory_path, false, false)?;
            temp_cleanup.track(memory.precompressed_source.clone());
            if enqueue_remote {
                self.pin_upload_digests(std::slice::from_ref(&memory.blob.digest));
                local_pins.push(memory.blob.digest.clone());
            }
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "memory_import",
                memory_started_at.elapsed(),
            );

            let memory_chunk_index = if !enqueue_remote && self.chunked_lazy_memory {
                let chunk_started_at = Instant::now();
                let index = self.build_memory_chunk_index_unlocked(
                    &self.object_path(&memory.blob.digest),
                    memory.blob.bytes,
                )?;
                emit_checkpoint_timing(
                    sandbox_id,
                    checkpoint_id,
                    "memory_chunk_index",
                    chunk_started_at.elapsed(),
                );
                Some(index)
            } else {
                None
            };

            let manifest = CheckpointManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                sandbox_id: sandbox_id.to_owned(),
                checkpoint_id: checkpoint_id.to_owned(),
                base_layer: base,
                writable_layer: imported_writable.writable_layer,
                writable_delta: imported_writable.writable_delta,
                vm_state: vm_state.blob,
                memory: memory.blob,
                memory_chunk_index,
                memory_layers: Vec::new(),
                working_set: None,
                runtime_compat: runtime_compat.or_else(|| self.default_runtime_compat.clone()),
                created_at_unix_ms: unix_now_ms(),
            };
            let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
            let manifest_started_at = Instant::now();
            write_atomic(&self.manifest_path(sandbox_id, checkpoint_id), &encoded)?;
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "manifest_commit_local",
                manifest_started_at.elapsed(),
            );

            let pending_upload = if enqueue_remote {
                let blobs = manifest_digests(&manifest);
                // Replace incremental in-flight pins with the exact canonical
                // manifest digest pin set before writing the durable WAL entry.
                self.pin_upload_digests(&blobs);
                self.unpin_upload_digests(&local_pins);
                local_pins.clone_from(&blobs);
                let writable_bytes = manifest
                    .writable_delta
                    .as_ref()
                    .and_then(|d| d.packed_blob.as_ref())
                    .map_or(manifest.writable_layer.bytes, |b| b.bytes);
                let estimated_bytes = manifest
                    .vm_state
                    .bytes
                    .saturating_add(manifest.memory.bytes)
                    .saturating_add(writable_bytes);
                let pending = PendingRemoteUpload {
                    sandbox_id: sandbox_id.to_owned(),
                    checkpoint_id: checkpoint_id.to_owned(),
                    blobs,
                    estimated_bytes,
                    needs_memory_chunk_index: self.chunked_lazy_memory,
                    raw_blob_digest: None,
                    enqueued_at_unix_ms: unix_now_ms(),
                };
                self.write_pending_remote_upload(&pending)?;
                self.clear_local_only_manifest(sandbox_id, checkpoint_id);
                Some(pending)
            } else {
                self.record_local_only_manifest(
                    sandbox_id,
                    checkpoint_id,
                    &manifest_digests(&manifest),
                )?;
                None
            };
            Ok(CheckpointLocalCommit {
                manifest,
                pending_upload,
            })
        })();

        drop(temp_cleanup);
        if commit_res.is_err() && !local_pins.is_empty() && enqueue_remote {
            self.unpin_upload_digests(&local_pins);
        }
        commit_res
    }

    /// Phase 1 of ADR-013 unified async checkpoint publication for incremental
    /// Firecracker `Diff` checkpoints: commits all local CAS objects and the
    /// local manifest synchronously, pins referenced blobs, and writes a
    /// durable WAL entry without blocking on remote network publication.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if parent verification, local import, or WAL write fails.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn commit_incremental_checkpoint_local(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        parent_sandbox_id: &str,
        parent_checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_diff_path: &Path,
    ) -> Result<CheckpointLocalCommit, StorageError> {
        self.commit_incremental_checkpoint_local_with_compat(
            sandbox_id,
            checkpoint_id,
            parent_sandbox_id,
            parent_checkpoint_id,
            base_layer,
            writable_rootfs,
            snapshot_path,
            memory_diff_path,
            None,
        )
    }

    /// Variant of [`Self::commit_incremental_checkpoint_local`] that records an
    /// explicit [`RuntimeCompatFingerprint`] (inheriting any unset VM shape
    /// fields from the parent checkpoint) atomically before async publication.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if parent verification, local import, or WAL write fails.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn commit_incremental_checkpoint_local_with_compat(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        parent_sandbox_id: &str,
        parent_checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_diff_path: &Path,
        runtime_compat: Option<RuntimeCompatFingerprint>,
    ) -> Result<CheckpointLocalCommit, StorageError> {
        self.commit_incremental_checkpoint_local_with_options(
            sandbox_id,
            checkpoint_id,
            parent_sandbox_id,
            parent_checkpoint_id,
            base_layer,
            writable_rootfs,
            snapshot_path,
            memory_diff_path,
            runtime_compat,
            true,
        )
    }

    /// Commits an incremental `Diff` checkpoint strictly into node-local `NVMe`
    /// CAS without pinning upload digests, writing a pending-upload WAL entry,
    /// or uploading to `self.remote` (ephemeral / `LocalOnly` durability).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if parent verification, local import, or
    /// manifest persistence fails.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_incremental_checkpoint_local_only_with_compat(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        parent_sandbox_id: &str,
        parent_checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_diff_path: &Path,
        runtime_compat: Option<RuntimeCompatFingerprint>,
    ) -> Result<CheckpointLocalCommit, StorageError> {
        self.commit_incremental_checkpoint_local_with_options(
            sandbox_id,
            checkpoint_id,
            parent_sandbox_id,
            parent_checkpoint_id,
            base_layer,
            writable_rootfs,
            snapshot_path,
            memory_diff_path,
            runtime_compat,
            false,
        )
    }

    /// Commits an incremental `Diff` checkpoint locally into immutable CAS and
    /// atomically persists its manifest, optionally enqueueing async remote
    /// publication when `publish_remote` is `true` and a remote backend exists.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if parent verification, local import, or
    /// optional WAL persistence fails.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn commit_incremental_checkpoint_local_with_options(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        parent_sandbox_id: &str,
        parent_checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_diff_path: &Path,
        runtime_compat: Option<RuntimeCompatFingerprint>,
        publish_remote: bool,
    ) -> Result<CheckpointLocalCommit, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let enqueue_remote = publish_remote && self.has_remote();
        let base = self.verify_unlocked(base_layer)?;
        let parent = self.load_checkpoint(parent_sandbox_id, parent_checkpoint_id)?;
        if parent.base_layer.digest != base.digest {
            return Err(StorageError::Backend(
                "incremental checkpoint base layer differs from parent".into(),
            ));
        }
        let verified_base_memory = self.ensure_manifest_memory_local_unlocked(&parent)?;
        if verified_base_memory.bytes != parent.memory.bytes {
            return Err(StorageError::Backend(format!(
                "verified parent base memory size {} does not match manifest size {}",
                verified_base_memory.bytes, parent.memory.bytes
            )));
        }
        let mut verified_parent_blobs = BTreeMap::new();
        for layer in &parent.memory_layers {
            validate_memory_layer(layer, parent.memory.bytes)?;
            if let Some(packed) = &layer.packed_blob {
                let actual_bytes = if let Some(&bytes) = verified_parent_blobs.get(&packed.digest) {
                    bytes
                } else {
                    let verified = self.verify_or_fetch_unlocked(&packed.digest)?;
                    verified_parent_blobs.insert(packed.digest.clone(), verified.bytes);
                    verified.bytes
                };
                if actual_bytes != packed.bytes {
                    return Err(StorageError::Backend(format!(
                        "verified parent packed layer size {actual_bytes} does not match manifest size {}",
                        packed.bytes
                    )));
                }
            } else {
                for chunk in &layer.chunks {
                    let actual_bytes =
                        if let Some(&bytes) = verified_parent_blobs.get(&chunk.blob.digest) {
                            bytes
                        } else {
                            let verified = self.verify_or_fetch_unlocked(&chunk.blob.digest)?;
                            verified_parent_blobs.insert(chunk.blob.digest.clone(), verified.bytes);
                            verified.bytes
                        };
                    if actual_bytes != chunk.blob.bytes {
                        return Err(StorageError::Backend(format!(
                            "verified parent chunk size {actual_bytes} does not match manifest size {}",
                            chunk.blob.bytes
                        )));
                    }
                }
            }
        }

        let mut temp_cleanup = TempFileCleanup::default();
        let mut local_pins: Vec<Digest> = vec![base.digest.clone(), parent.memory.digest.clone()];
        if enqueue_remote {
            self.pin_upload_digests(&local_pins);
        }

        let commit_res = (|| -> Result<CheckpointLocalCommit, StorageError> {
            let import_started_at = Instant::now();
            let imported_writable = self.import_writable_delta_unlocked(&base, writable_rootfs)?;
            temp_cleanup.track(imported_writable.packed_precompressed_source.clone());
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "writable_import",
                import_started_at.elapsed(),
            );
            let vm_state_started_at = Instant::now();
            let vm_state = self.put_immutable_file_unlocked_with_remote(snapshot_path, false)?;
            temp_cleanup.track(vm_state.precompressed_source.clone());
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "vm_state_import",
                vm_state_started_at.elapsed(),
            );
            let memory_started_at = Instant::now();
            let imported_layer = self.import_memory_delta_unlocked(memory_diff_path)?;
            temp_cleanup.track(imported_layer.packed_precompressed_source.clone());
            validate_memory_layer(&imported_layer.layer, parent.memory.bytes)?;
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "memory_import",
                memory_started_at.elapsed(),
            );

            let inherited_compat = merge_incremental_compat(
                parent.runtime_compat.as_ref(),
                runtime_compat,
                self.default_runtime_compat.as_ref(),
            );
            let mut memory_layers = parent.memory_layers;
            if sandbox_id != parent_sandbox_id {
                for layer in &mut memory_layers {
                    layer.shared = true;
                }
            }
            memory_layers.push(imported_layer.layer);

            let parent_memory_digest = parent.memory.digest.clone();
            let parent_working_set = parent.working_set;
            let auto_compacted =
                self.maybe_auto_compact_memory_layers_unlocked(AutoCompactMemoryParams {
                    sandbox_id,
                    checkpoint_id,
                    base_layer: &base,
                    writable_layer: &imported_writable.writable_layer,
                    writable_delta: imported_writable.writable_delta.as_ref(),
                    vm_state: &vm_state.blob,
                    parent_memory: parent.memory,
                    parent_memory_chunk_index: parent.memory_chunk_index,
                    memory_layers,
                    imported_layer_precompressed: (
                        imported_layer.packed_precompressed_source,
                        imported_layer.packed_precompression_attempted,
                    ),
                    runtime_compat: inherited_compat.as_ref(),
                    // Defer `build_memory_chunk_index_unlocked` to Phase 2 background upload.
                    build_chunk_index_now: false,
                })?;
            temp_cleanup.track_all(auto_compacted.new_temp_precompressed);

            let inherited_working_set = parent_working_set.and_then(|mut ws| {
                if auto_compacted.memory.digest != parent_memory_digest {
                    ws.memory = None;
                }
                (!ws.is_empty()).then_some(ws)
            });
            let manifest = CheckpointManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                sandbox_id: sandbox_id.to_owned(),
                checkpoint_id: checkpoint_id.to_owned(),
                base_layer: base,
                writable_layer: imported_writable.writable_layer,
                writable_delta: imported_writable.writable_delta,
                vm_state: vm_state.blob,
                memory: auto_compacted.memory,
                memory_chunk_index: auto_compacted.memory_chunk_index,
                memory_layers: auto_compacted.memory_layers,
                working_set: inherited_working_set,
                runtime_compat: inherited_compat,
                created_at_unix_ms: unix_now_ms(),
            };
            let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
            let manifest_started_at = Instant::now();
            write_atomic(&self.manifest_path(sandbox_id, checkpoint_id), &encoded)?;
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "manifest_commit_local",
                manifest_started_at.elapsed(),
            );

            let pending_upload = if enqueue_remote {
                let blobs = manifest_digests(&manifest);
                self.pin_upload_digests(&blobs);
                self.unpin_upload_digests(&local_pins);
                local_pins.clone_from(&blobs);
                let writable_bytes = manifest
                    .writable_delta
                    .as_ref()
                    .and_then(|d| d.packed_blob.as_ref())
                    .map_or(manifest.writable_layer.bytes, |b| b.bytes);
                let estimated_bytes = manifest
                    .vm_state
                    .bytes
                    .saturating_add(auto_compacted.new_memory_bytes)
                    .saturating_add(writable_bytes);
                let needs_chunk_index = self.chunked_lazy_memory
                    && manifest.memory_chunk_index.is_none()
                    && manifest.memory_layers.is_empty();
                let pending = PendingRemoteUpload {
                    sandbox_id: sandbox_id.to_owned(),
                    checkpoint_id: checkpoint_id.to_owned(),
                    blobs,
                    estimated_bytes,
                    needs_memory_chunk_index: needs_chunk_index,
                    raw_blob_digest: None,
                    enqueued_at_unix_ms: unix_now_ms(),
                };
                self.write_pending_remote_upload(&pending)?;
                self.clear_local_only_manifest(sandbox_id, checkpoint_id);
                Some(pending)
            } else {
                self.record_local_only_manifest(
                    sandbox_id,
                    checkpoint_id,
                    &manifest_digests(&manifest),
                )?;
                None
            };
            Ok(CheckpointLocalCommit {
                manifest,
                pending_upload,
            })
        })();

        drop(temp_cleanup);
        if commit_res.is_err() && !local_pins.is_empty() && enqueue_remote {
            self.unpin_upload_digests(&local_pins);
        }
        commit_res
    }

    /// Phase 2 of ADR-013 unified async checkpoint publication: reads the
    /// locally committed immutable CAS objects, builds `memory_chunk_index` if
    /// configured, publishes all referenced blobs + manifest to the remote
    /// [`ArtifactBackend`], atomically updates the local manifest, removes the
    /// WAL record, unpins local blobs, and enforces hot-cache capacity.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::ManifestNotFound`] if the local manifest was deleted, or
    /// any I/O / remote publish error.
    #[allow(clippy::too_many_lines)]
    pub fn publish_checkpoint_remote(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<CheckpointManifest, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let manifest_path = self.manifest_path(sandbox_id, checkpoint_id);
        let bytes = match fs::read(&manifest_path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(StorageError::ManifestNotFound {
                    sandbox_id: sandbox_id.to_owned(),
                    checkpoint_id: checkpoint_id.to_owned(),
                });
            }
            Err(error) => return Err(StorageError::Io(error)),
        };
        let mut manifest: CheckpointManifest =
            serde_json::from_slice(&bytes).map_err(StorageError::Json)?;
        validate_manifest(&manifest, sandbox_id, checkpoint_id, &manifest_path)?;

        let wal_path = self.pending_upload_path(sandbox_id, checkpoint_id);
        let wal_digests = fs::read(&wal_path)
            .ok()
            .and_then(|raw| serde_json::from_slice::<PendingRemoteUpload>(&raw).ok())
            .map(|wal| wal.blobs);

        if let Some(remote) = self.writable_remote() {
            let mut manifest_updated = false;
            if self.chunked_lazy_memory
                && manifest.memory_chunk_index.is_none()
                && manifest.memory_layers.is_empty()
            {
                let chunk_started_at = Instant::now();
                let mem_path = self.object_path(&manifest.memory.digest);
                if !mem_path.is_file() {
                    let _ = self.verify_or_fetch_unlocked(&manifest.memory.digest)?;
                }
                let index = self.build_memory_chunk_index_unlocked(
                    &self.object_path(&manifest.memory.digest),
                    manifest.memory.bytes,
                )?;
                emit_checkpoint_timing(
                    sandbox_id,
                    checkpoint_id,
                    "memory_chunk_index_async",
                    chunk_started_at.elapsed(),
                );
                manifest.memory_chunk_index = Some(index);
                manifest_updated = true;
            }

            let mut blobs = Vec::new();
            let base_object = self.object_path(&manifest.base_layer.digest);
            if base_object.is_file() || manifest.writable_delta.is_none() {
                blobs.push(BlobUpload {
                    digest: manifest.base_layer.digest.clone(),
                    source: base_object,
                    bytes: manifest.base_layer.bytes,
                    precompressed_source: None,
                    precompression_attempted: false,
                    raw_transport: false,
                });
            }
            if manifest.writable_layer.digest != manifest.base_layer.digest {
                blobs.push(BlobUpload {
                    digest: manifest.writable_layer.digest.clone(),
                    source: self.object_path(&manifest.writable_layer.digest),
                    bytes: manifest.writable_layer.bytes,
                    precompressed_source: None,
                    precompression_attempted: false,
                    raw_transport: false,
                });
            }
            if let Some(packed) = manifest
                .writable_delta
                .as_ref()
                .and_then(|delta| delta.packed_blob.as_ref())
            {
                blobs.push(BlobUpload {
                    digest: packed.digest.clone(),
                    source: self.object_path(&packed.digest),
                    bytes: packed.bytes,
                    precompressed_source: None,
                    precompression_attempted: false,
                    raw_transport: false,
                });
            }
            if let Some(chunk_index) = &manifest.memory_chunk_index {
                if !self.object_path(&chunk_index.chunked_blob.digest).is_file() {
                    let _ = self.verify_or_fetch_unlocked(&chunk_index.chunked_blob.digest)?;
                }
                blobs.push(BlobUpload {
                    digest: chunk_index.chunked_blob.digest.clone(),
                    source: self.object_path(&chunk_index.chunked_blob.digest),
                    bytes: chunk_index.chunked_blob.bytes,
                    precompressed_source: None,
                    precompression_attempted: false,
                    raw_transport: true,
                });
                if let Some(packed) = chunk_index
                    .working_set
                    .as_ref()
                    .and_then(|ws| ws.packed_blob.as_ref())
                {
                    let ws_path = self.object_path(&packed.blob.digest);
                    if ws_path.is_file() {
                        blobs.push(BlobUpload {
                            digest: packed.blob.digest.clone(),
                            source: ws_path,
                            bytes: packed.blob.bytes,
                            precompressed_source: None,
                            precompression_attempted: false,
                            raw_transport: true,
                        });
                    }
                }
            } else {
                blobs.push(BlobUpload {
                    digest: manifest.memory.digest.clone(),
                    source: self.object_path(&manifest.memory.digest),
                    bytes: manifest.memory.bytes,
                    precompressed_source: None,
                    precompression_attempted: false,
                    raw_transport: false,
                });
            }
            blobs.push(BlobUpload {
                digest: manifest.vm_state.digest.clone(),
                source: self.object_path(&manifest.vm_state.digest),
                bytes: manifest.vm_state.bytes,
                precompressed_source: None,
                precompression_attempted: false,
                raw_transport: false,
            });
            for layer in &manifest.memory_layers {
                if let Some(packed) = &layer.packed_blob {
                    blobs.push(BlobUpload {
                        digest: packed.digest.clone(),
                        source: self.object_path(&packed.digest),
                        bytes: packed.bytes,
                        precompressed_source: None,
                        precompression_attempted: false,
                        raw_transport: false,
                    });
                } else {
                    for chunk in &layer.chunks {
                        blobs.push(BlobUpload {
                            digest: chunk.blob.digest.clone(),
                            source: self.object_path(&chunk.blob.digest),
                            bytes: chunk.blob.bytes,
                            precompressed_source: None,
                            precompression_attempted: false,
                            raw_transport: false,
                        });
                    }
                }
            }

            if let Some(ws) = &manifest.working_set {
                for profile in [ws.memory.as_ref(), ws.rootfs.as_ref()]
                    .into_iter()
                    .flatten()
                {
                    if let Some(packed) = &profile.packed_blob {
                        let ws_path = self.object_path(&packed.blob.digest);
                        if ws_path.is_file() {
                            blobs.push(BlobUpload {
                                digest: packed.blob.digest.clone(),
                                source: ws_path,
                                bytes: packed.blob.bytes,
                                precompressed_source: None,
                                precompression_attempted: false,
                                raw_transport: true,
                            });
                        }
                    }
                }
            }
            let remote_started_at = Instant::now();
            remote.publish_checkpoint(&manifest, &blobs)?;
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "remote_publish_async",
                remote_started_at.elapsed(),
            );

            if manifest_updated {
                let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
                write_atomic(&manifest_path, &encoded)?;
            }
            if self.chunked_lazy_rootfs && self.object_path(&manifest.base_layer.digest).is_file() {
                let _ = self.build_and_publish_rootfs_chunk_index(&manifest.base_layer.digest);
            }
        }

        if self.remove_pending_remote_upload_checked(sandbox_id, checkpoint_id)? {
            let pin_digests = wal_digests.unwrap_or_else(|| manifest_digests(&manifest));
            self.unpin_upload_digests(&pin_digests);
        }
        self.clear_local_only_manifest(sandbox_id, checkpoint_id);
        if self.has_remote() {
            self.enforce_cache_capacity(
                CacheTier::Hot,
                self.config.hot_cache_capacity_bytes,
                true,
                &[],
            )?;
        }
        Ok(manifest)
    }

    /// Imports and synchronously publishes a full checkpoint to the local CAS
    /// and optional remote [`ArtifactBackend`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] when local CAS import, remote publication, or
    /// manifest persistence fails.
    #[allow(clippy::too_many_lines)]
    pub fn commit_checkpoint(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_path: &Path,
    ) -> Result<CheckpointManifest, StorageError> {
        self.commit_checkpoint_with_compat(
            sandbox_id,
            checkpoint_id,
            base_layer,
            writable_rootfs,
            snapshot_path,
            memory_path,
            None,
        )
    }

    /// Variant of [`Self::commit_checkpoint`] that stamps an explicit
    /// [`RuntimeCompatFingerprint`] before local and optional remote commit.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] when local CAS import, remote publication, or
    /// manifest persistence fails.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn commit_checkpoint_with_compat(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_path: &Path,
        runtime_compat: Option<RuntimeCompatFingerprint>,
    ) -> Result<CheckpointManifest, StorageError> {
        self.commit_checkpoint_with_options(
            sandbox_id,
            checkpoint_id,
            base_layer,
            writable_rootfs,
            snapshot_path,
            memory_path,
            runtime_compat,
            true,
        )
    }

    /// Variant of [`Self::commit_checkpoint_with_compat`] with an explicit
    /// `publish_remote` flag. When `publish_remote` is `false`, blobs and
    /// manifests are committed strictly into node-local `NVMe` CAS with zero
    /// writes to `self.remote`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] when local CAS import, optional remote
    /// publication, or manifest persistence fails.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn commit_checkpoint_with_options(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_path: &Path,
        runtime_compat: Option<RuntimeCompatFingerprint>,
        publish_remote: bool,
    ) -> Result<CheckpointManifest, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let base = self.verify_unlocked(base_layer)?;
        let mut temp_cleanup = TempFileCleanup::default();
        // Import into the local CAS first. Remote publication is deliberately
        // deferred until the complete manifest and its blob set are known, so
        // the backend can stage a lease and commit the manifest atomically.
        let import_started_at = Instant::now();
        let imported_writable = self.import_writable_delta_unlocked(&base, writable_rootfs)?;
        temp_cleanup.track(imported_writable.packed_precompressed_source.clone());
        emit_checkpoint_timing(
            sandbox_id,
            checkpoint_id,
            "writable_import",
            import_started_at.elapsed(),
        );
        let vm_state_started_at = Instant::now();
        let vm_state = self.put_immutable_file_unlocked_with_remote(snapshot_path, false)?;
        temp_cleanup.track(vm_state.precompressed_source.clone());
        emit_checkpoint_timing(
            sandbox_id,
            checkpoint_id,
            "vm_state_import",
            vm_state_started_at.elapsed(),
        );
        let memory_started_at = Instant::now();
        let memory = self.put_immutable_file_unlocked_with_options(
            memory_path,
            false,
            publish_remote && !self.chunked_lazy_memory,
        )?;
        temp_cleanup.track(memory.precompressed_source.clone());
        emit_checkpoint_timing(
            sandbox_id,
            checkpoint_id,
            "memory_import",
            memory_started_at.elapsed(),
        );
        let memory_chunk_index = if self.chunked_lazy_memory {
            let chunk_started_at = Instant::now();
            let index = self.build_memory_chunk_index_unlocked(
                &self.object_path(&memory.blob.digest),
                memory.blob.bytes,
            )?;
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "memory_chunk_index",
                chunk_started_at.elapsed(),
            );
            Some(index)
        } else {
            None
        };
        let manifest = CheckpointManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            sandbox_id: sandbox_id.to_owned(),
            checkpoint_id: checkpoint_id.to_owned(),
            base_layer: base,
            writable_layer: imported_writable.writable_layer,
            writable_delta: imported_writable.writable_delta,
            vm_state: vm_state.blob.clone(),
            memory: memory.blob.clone(),
            memory_chunk_index,
            memory_layers: Vec::new(),
            working_set: None,
            runtime_compat: runtime_compat.or_else(|| self.default_runtime_compat.clone()),
            created_at_unix_ms: unix_now_ms(),
        };
        if publish_remote && let Some(remote) = self.writable_remote() {
            let mut blobs = Vec::new();
            let base_object = self.object_path(&manifest.base_layer.digest);
            if base_object.is_file() || manifest.writable_delta.is_none() {
                blobs.push(BlobUpload {
                    digest: manifest.base_layer.digest.clone(),
                    source: base_object,
                    bytes: manifest.base_layer.bytes,
                    precompressed_source: None,
                    precompression_attempted: false,
                    raw_transport: false,
                });
            }
            if manifest.writable_layer.digest != manifest.base_layer.digest {
                blobs.push(BlobUpload {
                    digest: manifest.writable_layer.digest.clone(),
                    source: self.object_path(&manifest.writable_layer.digest),
                    bytes: manifest.writable_layer.bytes,
                    precompressed_source: None,
                    precompression_attempted: false,
                    raw_transport: false,
                });
            }
            if let Some(packed) = manifest
                .writable_delta
                .as_ref()
                .and_then(|delta| delta.packed_blob.as_ref())
            {
                blobs.push(BlobUpload {
                    digest: packed.digest.clone(),
                    source: self.object_path(&packed.digest),
                    bytes: packed.bytes,
                    precompressed_source: imported_writable.packed_precompressed_source.clone(),
                    precompression_attempted: imported_writable.packed_precompression_attempted,
                    raw_transport: false,
                });
            }
            blobs.push(BlobUpload {
                digest: manifest.vm_state.digest.clone(),
                source: self.object_path(&manifest.vm_state.digest),
                bytes: manifest.vm_state.bytes,
                precompressed_source: vm_state.precompressed_source.clone(),
                precompression_attempted: vm_state.precompression_attempted,
                raw_transport: false,
            });
            if let Some(chunk_index) = &manifest.memory_chunk_index {
                blobs.push(BlobUpload {
                    digest: chunk_index.chunked_blob.digest.clone(),
                    source: self.object_path(&chunk_index.chunked_blob.digest),
                    bytes: chunk_index.chunked_blob.bytes,
                    precompressed_source: None,
                    precompression_attempted: false,
                    raw_transport: true,
                });
            } else {
                blobs.push(BlobUpload {
                    digest: manifest.memory.digest.clone(),
                    source: self.object_path(&manifest.memory.digest),
                    bytes: manifest.memory.bytes,
                    precompressed_source: memory.precompressed_source.clone(),
                    precompression_attempted: memory.precompression_attempted,
                    raw_transport: false,
                });
            }
            let remote_started_at = Instant::now();
            let publish_result = remote.publish_checkpoint(&manifest, &blobs);
            drop(temp_cleanup);
            publish_result?;
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "remote_publish",
                remote_started_at.elapsed(),
            );
            if self.chunked_lazy_rootfs && self.object_path(&manifest.base_layer.digest).is_file() {
                let _ = self.build_and_publish_rootfs_chunk_index(&manifest.base_layer.digest);
            }
            self.clear_local_only_manifest(sandbox_id, checkpoint_id);
            self.enforce_cache_capacity(
                CacheTier::Hot,
                self.config.hot_cache_capacity_bytes,
                true,
                &[],
            )?;
        } else {
            drop(temp_cleanup);
            self.record_local_only_manifest(
                sandbox_id,
                checkpoint_id,
                &manifest_digests(&manifest),
            )?;
        }
        let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
        let manifest_started_at = Instant::now();
        write_atomic(&self.manifest_path(sandbox_id, checkpoint_id), &encoded)?;
        emit_checkpoint_timing(
            sandbox_id,
            checkpoint_id,
            "manifest_commit",
            manifest_started_at.elapsed(),
        );
        // refs.json is a derived GC index. Rebuilding it scans every manifest
        // and fsyncs another file, so keep it out of the checkpoint latency
        // path. GC and the explicit rebuild API refresh it before use. A crash
        // after this durable manifest write therefore leaves a recoverable
        // stale index instead of an incomplete checkpoint.
        Ok(manifest)
    }

    /// Imports a Firecracker sparse diff and publishes it on top of a prior
    /// checkpoint. The base memory image remains content addressed and each
    /// non-hole range is stored as a small immutable CAS object.
    ///
    /// The method intentionally keeps the old full-snapshot API unchanged.
    /// Callers opt into this path only after Firecracker has created a `Diff`
    /// snapshot against `parent_checkpoint_id`.
    #[allow(
        clippy::missing_errors_doc,
        clippy::too_many_arguments,
        clippy::too_many_lines
    )]
    pub fn commit_incremental_checkpoint(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        parent_sandbox_id: &str,
        parent_checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_diff_path: &Path,
    ) -> Result<CheckpointManifest, StorageError> {
        self.commit_incremental_checkpoint_with_compat(
            sandbox_id,
            checkpoint_id,
            parent_sandbox_id,
            parent_checkpoint_id,
            base_layer,
            writable_rootfs,
            snapshot_path,
            memory_diff_path,
            None,
        )
    }

    /// Variant of [`Self::commit_incremental_checkpoint`] that stamps an
    /// explicit [`RuntimeCompatFingerprint`] (inheriting any unset VM shape
    /// fields from the parent checkpoint) before local and remote commit.
    #[allow(
        clippy::missing_errors_doc,
        clippy::too_many_arguments,
        clippy::too_many_lines
    )]
    pub fn commit_incremental_checkpoint_with_compat(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        parent_sandbox_id: &str,
        parent_checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_diff_path: &Path,
        runtime_compat: Option<RuntimeCompatFingerprint>,
    ) -> Result<CheckpointManifest, StorageError> {
        self.commit_incremental_checkpoint_with_options(
            sandbox_id,
            checkpoint_id,
            parent_sandbox_id,
            parent_checkpoint_id,
            base_layer,
            writable_rootfs,
            snapshot_path,
            memory_diff_path,
            runtime_compat,
            true,
        )
    }

    /// Variant of [`Self::commit_incremental_checkpoint_with_compat`] with an
    /// explicit `publish_remote` flag. When `publish_remote` is `false`, blobs
    /// and manifests are committed strictly into node-local `NVMe` CAS with zero
    /// writes to `self.remote`.
    #[allow(
        clippy::missing_errors_doc,
        clippy::too_many_arguments,
        clippy::too_many_lines
    )]
    pub fn commit_incremental_checkpoint_with_options(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        parent_sandbox_id: &str,
        parent_checkpoint_id: &str,
        base_layer: &Digest,
        writable_rootfs: &Path,
        snapshot_path: &Path,
        memory_diff_path: &Path,
        runtime_compat: Option<RuntimeCompatFingerprint>,
        publish_remote: bool,
    ) -> Result<CheckpointManifest, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let base = self.verify_unlocked(base_layer)?;
        let parent = self.load_checkpoint(parent_sandbox_id, parent_checkpoint_id)?;
        if parent.base_layer.digest != base.digest {
            return Err(StorageError::Backend(
                "incremental checkpoint base layer differs from parent".into(),
            ));
        }
        let verified_base_memory = self.ensure_manifest_memory_local_unlocked(&parent)?;
        if verified_base_memory.bytes != parent.memory.bytes {
            return Err(StorageError::Backend(format!(
                "verified parent base memory size {} does not match manifest size {}",
                verified_base_memory.bytes, parent.memory.bytes
            )));
        }
        let mut verified_parent_blobs = BTreeMap::new();
        for layer in &parent.memory_layers {
            validate_memory_layer(layer, parent.memory.bytes)?;
            if let Some(packed) = &layer.packed_blob {
                let actual_bytes = if let Some(&bytes) = verified_parent_blobs.get(&packed.digest) {
                    bytes
                } else {
                    let verified = self.verify_or_fetch_unlocked(&packed.digest)?;
                    verified_parent_blobs.insert(packed.digest.clone(), verified.bytes);
                    verified.bytes
                };
                if actual_bytes != packed.bytes {
                    return Err(StorageError::Backend(format!(
                        "verified parent packed layer size {actual_bytes} does not match manifest size {}",
                        packed.bytes
                    )));
                }
            } else {
                for chunk in &layer.chunks {
                    let actual_bytes =
                        if let Some(&bytes) = verified_parent_blobs.get(&chunk.blob.digest) {
                            bytes
                        } else {
                            let verified = self.verify_or_fetch_unlocked(&chunk.blob.digest)?;
                            verified_parent_blobs.insert(chunk.blob.digest.clone(), verified.bytes);
                            verified.bytes
                        };
                    if actual_bytes != chunk.blob.bytes {
                        return Err(StorageError::Backend(format!(
                            "verified parent chunk size {actual_bytes} does not match manifest size {}",
                            chunk.blob.bytes
                        )));
                    }
                }
            }
        }

        let mut temp_cleanup = TempFileCleanup::default();
        let import_started_at = Instant::now();
        let imported_writable = self.import_writable_delta_unlocked(&base, writable_rootfs)?;
        temp_cleanup.track(imported_writable.packed_precompressed_source.clone());
        emit_checkpoint_timing(
            sandbox_id,
            checkpoint_id,
            "writable_import",
            import_started_at.elapsed(),
        );
        let vm_state_started_at = Instant::now();
        let vm_state = self.put_immutable_file_unlocked_with_remote(snapshot_path, false)?;
        temp_cleanup.track(vm_state.precompressed_source.clone());
        emit_checkpoint_timing(
            sandbox_id,
            checkpoint_id,
            "vm_state_import",
            vm_state_started_at.elapsed(),
        );
        let memory_started_at = Instant::now();
        let imported_layer = self.import_memory_delta_unlocked(memory_diff_path)?;
        temp_cleanup.track(imported_layer.packed_precompressed_source.clone());
        validate_memory_layer(&imported_layer.layer, parent.memory.bytes)?;
        emit_checkpoint_timing(
            sandbox_id,
            checkpoint_id,
            "memory_import",
            memory_started_at.elapsed(),
        );

        let inherited_compat = merge_incremental_compat(
            parent.runtime_compat.as_ref(),
            runtime_compat,
            self.default_runtime_compat.as_ref(),
        );
        let mut memory_layers = parent.memory_layers;
        if sandbox_id != parent_sandbox_id {
            for layer in &mut memory_layers {
                layer.shared = true;
            }
        }
        memory_layers.push(imported_layer.layer);
        let parent_memory_digest = parent.memory.digest.clone();
        let parent_working_set = parent.working_set;
        let auto_compacted =
            self.maybe_auto_compact_memory_layers_unlocked(AutoCompactMemoryParams {
                sandbox_id,
                checkpoint_id,
                base_layer: &base,
                writable_layer: &imported_writable.writable_layer,
                writable_delta: imported_writable.writable_delta.as_ref(),
                vm_state: &vm_state.blob,
                parent_memory: parent.memory,
                parent_memory_chunk_index: parent.memory_chunk_index,
                memory_layers,
                imported_layer_precompressed: (
                    imported_layer.packed_precompressed_source,
                    imported_layer.packed_precompression_attempted,
                ),
                runtime_compat: inherited_compat.as_ref(),
                build_chunk_index_now: publish_remote && self.chunked_lazy_memory,
            })?;
        temp_cleanup.track_all(auto_compacted.new_temp_precompressed);
        let compacted_memory_precompressed = auto_compacted.compacted_base_precompressed;
        let layer_precompressed = auto_compacted.layer_precompressed;

        let inherited_working_set = parent_working_set.and_then(|mut ws| {
            if auto_compacted.memory.digest != parent_memory_digest {
                ws.memory = None;
            }
            (!ws.is_empty()).then_some(ws)
        });
        let manifest = CheckpointManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            sandbox_id: sandbox_id.to_owned(),
            checkpoint_id: checkpoint_id.to_owned(),
            base_layer: base,
            writable_layer: imported_writable.writable_layer,
            writable_delta: imported_writable.writable_delta,
            vm_state: vm_state.blob.clone(),
            memory: auto_compacted.memory,
            memory_chunk_index: auto_compacted.memory_chunk_index,
            memory_layers: auto_compacted.memory_layers,
            working_set: inherited_working_set,
            runtime_compat: inherited_compat,
            created_at_unix_ms: unix_now_ms(),
        };

        if publish_remote && let Some(remote) = self.writable_remote() {
            let mut blobs = Vec::new();
            let base_object = self.object_path(&manifest.base_layer.digest);
            if base_object.is_file() || manifest.writable_delta.is_none() {
                blobs.push(BlobUpload {
                    digest: manifest.base_layer.digest.clone(),
                    source: base_object,
                    bytes: manifest.base_layer.bytes,
                    precompressed_source: None,
                    precompression_attempted: false,
                    raw_transport: false,
                });
            }
            if manifest.writable_layer.digest != manifest.base_layer.digest {
                blobs.push(BlobUpload {
                    digest: manifest.writable_layer.digest.clone(),
                    source: self.object_path(&manifest.writable_layer.digest),
                    bytes: manifest.writable_layer.bytes,
                    precompressed_source: None,
                    precompression_attempted: false,
                    raw_transport: false,
                });
            }
            if let Some(packed) = manifest
                .writable_delta
                .as_ref()
                .and_then(|delta| delta.packed_blob.as_ref())
            {
                blobs.push(BlobUpload {
                    digest: packed.digest.clone(),
                    source: self.object_path(&packed.digest),
                    bytes: packed.bytes,
                    precompressed_source: imported_writable.packed_precompressed_source.clone(),
                    precompression_attempted: imported_writable.packed_precompression_attempted,
                    raw_transport: false,
                });
            }
            if let Some(chunk_index) = &manifest.memory_chunk_index {
                if !self.object_path(&chunk_index.chunked_blob.digest).is_file() {
                    let _ = self.verify_or_fetch_unlocked(&chunk_index.chunked_blob.digest)?;
                }
                blobs.push(BlobUpload {
                    digest: chunk_index.chunked_blob.digest.clone(),
                    source: self.object_path(&chunk_index.chunked_blob.digest),
                    bytes: chunk_index.chunked_blob.bytes,
                    precompressed_source: None,
                    precompression_attempted: false,
                    raw_transport: true,
                });
                if let Some(packed) = chunk_index
                    .working_set
                    .as_ref()
                    .and_then(|ws| ws.packed_blob.as_ref())
                {
                    let ws_path = self.object_path(&packed.blob.digest);
                    if ws_path.is_file() {
                        blobs.push(BlobUpload {
                            digest: packed.blob.digest.clone(),
                            source: ws_path,
                            bytes: packed.blob.bytes,
                            precompressed_source: None,
                            precompression_attempted: false,
                            raw_transport: true,
                        });
                    }
                }
            } else {
                let (mem_precompressed_source, mem_precompression_attempted) =
                    compacted_memory_precompressed
                        .as_ref()
                        .map_or((None, false), |(src, attempted)| (src.clone(), *attempted));
                blobs.push(BlobUpload {
                    digest: manifest.memory.digest.clone(),
                    source: self.object_path(&manifest.memory.digest),
                    bytes: manifest.memory.bytes,
                    precompressed_source: mem_precompressed_source,
                    precompression_attempted: mem_precompression_attempted,
                    raw_transport: false,
                });
            }
            blobs.push(BlobUpload {
                digest: manifest.vm_state.digest.clone(),
                source: self.object_path(&manifest.vm_state.digest),
                bytes: manifest.vm_state.bytes,
                precompressed_source: vm_state.precompressed_source.clone(),
                precompression_attempted: vm_state.precompression_attempted,
                raw_transport: false,
            });
            for layer in &manifest.memory_layers {
                if let Some(packed) = &layer.packed_blob {
                    let (precompressed_source, precompression_attempted) = layer_precompressed
                        .get(&packed.digest)
                        .map_or((None, false), |(src, attempted)| (src.clone(), *attempted));
                    blobs.push(BlobUpload {
                        digest: packed.digest.clone(),
                        source: self.object_path(&packed.digest),
                        bytes: packed.bytes,
                        precompressed_source,
                        precompression_attempted,
                        raw_transport: false,
                    });
                } else {
                    for chunk in &layer.chunks {
                        blobs.push(BlobUpload {
                            digest: chunk.blob.digest.clone(),
                            source: self.object_path(&chunk.blob.digest),
                            bytes: chunk.blob.bytes,
                            precompressed_source: None,
                            precompression_attempted: false,
                            raw_transport: false,
                        });
                    }
                }
            }
            let remote_started_at = Instant::now();
            let result = remote.publish_checkpoint(&manifest, &blobs);
            drop(temp_cleanup);
            result?;
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "remote_publish",
                remote_started_at.elapsed(),
            );
            if self.chunked_lazy_rootfs && self.object_path(&manifest.base_layer.digest).is_file() {
                let _ = self.build_and_publish_rootfs_chunk_index(&manifest.base_layer.digest);
            }
            self.clear_local_only_manifest(sandbox_id, checkpoint_id);
            self.enforce_cache_capacity(
                CacheTier::Hot,
                self.config.hot_cache_capacity_bytes,
                true,
                &[],
            )?;
        } else {
            drop(temp_cleanup);
            self.record_local_only_manifest(
                sandbox_id,
                checkpoint_id,
                &manifest_digests(&manifest),
            )?;
        }
        let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
        let manifest_started_at = Instant::now();
        write_atomic(&self.manifest_path(sandbox_id, checkpoint_id), &encoded)?;
        emit_checkpoint_timing(
            sandbox_id,
            checkpoint_id,
            "manifest_commit",
            manifest_started_at.elapsed(),
        );
        Ok(manifest)
    }

    /// Flattens a checkpoint's incremental memory layers into a fresh base
    /// memory CAS blob and atomically updates the checkpoint manifest.
    ///
    /// Returns the manifest unchanged when `memory_layers` is already empty.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest or any referenced memory blob is
    /// missing or corrupted, or when compaction or remote publication fails.
    #[allow(clippy::too_many_lines)]
    pub fn compact_checkpoint(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<CheckpointManifest, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let manifest = self.load_checkpoint(sandbox_id, checkpoint_id)?;
        if manifest.memory_layers.is_empty() {
            return Ok(manifest);
        }

        let mut memory_digests = Vec::new();
        if !self.object_path(&manifest.memory.digest).is_file() {
            if let Some(chunk_index) = &manifest.memory_chunk_index {
                memory_digests.push(chunk_index.chunked_blob.digest.clone());
            } else {
                memory_digests.push(manifest.memory.digest.clone());
            }
        }
        for layer in &manifest.memory_layers {
            if let Some(packed) = &layer.packed_blob {
                memory_digests.push(packed.digest.clone());
            } else {
                for chunk in &layer.chunks {
                    memory_digests.push(chunk.blob.digest.clone());
                }
            }
        }
        self.prefetch_missing_remote_blobs(&memory_digests)?;
        let _ = self.ensure_manifest_memory_local_unlocked(&manifest)?;

        let mut temp_cleanup = TempFileCleanup::default();
        let compact_started_at = Instant::now();
        let view = self.open_memory_snapshot_view(&manifest)?;
        let compacted = self.compact_memory_view_to_cas_unlocked(&view)?;
        temp_cleanup.track(compacted.precompressed_source.clone());
        emit_checkpoint_timing(
            sandbox_id,
            checkpoint_id,
            "memory_compact",
            compact_started_at.elapsed(),
        );
        let new_chunk_index = if self.chunked_lazy_memory {
            let chunk_started_at = Instant::now();
            let index = self.build_memory_chunk_index_unlocked(
                &self.object_path(&compacted.blob.digest),
                compacted.blob.bytes,
            )?;
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "memory_chunk_index",
                chunk_started_at.elapsed(),
            );
            Some(index)
        } else {
            None
        };

        let mut updated_working_set = manifest.working_set.clone();
        if let Some(ws) = updated_working_set.as_mut() {
            ws.memory = None;
            if ws.is_empty() {
                updated_working_set = None;
            }
        }
        let updated_manifest = CheckpointManifest {
            memory: compacted.blob.clone(),
            memory_chunk_index: new_chunk_index,
            memory_layers: Vec::new(),
            working_set: updated_working_set,
            ..manifest
        };
        if let Some(remote) = self.writable_remote() {
            let blobs = if let Some(chunk_index) = &updated_manifest.memory_chunk_index {
                [BlobUpload {
                    digest: chunk_index.chunked_blob.digest.clone(),
                    source: self.object_path(&chunk_index.chunked_blob.digest),
                    bytes: chunk_index.chunked_blob.bytes,
                    precompressed_source: None,
                    precompression_attempted: false,
                    raw_transport: true,
                }]
            } else {
                [BlobUpload {
                    digest: compacted.blob.digest.clone(),
                    source: self.object_path(&compacted.blob.digest),
                    bytes: compacted.blob.bytes,
                    precompressed_source: compacted.precompressed_source.clone(),
                    precompression_attempted: compacted.precompression_attempted,
                    raw_transport: false,
                }]
            };
            let remote_started_at = Instant::now();
            let result = remote.publish_checkpoint(&updated_manifest, &blobs);
            drop(temp_cleanup);
            result?;
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "remote_publish",
                remote_started_at.elapsed(),
            );
            if self.chunked_lazy_rootfs
                && self
                    .object_path(&updated_manifest.base_layer.digest)
                    .is_file()
            {
                let _ =
                    self.build_and_publish_rootfs_chunk_index(&updated_manifest.base_layer.digest);
            }
            self.enforce_cache_capacity(
                CacheTier::Hot,
                self.config.hot_cache_capacity_bytes,
                true,
                &[],
            )?;
        } else {
            drop(temp_cleanup);
        }
        let encoded = serde_json::to_vec_pretty(&updated_manifest).map_err(StorageError::Json)?;
        let manifest_started_at = Instant::now();
        write_atomic(&self.manifest_path(sandbox_id, checkpoint_id), &encoded)?;
        emit_checkpoint_timing(
            sandbox_id,
            checkpoint_id,
            "manifest_commit",
            manifest_started_at.elapsed(),
        );
        Ok(updated_manifest)
    }

    /// Marks all current incremental `memory_layers` on a checkpoint as
    /// `shared = true` (metadata-only manifest update, zero blob copies).
    ///
    /// Use this on a milestone snapshot so subsequent pauses on the *same*
    /// sandbox (as well as future forks) preserve the snapshot's ancestor
    /// prefix instead of absorbing it into later private delta layers (ADR-019).
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest cannot be loaded, published remotely,
    /// or written locally.
    pub fn pin_checkpoint_memory_layers(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<CheckpointManifest, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let mut manifest = self.load_checkpoint(sandbox_id, checkpoint_id)?;
        if manifest.memory_layers.iter().all(|layer| layer.shared) {
            return Ok(manifest);
        }
        for layer in &mut manifest.memory_layers {
            layer.shared = true;
        }
        if let Some(remote) = self.writable_remote() {
            remote.publish_checkpoint(&manifest, &[])?;
        }
        let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
        write_atomic(&self.manifest_path(sandbox_id, checkpoint_id), &encoded)?;
        Ok(manifest)
    }

    /// Compacts a contiguous slice `range` of `manifest.memory_layers` into a
    /// single packed delta layer while keeping `manifest.memory`,
    /// `manifest.memory_chunk_index`, and all layers outside `range` intact.
    ///
    /// When `mark_shared` is `true` (or any input layer in `range` was already
    /// `shared`), the resulting compacted layer is marked `shared = true` so
    /// subsequent pauses and sibling forks reuse it as a single compact CAS
    /// segment (ADR-019).
    ///
    /// # Errors
    ///
    /// Returns an error when `range` is out of bounds, any blob referenced by
    /// `range` is missing or corrupted, or compaction / publication fails.
    #[allow(clippy::too_many_lines)]
    pub fn compact_memory_layer_range(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        range: std::ops::Range<usize>,
        mark_shared: bool,
    ) -> Result<CheckpointManifest, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let mut manifest = self.load_checkpoint(sandbox_id, checkpoint_id)?;
        if range.start > range.end || range.end > manifest.memory_layers.len() {
            return Err(StorageError::Backend(format!(
                "memory layer compaction range {}..{} out of bounds for {} layers",
                range.start,
                range.end,
                manifest.memory_layers.len()
            )));
        }
        if range.is_empty() {
            return Ok(manifest);
        }
        if range.len() == 1 {
            if !mark_shared || manifest.memory_layers[range.start].shared {
                return Ok(manifest);
            }
            manifest.memory_layers[range.start].shared = true;
            if let Some(remote) = self.writable_remote() {
                remote.publish_checkpoint(&manifest, &[])?;
            }
            let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
            write_atomic(&self.manifest_path(sandbox_id, checkpoint_id), &encoded)?;
            return Ok(manifest);
        }

        let mut range_digests = Vec::new();
        for layer in &manifest.memory_layers[range.clone()] {
            if let Some(packed) = &layer.packed_blob {
                range_digests.push(packed.digest.clone());
            } else {
                for chunk in &layer.chunks {
                    range_digests.push(chunk.blob.digest.clone());
                }
            }
        }
        self.prefetch_missing_remote_blobs(&range_digests)?;

        let mut temp_cleanup = TempFileCleanup::default();
        let compact_started_at = Instant::now();
        let any_shared = manifest.memory_layers[range.clone()]
            .iter()
            .any(|layer| layer.shared);
        let mut compacted = self.compact_memory_layers_to_delta_unlocked(
            &manifest.memory_layers[range.clone()],
            manifest.memory.bytes,
        )?;
        temp_cleanup.track(compacted.packed_precompressed_source.clone());
        compacted.layer.shared = mark_shared || any_shared;
        emit_checkpoint_timing(
            sandbox_id,
            checkpoint_id,
            "memory_compact",
            compact_started_at.elapsed(),
        );

        let upload_layer = if compacted.layer.chunks.is_empty() {
            manifest.memory_layers.splice(range, std::iter::empty());
            None
        } else {
            let packed_blob = compacted.layer.packed_blob.clone();
            manifest
                .memory_layers
                .splice(range, std::iter::once(compacted.layer));
            packed_blob
        };

        if let Some(remote) = self.writable_remote() {
            let mut blobs = Vec::new();
            if let Some(packed) = upload_layer {
                blobs.push(BlobUpload {
                    digest: packed.digest.clone(),
                    source: self.object_path(&packed.digest),
                    bytes: packed.bytes,
                    precompressed_source: compacted.packed_precompressed_source.clone(),
                    precompression_attempted: compacted.packed_precompression_attempted,
                    raw_transport: false,
                });
            }
            let remote_started_at = Instant::now();
            let result = remote.publish_checkpoint(&manifest, &blobs);
            drop(temp_cleanup);
            result?;
            emit_checkpoint_timing(
                sandbox_id,
                checkpoint_id,
                "remote_publish",
                remote_started_at.elapsed(),
            );
            self.enforce_cache_capacity(
                CacheTier::Hot,
                self.config.hot_cache_capacity_bytes,
                true,
                &[],
            )?;
        } else {
            drop(temp_cleanup);
        }
        let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
        let manifest_started_at = Instant::now();
        write_atomic(&self.manifest_path(sandbox_id, checkpoint_id), &encoded)?;
        emit_checkpoint_timing(
            sandbox_id,
            checkpoint_id,
            "manifest_commit",
            manifest_started_at.elapsed(),
        );
        Ok(manifest)
    }

    /// Loads a committed checkpoint manifest.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest is missing or malformed.
    pub fn load_checkpoint(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<CheckpointManifest, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let path = self.manifest_path(sandbox_id, checkpoint_id);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let Some(remote) = &self.remote else {
                    return Err(StorageError::ManifestNotFound {
                        sandbox_id: sandbox_id.to_owned(),
                        checkpoint_id: checkpoint_id.to_owned(),
                    });
                };
                let manifest = remote.fetch_manifest(sandbox_id, checkpoint_id)?;
                validate_manifest(&manifest, sandbox_id, checkpoint_id, &path)?;
                let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
                write_atomic(&path, &encoded)?;
                encoded
            }
            Err(error) => return Err(StorageError::Io(error)),
        };
        let manifest: CheckpointManifest =
            serde_json::from_slice(&bytes).map_err(StorageError::Json)?;
        validate_manifest(&manifest, sandbox_id, checkpoint_id, &path)?;
        Ok(manifest)
    }

    /// Atomically stamps [`RuntimeCompatFingerprint`] (including virtualization
    /// tier and baked VM shape `(vcpu_count, memory_mib, tap_enabled)`) onto an
    /// already-committed checkpoint manifest, updating both local CAS and any
    /// configured remote object-store manifest.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if the manifest does not exist or cannot be written.
    pub fn stamp_checkpoint_compat(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        compat: RuntimeCompatFingerprint,
    ) -> Result<CheckpointManifest, StorageError> {
        let mut manifest = self.load_checkpoint(sandbox_id, checkpoint_id)?;
        manifest.runtime_compat = Some(compat);
        let path = self.manifest_path(sandbox_id, checkpoint_id);
        let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
        write_atomic(&path, &encoded)?;
        if let Some(remote) = self.writable_remote() {
            remote.publish_manifest(&manifest)?;
        }
        Ok(manifest)
    }

    /// Atomically persists a [`CheckpointManifest`] referencing pre-packed CAS
    /// blobs (for example, L2 gVisor `--nvproxy` + `cuda-checkpoint` archives
    /// committed via `AsyncCasWriteback`) with its [`RuntimeCompatFingerprint`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if identifiers are invalid or persisting/publishing
    /// the manifest fails.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_prepacked_checkpoint_manifest(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        base_layer: BlobRef,
        writable_layer: BlobRef,
        vm_state: BlobRef,
        memory: BlobRef,
        runtime_compat: Option<RuntimeCompatFingerprint>,
        publish_remote: bool,
    ) -> Result<CheckpointManifest, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let manifest = CheckpointManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            sandbox_id: sandbox_id.to_owned(),
            checkpoint_id: checkpoint_id.to_owned(),
            base_layer,
            writable_layer,
            writable_delta: None,
            vm_state,
            memory,
            memory_chunk_index: None,
            memory_layers: Vec::new(),
            working_set: None,
            runtime_compat: runtime_compat.or_else(|| self.default_runtime_compat.clone()),
            created_at_unix_ms: unix_now_ms(),
        };
        let path = self.manifest_path(sandbox_id, checkpoint_id);
        let encoded = serde_json::to_vec_pretty(&manifest).map_err(StorageError::Json)?;
        write_atomic(&path, &encoded)?;
        if publish_remote {
            if let Some(remote) = self.writable_remote() {
                remote.publish_manifest(&manifest)?;
            }
            self.clear_local_only_manifest(sandbox_id, checkpoint_id);
        } else {
            self.record_local_only_manifest(
                sandbox_id,
                checkpoint_id,
                &manifest_digests(&manifest),
            )?;
        }
        Ok(manifest)
    }

    /// Resolves a checkpoint and materializes its writable rootfs.
    ///
    /// # Errors
    ///
    /// Returns an error when a referenced blob is missing or corrupted.
    pub fn restore_checkpoint(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<RestoredCheckpoint, StorageError> {
        self.restore_checkpoint_as(sandbox_id, sandbox_id, checkpoint_id)
    }

    /// Prepares a checkpoint without materializing guest memory.
    ///
    /// The returned value owns a durable pin for `target_owner`. A caller
    /// integrating a lazy memory backend can acquire its shared backend from
    /// the manifest and then keep the preparation alive for the sandbox
    /// lifetime. If acquisition fails, call [`Self::abort_prepared_checkpoint`]
    /// to release the pin. Otherwise call
    /// [`Self::finish_prepared_checkpoint`] for the portable file-backed path.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest or one of its immutable objects is
    /// missing or corrupted, or when the writable layer cannot be created.
    pub fn prepare_checkpoint_as(
        &self,
        target_owner: &str,
        source_sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<PreparedCheckpoint, StorageError> {
        self.prepare_checkpoint_as_internal(
            target_owner,
            source_sandbox_id,
            checkpoint_id,
            false,
            false,
        )
    }

    /// Prepares a checkpoint for cross-node lazy UFFD restore without
    /// prefetching or verifying the full base memory image up front when
    /// `manifest.memory_chunk_index` is present and the remote backend
    /// supports HTTP Range-GET.
    ///
    /// Small metadata blobs (`vm_state`, `base_layer`/`writable_delta` or
    /// `writable_layer`, and incremental `memory_layers`) are still prefetched
    /// and verified, `writable_rootfs` is materialized via `CoW` clone without
    /// fsync, and all referenced digests (including `chunked_blob`) are pinned
    /// for `target_owner`.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest or any required eager blob is
    /// missing or corrupted, or when the writable layer cannot be created.
    pub fn prepare_checkpoint_for_lazy_uffd(
        &self,
        target_owner: &str,
        source_sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<PreparedCheckpoint, StorageError> {
        self.prepare_checkpoint_as_internal(
            target_owner,
            source_sandbox_id,
            checkpoint_id,
            true,
            false,
        )
    }

    /// Prepares a checkpoint for cold-node lazy restore with independent
    /// opt-in for lazy chunked memory (`allow_lazy_memory`) and lazy chunked
    /// rootfs (`allow_lazy_rootfs`, e.g. Linux `ublk` `CoW`).
    ///
    /// When `allow_lazy_rootfs` is `true`, the base rootfs is not yet locally
    /// cached, and a remote [`RootfsChunkIndex`] exists, downloading the
    /// multi-GiB base rootfs blob is skipped completely and
    /// [`PreparedCheckpoint::lazy_rootfs`] is populated instead.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] when manifest loading, validation, or required
    /// eager blob fetches fail.
    pub fn prepare_checkpoint_for_lazy_restore(
        &self,
        target_owner: &str,
        source_sandbox_id: &str,
        checkpoint_id: &str,
        allow_lazy_memory: bool,
        allow_lazy_rootfs: bool,
    ) -> Result<PreparedCheckpoint, StorageError> {
        self.prepare_checkpoint_as_internal(
            target_owner,
            source_sandbox_id,
            checkpoint_id,
            allow_lazy_memory,
            allow_lazy_rootfs,
        )
    }

    /// Completes a prepared checkpoint using a local file-backed memory image.
    ///
    /// # Errors
    ///
    /// Returns an error when memory cannot be materialized. The preparation's
    /// pin is released before returning that error.
    pub fn finish_prepared_checkpoint(
        &self,
        prepared: PreparedCheckpoint,
    ) -> Result<RestoredCheckpoint, StorageError> {
        self.finish_prepared_checkpoint_unlocked(prepared)
    }

    /// Completes a prepared checkpoint into a caller-owned memory path.
    ///
    /// This is used by runtimes that need Firecracker to map a private memory
    /// file while preserving the single-verification guarantee established by
    /// [`Self::prepare_checkpoint_as`]. The destination is written atomically
    /// and the preparation pin is released if materialization fails.
    ///
    /// # Errors
    ///
    /// Returns an error when memory cannot be materialized or the pin index
    /// cannot be updated after a failure.
    pub fn finish_prepared_checkpoint_to(
        &self,
        prepared: PreparedCheckpoint,
        destination: &Path,
    ) -> Result<RestoredCheckpoint, StorageError> {
        self.finish_prepared_checkpoint_to_unlocked(prepared, destination)
    }

    /// Completes a prepared checkpoint into an ephemeral caller-owned memory
    /// path without calling `sync_all`.
    ///
    /// When the checkpoint has no incremental memory layers, the base memory
    /// blob is reflinked or copied to `destination` without fsync. When
    /// incremental layers are present, the base memory is reflinked or copied
    /// and only the coalesced last-writer-wins dirty extents are written once.
    /// The preparation pin is released if materialization fails.
    ///
    /// # Errors
    ///
    /// Returns an error when memory cannot be materialized.
    pub fn finish_prepared_checkpoint_ephemeral_to(
        &self,
        prepared: PreparedCheckpoint,
        destination: &Path,
    ) -> Result<RestoredCheckpoint, StorageError> {
        self.finish_prepared_checkpoint_ephemeral_to_unlocked(prepared, destination)
    }

    /// Resolves a full (non-layered) prepared checkpoint's verified local CAS
    /// memory file directly with zero bytes copied and zero fsyncs.
    ///
    /// Safe for runtimes such as Firecracker that open the memory backend
    /// read-only (`O_RDONLY` + `MAP_PRIVATE`). The preparation pin protects
    /// the returned CAS object from eviction and GC for the sandbox lifetime.
    ///
    /// # Errors
    ///
    /// Returns an error (and releases the preparation pin) when the checkpoint
    /// has incremental `memory_layers` or when the local CAS blob cannot be
    /// resolved.
    pub fn resolve_prepared_full_memory_readonly(
        &self,
        prepared: PreparedCheckpoint,
    ) -> Result<RestoredCheckpoint, StorageError> {
        if !prepared.manifest.memory_layers.is_empty() {
            let _ = self.unpin_owner_unlocked(&prepared.target_owner);
            return Err(StorageError::Backend(
                "cannot resolve layered incremental checkpoint as read-only full memory".into(),
            ));
        }
        let memory_path = (|| {
            let object = self.object_path(&prepared.manifest.memory.digest);
            if object.is_file() {
                Ok(object)
            } else {
                let _ = self.ensure_manifest_memory_local_unlocked(&prepared.manifest)?;
                let object = self.object_path(&prepared.manifest.memory.digest);
                if object.is_file() {
                    Ok(object)
                } else {
                    self.resolve_unlocked(&prepared.manifest.memory.digest)
                }
            }
        })();
        let memory_path = match memory_path {
            Ok(path) => path,
            Err(error) => {
                let _ = self.unpin_owner_unlocked(&prepared.target_owner);
                return Err(error);
            }
        };
        Ok(RestoredCheckpoint {
            snapshot_path: prepared.snapshot_path,
            memory_path,
            writable_rootfs: prepared.writable_rootfs,
            manifest: prepared.manifest,
        })
    }

    /// Returns `true` if the immutable CAS object for `digest` is already
    /// present on the local node filesystem.
    #[must_use]
    pub fn has_local_blob(&self, digest: &Digest) -> bool {
        self.object_path(digest).is_file()
    }

    /// Removes one cached shared lazy-memory entry from the node-level registry.
    ///
    /// Active [`MemorySnapshotView`] holders keep their `Arc` valid until drop,
    /// while subsequent restores create a fresh lazy cache instance.
    pub fn invalidate_lazy_memory_cache(&self, chunked_blob_digest: &Digest) {
        if let Some(removed) = self.lazy_memory_cache.pin().remove(chunked_blob_digest) {
            removed.cancel_background_prefetch();
        }
    }

    /// Returns the number of chunked base-memory blobs currently resident in
    /// the node-level shared lazy-memory cache.
    #[must_use]
    pub fn lazy_memory_cache_len(&self) -> usize {
        self.lazy_memory_cache.pin().len()
    }

    fn effective_memory_prefetch_budget(&self, working_set: Option<&WorkingSetProfile>) -> u64 {
        match self.remote_eager_prefetch_mib {
            Some(0) => 0,
            Some(mib) => (mib as u64).saturating_mul(1024 * 1024),
            None => match working_set.filter(|ws| !ws.is_empty()) {
                Some(ws) => {
                    let estimated_bytes = ws.packed_blob.as_ref().map_or_else(
                        || {
                            u64::try_from(ws.hot_chunk_indices.len())
                                .unwrap_or(u64::MAX)
                                .saturating_mul(u64::from(ws.chunk_bytes))
                        },
                        |packed| packed.blob.bytes,
                    );
                    estimated_bytes.clamp(1, DEFAULT_WORKING_SET_MAX_BYTES)
                }
                None => 0,
            },
        }
    }

    fn open_or_create_lazy_chunked(
        &self,
        logical_bytes: u64,
        chunk_index: &MemoryChunkIndex,
        remote: &Arc<dyn ArtifactBackend>,
        working_set: Option<&WorkingSetProfile>,
    ) -> Result<Arc<LazyChunkedMemory>, StorageError> {
        let active_ws = working_set
            .filter(|ws| !ws.is_empty())
            .or_else(|| chunk_index.working_set.as_ref().filter(|ws| !ws.is_empty()));
        let eager_budget = self.effective_memory_prefetch_budget(active_ws);
        self.open_or_create_lazy_chunked_with_tuning(
            logical_bytes,
            chunk_index,
            remote,
            self.remote_prefetch_chunks,
            eager_budget,
            active_ws,
        )
    }

    fn open_or_create_lazy_chunked_with_tuning(
        &self,
        logical_bytes: u64,
        chunk_index: &MemoryChunkIndex,
        remote: &Arc<dyn ArtifactBackend>,
        prefetch_chunks: usize,
        eager_prefetch_bytes: u64,
        working_set: Option<&WorkingSetProfile>,
    ) -> Result<Arc<LazyChunkedMemory>, StorageError> {
        let active_ws = working_set
            .filter(|ws| !ws.is_empty())
            .or_else(|| chunk_index.working_set.as_ref().filter(|ws| !ws.is_empty()));
        let trigger_prefetch = |mem: &Arc<LazyChunkedMemory>| {
            if eager_prefetch_bytes == 0 {
                return;
            }
            if let Some(ws) = active_ws {
                mem.spawn_working_set_prefetch(ws, eager_prefetch_bytes);
            } else {
                mem.spawn_eager_prefetch(eager_prefetch_bytes);
            }
        };

        let key = &chunk_index.chunked_blob.digest;
        let guard = self.lazy_memory_cache.pin();
        if let Some(existing) = guard.get(key)
            && existing.matches(logical_bytes, chunk_index)
        {
            self.record_lazy_cache_access(key);
            if let Some(ws) = active_ws
                && eager_prefetch_bytes > 0
            {
                existing.spawn_working_set_prefetch(ws, eager_prefetch_bytes);
            }
            return Ok(Arc::clone(existing));
        }

        self.ensure_layout()?;
        let candidate = Arc::new(LazyChunkedMemory::new(
            &self.root.join("cache/lazy"),
            logical_bytes,
            chunk_index,
            Arc::clone(remote),
            prefetch_chunks,
        )?);
        let selected = match guard.try_insert(key.clone(), Arc::clone(&candidate)) {
            Ok(_) => {
                self.record_lazy_cache_access(key);
                trigger_prefetch(&candidate);
                candidate
            }
            Err(err) => {
                if err.current.matches(logical_bytes, chunk_index) {
                    self.record_lazy_cache_access(key);
                    if let Some(ws) = active_ws
                        && eager_prefetch_bytes > 0
                    {
                        err.current
                            .spawn_working_set_prefetch(ws, eager_prefetch_bytes);
                    }
                    Arc::clone(err.current)
                } else {
                    if let Some(prev) = guard.insert(key.clone(), Arc::clone(&candidate)) {
                        prev.cancel_background_prefetch();
                    }
                    trigger_prefetch(&candidate);
                    self.record_lazy_cache_access(key);
                    candidate
                }
            }
        };
        Ok(selected)
    }

    fn open_base_memory_source(
        &self,
        manifest: &CheckpointManifest,
    ) -> Result<BaseMemorySource, StorageError> {
        let base_object = self.object_path(&manifest.memory.digest);
        if base_object.is_file() {
            // Verify against the immutable CAS object directly instead of calling
            // `resolve_unlocked`/`promote_hot`: large guest memory images (e.g. >=1 GiB)
            // exceed the hot-cache budget and would otherwise evict small blobs from
            // `cache/hot` right between `prepare_checkpoint_as` and Firecracker load.
            match self.verify_or_fetch_unlocked(&manifest.memory.digest) {
                Ok(verified_base) => {
                    if verified_base.bytes != manifest.memory.bytes {
                        return Err(StorageError::Backend(format!(
                            "verified base memory size {} does not match manifest size {}",
                            verified_base.bytes, manifest.memory.bytes
                        )));
                    }
                    return Ok(BaseMemorySource::Local(SnapshotFile::open(&base_object)?));
                }
                Err(error) => {
                    if let (Some(chunk_index), Some(remote)) =
                        (&manifest.memory_chunk_index, &self.remote)
                        && remote.supports_range_fetch()
                    {
                        self.invalidate_verified(&manifest.memory.digest);
                        let _ = fs::remove_file(&base_object);
                        let _ = fs::remove_file(
                            self.cache_path(CacheTier::Hot, &manifest.memory.digest),
                        );
                        let _ = fs::remove_file(
                            self.cache_path(CacheTier::Warm, &manifest.memory.digest),
                        );
                        validate_memory_chunk_index(chunk_index, manifest.memory.bytes)?;
                        let lazy = self.open_or_create_lazy_chunked(
                            manifest.memory.bytes,
                            chunk_index,
                            remote,
                            manifest.effective_memory_working_set(),
                        )?;
                        return Ok(BaseMemorySource::LazyRemote(lazy));
                    }
                    return Err(error);
                }
            }
        }
        if let (Some(chunk_index), Some(remote)) = (&manifest.memory_chunk_index, &self.remote)
            && remote.supports_range_fetch()
        {
            validate_memory_chunk_index(chunk_index, manifest.memory.bytes)?;
            let lazy = self.open_or_create_lazy_chunked(
                manifest.memory.bytes,
                chunk_index,
                remote,
                manifest.effective_memory_working_set(),
            )?;
            return Ok(BaseMemorySource::LazyRemote(lazy));
        }
        let _ = self.ensure_manifest_memory_local_unlocked(manifest)?;
        let (verified_base, base_path) =
            self.verify_and_resolve_unlocked(&manifest.memory.digest)?;
        if verified_base.bytes != manifest.memory.bytes {
            return Err(StorageError::Backend(format!(
                "verified base memory size {} does not match manifest size {}",
                verified_base.bytes, manifest.memory.bytes
            )));
        }
        Ok(BaseMemorySource::Local(SnapshotFile::open(&base_path)?))
    }

    /// Opens a lock-free, random-access [`MemorySnapshotView`] over a
    /// checkpoint's base memory and ordered sparse incremental memory layers.
    ///
    /// When the base memory blob is already present in local CAS it is
    /// verified and opened read-only directly. Otherwise, if
    /// `manifest.memory_chunk_index` is present and the remote backend
    /// supports HTTP Range-GET, base memory reads are served lazily on demand
    /// through a sparse local write-through cache with fail-closed SHA-256
    /// verification per chunk. Overlapping dirty extents across layers are
    /// coalesced using last-writer-wins semantics.
    ///
    /// # Errors
    ///
    /// Returns an error when any referenced blob is missing or corrupted, or
    /// when any layer extent, chunk index, or packed slice is invalid or out
    /// of bounds.
    pub fn open_memory_snapshot_view(
        &self,
        manifest: &CheckpointManifest,
    ) -> Result<MemorySnapshotView, StorageError> {
        let base_source = self.open_base_memory_source(manifest)?;
        let (layer_files, extents) =
            self.coalesce_memory_layers_unlocked(&manifest.memory_layers, manifest.memory.bytes)?;
        Ok(MemorySnapshotView {
            logical_bytes: manifest.memory.bytes,
            layer_count: manifest.memory_layers.len(),
            base_source,
            layer_files: layer_files.into(),
            extents: extents.into(),
            working_set: manifest.effective_memory_working_set().cloned(),
        })
    }

    fn coalesce_memory_layers_unlocked(
        &self,
        layers: &[MemoryLayerRef],
        logical_bytes: u64,
    ) -> Result<(Vec<SnapshotFile>, Vec<MemoryExtent>), StorageError> {
        let mut layer_files: Vec<SnapshotFile> = Vec::new();
        let mut digest_to_file: BTreeMap<Digest, (usize, u64)> = BTreeMap::new();
        let mut extent_map: BTreeMap<u64, MemoryExtent> = BTreeMap::new();

        for layer in layers {
            validate_memory_layer(layer, logical_bytes)?;
            if let Some(packed) = &layer.packed_blob {
                let (file_idx, verified_bytes) = self.open_verified_layer_file(
                    &packed.digest,
                    &mut digest_to_file,
                    &mut layer_files,
                )?;
                if verified_bytes != packed.bytes {
                    return Err(StorageError::Backend(format!(
                        "verified packed layer size {verified_bytes} does not match manifest size {}",
                        packed.bytes
                    )));
                }
                for chunk in &layer.chunks {
                    let logical_end = chunk.offset_bytes + chunk.blob.bytes;
                    insert_coalesced_extent(
                        &mut extent_map,
                        MemoryExtent {
                            logical_start: chunk.offset_bytes,
                            logical_end,
                            file_idx,
                            file_offset: chunk.blob_offset_bytes,
                        },
                    );
                }
            } else {
                for chunk in &layer.chunks {
                    let (file_idx, verified_bytes) = self.open_verified_layer_file(
                        &chunk.blob.digest,
                        &mut digest_to_file,
                        &mut layer_files,
                    )?;
                    if verified_bytes != chunk.blob.bytes {
                        return Err(StorageError::Backend(format!(
                            "verified memory chunk size {verified_bytes} does not match manifest size {}",
                            chunk.blob.bytes
                        )));
                    }
                    let logical_end = chunk.offset_bytes + chunk.blob.bytes;
                    insert_coalesced_extent(
                        &mut extent_map,
                        MemoryExtent {
                            logical_start: chunk.offset_bytes,
                            logical_end,
                            file_idx,
                            file_offset: 0,
                        },
                    );
                }
            }
        }

        let extents = finish_coalesced_extents(extent_map);
        Ok((layer_files, extents))
    }

    fn open_verified_layer_file(
        &self,
        digest: &Digest,
        digest_to_file: &mut BTreeMap<Digest, (usize, u64)>,
        layer_files: &mut Vec<SnapshotFile>,
    ) -> Result<(usize, u64), StorageError> {
        if let Some(&entry) = digest_to_file.get(digest) {
            return Ok(entry);
        }
        let (verified, path) = self.verify_and_resolve_unlocked(digest)?;
        let file = SnapshotFile::open(&path)?;
        let file_idx = layer_files.len();
        layer_files.push(file);
        digest_to_file.insert(digest.clone(), (file_idx, verified.bytes));
        Ok((file_idx, verified.bytes))
    }

    /// Aborts a prepared checkpoint and releases its durable pin.
    ///
    /// # Errors
    ///
    /// Returns an error when the pin index cannot be updated.
    pub fn abort_prepared_checkpoint(
        &self,
        prepared: &PreparedCheckpoint,
    ) -> Result<(), StorageError> {
        self.unpin_owner_unlocked(&prepared.target_owner)
    }

    /// Prepares ONLY the rootfs disk state of a checkpoint under `target_owner`
    /// (skipping `vm_state`, guest `memory`, and incremental `memory_layers`).
    ///
    /// When `allow_lazy_rootfs` is `true`, cold nodes backed by a seekable
    /// [`RootfsChunkIndex`] defer downloading the multi-GiB base rootfs and
    /// return [`PreparedDiskRestore::lazy_rootfs`] for instant `ublk` `CoW`
    /// mounting; non-reflink local filesystems (e.g. `ext4`) similarly return
    /// [`PreparedDiskRestore::local_cow_base`] for O(1) local `ublk` `CoW`.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest, rootfs blob, or disk delta is
    /// missing or fails integrity verification.
    #[allow(clippy::too_many_lines)]
    pub fn prepare_checkpoint_disk_only(
        &self,
        target_owner: &str,
        source_sandbox_id: &str,
        checkpoint_id: &str,
        allow_lazy_rootfs: bool,
    ) -> Result<PreparedDiskRestore, StorageError> {
        validate_component(target_owner)?;
        let manifest = self.load_checkpoint(source_sandbox_id, checkpoint_id)?;
        if let Some(delta) = &manifest.writable_delta {
            validate_disk_delta(delta, manifest.base_layer.bytes)?;
        }
        let rootfs_blob_ref = if manifest.writable_delta.is_some() {
            manifest.base_layer.clone()
        } else {
            manifest.writable_layer.clone()
        };
        let rootfs_is_local = self.object_path(&rootfs_blob_ref.digest).is_file();
        let lazy_rootfs = if allow_lazy_rootfs && !rootfs_is_local {
            self.open_lazy_rootfs_with_working_set(
                &rootfs_blob_ref.digest,
                manifest.effective_rootfs_working_set(),
            )?
            .filter(|lazy| lazy.logical_bytes() == rootfs_blob_ref.bytes)
        } else {
            None
        };
        let local_cow_base = if allow_lazy_rootfs
            && lazy_rootfs.is_none()
            && rootfs_is_local
            && rootfs_blob_ref.bytes >= LOCAL_UBLK_COW_MIN_BYTES
            && !self.writable_dir_supports_reflink()
        {
            Some((
                rootfs_blob_ref.clone(),
                self.object_path(&rootfs_blob_ref.digest),
            ))
        } else {
            None
        };
        let defer_rootfs = lazy_rootfs.is_some();
        let defer_writable_materialize = defer_rootfs || local_cow_base.is_some();

        let mut required = Vec::new();
        if !defer_rootfs {
            required.push(rootfs_blob_ref.digest.clone());
        }
        if let Some(delta) = &manifest.writable_delta
            && let Some(packed) = &delta.packed_blob
        {
            required.push(packed.digest.clone());
        }
        self.prefetch_missing_remote_blobs(&required)?;
        let mut verified_sizes = BTreeMap::new();
        for digest in &required {
            if !verified_sizes.contains_key(digest) {
                let verified = self.verify_or_fetch_unlocked(digest)?;
                verified_sizes.insert(digest.clone(), verified.bytes);
            }
        }
        if !defer_rootfs
            && verified_sizes.get(&rootfs_blob_ref.digest) != Some(&rootfs_blob_ref.bytes)
        {
            return Err(StorageError::Backend(format!(
                "verified rootfs size {:?} does not match manifest size {}",
                verified_sizes.get(&rootfs_blob_ref.digest),
                rootfs_blob_ref.bytes
            )));
        }
        if let Some(delta) = &manifest.writable_delta
            && let Some(packed) = &delta.packed_blob
            && verified_sizes.get(&packed.digest) != Some(&packed.bytes)
        {
            return Err(StorageError::Backend(format!(
                "verified disk delta packed blob size {:?} does not match manifest size {}",
                verified_sizes.get(&packed.digest),
                packed.bytes
            )));
        }

        let writable_rootfs = if defer_writable_materialize {
            PathBuf::new()
        } else {
            let writable_rootfs = self.writable_path(target_owner);
            if let Some(delta) = &manifest.writable_delta {
                self.materialize_writable_delta_unlocked(
                    &manifest.base_layer.digest,
                    delta,
                    &writable_rootfs,
                )?;
            } else {
                self.materialize_writable_verified_ephemeral_unlocked(
                    &manifest.writable_layer.digest,
                    &writable_rootfs,
                )?;
            }
            writable_rootfs
        };

        let mut pinned = required;
        pinned.push(rootfs_blob_ref.digest.clone());
        if let Some(lazy) = &lazy_rootfs {
            pinned.push(lazy.chunked_blob_digest().clone());
            if let Some(ws_digest) = lazy
                .working_set()
                .and_then(WorkingSetProfile::packed_blob_digest)
            {
                pinned.push(ws_digest.clone());
            }
        }
        if let Some(ws) = &manifest.working_set {
            ws.collect_digests(&mut pinned);
        }
        self.pin_verified_unlocked(target_owner, &pinned)?;
        Ok(PreparedDiskRestore {
            manifest,
            rootfs_base: rootfs_blob_ref,
            writable_rootfs,
            lazy_rootfs,
            local_cow_base,
            target_owner: target_owner.to_owned(),
        })
    }

    /// Aborts a prepared disk-only checkpoint restore and releases its durable
    /// pin.
    ///
    /// # Errors
    ///
    /// Returns an error when the pin index cannot be updated.
    pub fn abort_prepared_disk_restore(
        &self,
        prepared: &PreparedDiskRestore,
    ) -> Result<(), StorageError> {
        self.unpin_owner_unlocked(&prepared.target_owner)
    }

    /// Restores a checkpoint under a new sandbox owner, which is the storage
    /// primitive used by a future fork operation.
    ///
    /// # Errors
    ///
    /// Returns an error when the source manifest or one of its blobs is
    /// missing or corrupted.
    pub fn restore_checkpoint_as(
        &self,
        target_owner: &str,
        source_sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<RestoredCheckpoint, StorageError> {
        let prepared = self.prepare_checkpoint_as_internal(
            target_owner,
            source_sandbox_id,
            checkpoint_id,
            false,
            false,
        )?;
        self.finish_prepared_checkpoint_unlocked(prepared)
    }

    fn prefetch_missing_remote_blobs(&self, digests: &[Digest]) -> Result<(), StorageError> {
        let Some(remote) = &self.remote else {
            return Ok(());
        };
        let mut missing = Vec::new();
        let mut seen = BTreeSet::new();
        for digest in digests {
            if seen.insert(digest) && !self.object_path(digest).is_file() {
                missing.push(digest);
            }
        }
        if missing.len() <= 1 {
            return Ok(());
        }
        self.ensure_layout()?;
        let workers = missing.len().min(MAX_REMOTE_IO_WORKERS);
        let next_index = AtomicUsize::new(0);
        let results = std::thread::scope(|scope| {
            let handles = (0..workers)
                .map(|_| {
                    scope.spawn(|| -> Result<(), StorageError> {
                        loop {
                            let idx = next_index.fetch_add(1, Ordering::Relaxed);
                            let Some(&digest) = missing.get(idx) else {
                                break;
                            };
                            let object = self.object_path(digest);
                            if object.is_file() {
                                continue;
                            }
                            let temp = self.temp_path("remote-prefetch")?;
                            let res = remote.fetch_blob(digest, &temp).and_then(|fetched| {
                                Self::commit_object(&temp, &object)?;
                                self.promote_hot_without_eviction(digest)?;
                                self.record_verified(digest, &object, fetched.bytes);
                                Ok(())
                            });
                            if res.is_err() {
                                let _ = fs::remove_file(&temp);
                            }
                            res?;
                        }
                        Ok(())
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|handle| {
                    handle.join().unwrap_or_else(|_| {
                        Err(StorageError::Backend(
                            "checkpoint remote prefetch thread panicked".into(),
                        ))
                    })
                })
                .collect::<Vec<_>>()
        });
        for result in results {
            result?;
        }
        let protected: Vec<&Digest> = digests.iter().collect();
        self.enforce_cache_capacity(
            CacheTier::Hot,
            self.config.hot_cache_capacity_bytes,
            true,
            &protected,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_checkpoint_as_internal(
        &self,
        target_owner: &str,
        source_sandbox_id: &str,
        checkpoint_id: &str,
        allow_lazy_remote_memory: bool,
        allow_lazy_remote_rootfs: bool,
    ) -> Result<PreparedCheckpoint, StorageError> {
        validate_component(target_owner)?;
        let manifest = self.load_checkpoint(source_sandbox_id, checkpoint_id)?;
        if let Some(delta) = &manifest.writable_delta {
            validate_disk_delta(delta, manifest.base_layer.bytes)?;
        }
        if let Some(chunk_index) = &manifest.memory_chunk_index {
            validate_memory_chunk_index(chunk_index, manifest.memory.bytes)?;
        }
        for layer in &manifest.memory_layers {
            validate_memory_layer(layer, manifest.memory.bytes)?;
        }
        let base_memory_is_local = self.object_path(&manifest.memory.digest).is_file();
        let can_lazy_remote = manifest.memory_chunk_index.is_some()
            && self
                .remote
                .as_ref()
                .is_some_and(|remote| remote.supports_range_fetch());
        let defer_base_memory =
            allow_lazy_remote_memory && !base_memory_is_local && can_lazy_remote;
        let reconstruct_base_memory =
            !defer_base_memory && !base_memory_is_local && manifest.memory_chunk_index.is_some();

        // Check whether the rootfs base blob is absent locally and backed by a
        // remote seekable `RootfsChunkIndex` so cold nodes can mount `/dev/ublkb<id>`
        // in milliseconds without downloading the multi-GiB base rootfs.
        let rootfs_blob_ref = if manifest.writable_delta.is_some() {
            &manifest.base_layer
        } else {
            &manifest.writable_layer
        };
        let rootfs_is_local = self.object_path(&rootfs_blob_ref.digest).is_file();
        let lazy_rootfs = if allow_lazy_remote_rootfs && !rootfs_is_local {
            self.open_lazy_rootfs_with_working_set(
                &rootfs_blob_ref.digest,
                manifest.effective_rootfs_working_set(),
            )?
            .filter(|lazy| lazy.logical_bytes() == rootfs_blob_ref.bytes)
        } else {
            None
        };
        let local_cow_base = if allow_lazy_remote_rootfs
            && lazy_rootfs.is_none()
            && rootfs_is_local
            && rootfs_blob_ref.bytes >= LOCAL_UBLK_COW_MIN_BYTES
            && !self.writable_dir_supports_reflink()
        {
            Some((
                rootfs_blob_ref.clone(),
                self.object_path(&rootfs_blob_ref.digest),
            ))
        } else {
            None
        };
        let defer_rootfs = lazy_rootfs.is_some();
        let defer_writable_materialize = defer_rootfs || local_cow_base.is_some();

        // Kick off parallel background memory prefetch as soon as the manifest
        // arrives so compressed memory stripes (or directed working-set blobs)
        // stream concurrently with `vm_state` / `writable_delta` fetches and
        // Firecracker VM startup.
        if defer_base_memory
            && let (Some(chunk_index), Some(remote)) = (&manifest.memory_chunk_index, &self.remote)
        {
            let active_ws = manifest
                .effective_memory_working_set()
                .or_else(|| chunk_index.working_set.as_ref().filter(|ws| !ws.is_empty()));
            if self.effective_memory_prefetch_budget(active_ws) > 0 {
                let _ = self.open_or_create_lazy_chunked(
                    manifest.memory.bytes,
                    chunk_index,
                    remote,
                    active_ws,
                );
            }
        }

        // When `writable_delta` is absent, restore materializes the writable
        // disk directly from `manifest.writable_layer` and never reads
        // `manifest.base_layer`, avoiding an unnecessary download of the base
        // image. When `writable_delta` is present, restore starts from
        // `manifest.base_layer` and overlays the packed delta blob.
        let mut required = vec![manifest.vm_state.digest.clone()];
        if !defer_base_memory {
            if let Some(chunk_index) = &manifest.memory_chunk_index
                && reconstruct_base_memory
            {
                required.push(chunk_index.chunked_blob.digest.clone());
            } else {
                required.push(manifest.memory.digest.clone());
            }
        }
        if let Some(delta) = &manifest.writable_delta {
            if !defer_rootfs {
                required.push(manifest.base_layer.digest.clone());
            }
            if let Some(packed) = &delta.packed_blob {
                required.push(packed.digest.clone());
            }
        } else if !defer_rootfs {
            required.push(manifest.writable_layer.digest.clone());
        }
        for layer in &manifest.memory_layers {
            if let Some(packed) = &layer.packed_blob {
                required.push(packed.digest.clone());
            } else {
                for chunk in &layer.chunks {
                    required.push(chunk.blob.digest.clone());
                }
            }
        }
        self.prefetch_missing_remote_blobs(&required)?;
        let mut verified_sizes = BTreeMap::new();
        for digest in &required {
            if !verified_sizes.contains_key(digest) {
                let verified =
                    if *digest == manifest.memory.digest && manifest.memory_chunk_index.is_some() {
                        self.ensure_manifest_memory_local_unlocked(&manifest)?
                    } else {
                        self.verify_or_fetch_unlocked(digest)?
                    };
                verified_sizes.insert(digest.clone(), verified.bytes);
            }
        }
        if let Some(delta) = &manifest.writable_delta {
            if !defer_rootfs
                && verified_sizes.get(&manifest.base_layer.digest)
                    != Some(&manifest.base_layer.bytes)
            {
                return Err(StorageError::Backend(format!(
                    "verified base layer size {:?} does not match manifest size {}",
                    verified_sizes.get(&manifest.base_layer.digest),
                    manifest.base_layer.bytes
                )));
            }
            if let Some(packed) = &delta.packed_blob
                && verified_sizes.get(&packed.digest) != Some(&packed.bytes)
            {
                return Err(StorageError::Backend(format!(
                    "verified disk delta packed blob size {:?} does not match manifest size {}",
                    verified_sizes.get(&packed.digest),
                    packed.bytes
                )));
            }
        }
        if !defer_base_memory {
            if reconstruct_base_memory {
                let verified_mem = self.ensure_manifest_memory_local_unlocked(&manifest)?;
                if verified_mem.bytes != manifest.memory.bytes {
                    return Err(StorageError::Backend(format!(
                        "verified base memory size {} does not match manifest size {}",
                        verified_mem.bytes, manifest.memory.bytes
                    )));
                }
            } else if verified_sizes.get(&manifest.memory.digest) != Some(&manifest.memory.bytes) {
                return Err(StorageError::Backend(format!(
                    "verified base memory size {:?} does not match manifest size {}",
                    verified_sizes.get(&manifest.memory.digest),
                    manifest.memory.bytes
                )));
            }
        }
        for layer in &manifest.memory_layers {
            if let Some(packed) = &layer.packed_blob {
                if verified_sizes.get(&packed.digest) != Some(&packed.bytes) {
                    return Err(StorageError::Backend(format!(
                        "verified packed layer size {:?} does not match manifest size {}",
                        verified_sizes.get(&packed.digest),
                        packed.bytes
                    )));
                }
            } else {
                for chunk in &layer.chunks {
                    if verified_sizes.get(&chunk.blob.digest) != Some(&chunk.blob.bytes) {
                        return Err(StorageError::Backend(format!(
                            "verified memory chunk size {:?} does not match manifest size {}",
                            verified_sizes.get(&chunk.blob.digest),
                            chunk.blob.bytes
                        )));
                    }
                }
            }
        }
        let writable_rootfs = if defer_writable_materialize {
            PathBuf::new()
        } else {
            let writable_rootfs = self.writable_path(target_owner);
            if let Some(delta) = &manifest.writable_delta {
                self.materialize_writable_delta_unlocked(
                    &manifest.base_layer.digest,
                    delta,
                    &writable_rootfs,
                )?;
            } else {
                self.materialize_writable_verified_ephemeral_unlocked(
                    &manifest.writable_layer.digest,
                    &writable_rootfs,
                )?;
            }
            writable_rootfs
        };
        let mut pinned = required;
        pinned.push(manifest.base_layer.digest.clone());
        pinned.push(manifest.writable_layer.digest.clone());
        pinned.push(manifest.memory.digest.clone());
        if let Some(chunk_index) = &manifest.memory_chunk_index {
            pinned.push(chunk_index.chunked_blob.digest.clone());
            if let Some(ws_digest) = chunk_index
                .working_set
                .as_ref()
                .and_then(WorkingSetProfile::packed_blob_digest)
            {
                pinned.push(ws_digest.clone());
            }
        }
        if let Some(ws) = &manifest.working_set {
            ws.collect_digests(&mut pinned);
        }
        if let Some(lazy) = &lazy_rootfs {
            pinned.push(lazy.chunked_blob_digest().clone());
            if let Some(ws_digest) = lazy
                .working_set()
                .and_then(WorkingSetProfile::packed_blob_digest)
            {
                pinned.push(ws_digest.clone());
            }
        }
        self.pin_verified_unlocked(target_owner, &pinned)?;
        let snapshot_object = self.object_path(&manifest.vm_state.digest);
        let snapshot_path = if snapshot_object.is_file() {
            snapshot_object
        } else {
            self.resolve_unlocked(&manifest.vm_state.digest)?
        };
        Ok(PreparedCheckpoint {
            snapshot_path,
            writable_rootfs,
            lazy_rootfs,
            local_cow_base,
            manifest,
            target_owner: target_owner.to_owned(),
        })
    }

    fn materialize_writable_delta_unlocked(
        &self,
        base_digest: &Digest,
        delta: &DiskDeltaRef,
        destination: &Path,
    ) -> Result<(), StorageError> {
        let base_source = self.resolve_unlocked(base_digest)?;
        let parent = destination
            .parent()
            .ok_or_else(|| StorageError::InvalidPath(destination.to_owned()))?;
        fs::create_dir_all(parent).map_err(StorageError::Io)?;
        let temp = temp_sibling(destination);
        match fs::remove_file(&temp) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(StorageError::Io(error)),
        }
        let result = (|| {
            let _ = self.clone_writable_to_temp(&base_source, &temp, false)?;
            if let Some(packed) = &delta.packed_blob {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mut perms = fs::metadata(&temp).map_err(StorageError::Io)?.permissions();
                    let mode = perms.mode();
                    if mode & 0o600 != 0o600 {
                        perms.set_mode(mode | 0o600);
                        fs::set_permissions(&temp, perms).map_err(StorageError::Io)?;
                    }
                }
                #[cfg(not(unix))]
                {
                    let mut perms = fs::metadata(&temp).map_err(StorageError::Io)?.permissions();
                    if perms.readonly() {
                        perms.set_readonly(false);
                        fs::set_permissions(&temp, perms).map_err(StorageError::Io)?;
                    }
                }
                let packed_path = self.resolve_unlocked(&packed.digest)?;
                let packed_file = SnapshotFile::open(&packed_path)?;
                #[cfg(unix)]
                let output = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&temp)
                    .map_err(StorageError::Io)?;
                #[cfg(not(unix))]
                let mut output = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&temp)
                    .map_err(StorageError::Io)?;
                with_io_buf(|buffer| -> Result<(), StorageError> {
                    for extent in &delta.extents {
                        let mut remaining = extent.length_bytes;
                        let mut src_offset = extent.blob_offset_bytes;
                        let mut dst_offset = extent.offset_bytes;
                        while remaining > 0 {
                            let to_copy = usize::try_from(remaining.min(buffer.len() as u64))
                                .unwrap_or(buffer.len());
                            packed_file.read_exact_at(&mut buffer[..to_copy], src_offset)?;
                            #[cfg(unix)]
                            output
                                .write_all_at(&buffer[..to_copy], dst_offset)
                                .map_err(StorageError::Io)?;
                            #[cfg(not(unix))]
                            {
                                output
                                    .seek(SeekFrom::Start(dst_offset))
                                    .map_err(StorageError::Io)?;
                                output
                                    .write_all(&buffer[..to_copy])
                                    .map_err(StorageError::Io)?;
                            }
                            src_offset += to_copy as u64;
                            dst_offset += to_copy as u64;
                            remaining -= to_copy as u64;
                        }
                    }
                    Ok(())
                })?;
            }
            fs::rename(&temp, destination).map_err(StorageError::Io)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }

    fn finish_prepared_checkpoint_unlocked(
        &self,
        prepared: PreparedCheckpoint,
    ) -> Result<RestoredCheckpoint, StorageError> {
        let memory_path = (|| {
            if !self.object_path(&prepared.manifest.memory.digest).is_file() {
                let _ = self.ensure_manifest_memory_local_unlocked(&prepared.manifest)?;
            }
            if prepared.manifest.memory_layers.is_empty() {
                self.resolve_unlocked(&prepared.manifest.memory.digest)
            } else {
                let path = self.temp_path("restored-memory")?;
                self.materialize_memory_verified_unlocked(&prepared.manifest, &path)?;
                Ok(path)
            }
        })();
        let memory_path = match memory_path {
            Ok(path) => path,
            Err(error) => {
                let _ = self.unpin_owner_unlocked(&prepared.target_owner);
                return Err(error);
            }
        };
        Ok(RestoredCheckpoint {
            snapshot_path: prepared.snapshot_path,
            memory_path,
            writable_rootfs: prepared.writable_rootfs,
            manifest: prepared.manifest,
        })
    }

    fn finish_prepared_checkpoint_to_unlocked(
        &self,
        prepared: PreparedCheckpoint,
        destination: &Path,
    ) -> Result<RestoredCheckpoint, StorageError> {
        let memory_result = (|| {
            if !self.object_path(&prepared.manifest.memory.digest).is_file() {
                let _ = self.ensure_manifest_memory_local_unlocked(&prepared.manifest)?;
            }
            if prepared.manifest.memory_layers.is_empty() {
                self.materialize_verified_unlocked(&prepared.manifest.memory.digest, destination)
            } else {
                self.materialize_memory_verified_unlocked(&prepared.manifest, destination)
            }
        })();
        if let Err(error) = memory_result {
            let _ = self.unpin_owner_unlocked(&prepared.target_owner);
            return Err(error);
        }
        Ok(RestoredCheckpoint {
            snapshot_path: prepared.snapshot_path,
            memory_path: destination.to_owned(),
            writable_rootfs: prepared.writable_rootfs,
            manifest: prepared.manifest,
        })
    }

    fn finish_prepared_checkpoint_ephemeral_to_unlocked(
        &self,
        prepared: PreparedCheckpoint,
        destination: &Path,
    ) -> Result<RestoredCheckpoint, StorageError> {
        let memory_result = (|| {
            if !self.object_path(&prepared.manifest.memory.digest).is_file() {
                let _ = self.ensure_manifest_memory_local_unlocked(&prepared.manifest)?;
            }
            if prepared.manifest.memory_layers.is_empty() {
                self.materialize_verified_ephemeral_unlocked(
                    &prepared.manifest.memory.digest,
                    destination,
                )
            } else {
                self.materialize_memory_coalesced_unlocked(&prepared.manifest, destination, false)
            }
        })();
        if let Err(error) = memory_result {
            let _ = self.unpin_owner_unlocked(&prepared.target_owner);
            return Err(error);
        }
        Ok(RestoredCheckpoint {
            snapshot_path: prepared.snapshot_path,
            memory_path: destination.to_owned(),
            writable_rootfs: prepared.writable_rootfs,
            manifest: prepared.manifest,
        })
    }

    fn materialize_memory_verified_unlocked(
        &self,
        manifest: &CheckpointManifest,
        destination: &Path,
    ) -> Result<(), StorageError> {
        self.materialize_memory_coalesced_unlocked(manifest, destination, true)
    }

    fn materialize_memory_coalesced_unlocked(
        &self,
        manifest: &CheckpointManifest,
        destination: &Path,
        sync: bool,
    ) -> Result<(), StorageError> {
        if !self.object_path(&manifest.memory.digest).is_file() {
            let _ = self.ensure_manifest_memory_local_unlocked(manifest)?;
        }
        let view = self.open_memory_snapshot_view(manifest)?;
        let base_source = self.resolve_unlocked(&manifest.memory.digest)?;
        let parent = destination
            .parent()
            .ok_or_else(|| StorageError::InvalidPath(destination.to_owned()))?;
        fs::create_dir_all(parent).map_err(StorageError::Io)?;
        let temp = temp_sibling(destination);
        match fs::remove_file(&temp) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(StorageError::Io(error)),
        }
        let result = (|| {
            reflink_copy::reflink_or_copy(&base_source, &temp).map_err(StorageError::Io)?;
            if !view.extents.is_empty() {
                #[cfg(unix)]
                let output = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&temp)
                    .map_err(StorageError::Io)?;
                #[cfg(not(unix))]
                let mut output = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&temp)
                    .map_err(StorageError::Io)?;
                with_io_buf(|buffer| -> Result<(), StorageError> {
                    for extent in view.extents.iter() {
                        let mut remaining = extent.logical_end - extent.logical_start;
                        let mut src_offset = extent.file_offset;
                        let mut dst_offset = extent.logical_start;
                        let layer_file = &view.layer_files[extent.file_idx];
                        while remaining > 0 {
                            let to_copy = usize::try_from(remaining.min(buffer.len() as u64))
                                .unwrap_or(buffer.len());
                            layer_file.read_exact_at(&mut buffer[..to_copy], src_offset)?;
                            #[cfg(unix)]
                            output
                                .write_all_at(&buffer[..to_copy], dst_offset)
                                .map_err(StorageError::Io)?;
                            #[cfg(not(unix))]
                            {
                                output
                                    .seek(SeekFrom::Start(dst_offset))
                                    .map_err(StorageError::Io)?;
                                output
                                    .write_all(&buffer[..to_copy])
                                    .map_err(StorageError::Io)?;
                            }
                            src_offset += to_copy as u64;
                            dst_offset += to_copy as u64;
                            remaining -= to_copy as u64;
                        }
                    }
                    Ok(())
                })?;
                if sync {
                    output.sync_all().map_err(StorageError::Io)?;
                }
            } else if sync {
                File::open(&temp)
                    .map_err(StorageError::Io)?
                    .sync_all()
                    .map_err(StorageError::Io)?;
            }
            fs::rename(&temp, destination).map_err(StorageError::Io)?;
            if sync {
                sync_parent(destination)?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }

    fn verify_or_fetch_unlocked(&self, digest: &Digest) -> Result<BlobRef, StorageError> {
        match self.verify_unlocked(digest) {
            Ok(blob) => Ok(blob),
            Err(local_error) => {
                let Some(remote) = &self.remote else {
                    return Err(local_error);
                };
                self.invalidate_verified(digest);
                let object = self.object_path(digest);
                let _ = fs::remove_file(&object);
                let _ = fs::remove_file(self.cache_path(CacheTier::Hot, digest));
                let _ = fs::remove_file(self.cache_path(CacheTier::Warm, digest));
                let temp = self.temp_path("remote-refetch")?;
                let fetched = remote.fetch_blob(digest, &temp);
                match fetched {
                    Ok(blob_ref) => {
                        Self::commit_object(&temp, &object)?;
                        self.promote_hot(digest)?;
                        self.record_verified(digest, &object, blob_ref.bytes);
                        Ok(blob_ref)
                    }
                    Err(error) => {
                        let _ = fs::remove_file(&temp);
                        Err(error)
                    }
                }
            }
        }
    }

    /// Removes a local checkpoint manifest and releases any associated local
    /// migration/upload pins WITHOUT modifying any remote object store.
    ///
    /// Used when releasing a source worker's temporary peer-migration checkpoint
    /// after the destination node confirms `Running` and materializes its own copy.
    ///
    /// # Errors
    ///
    /// Returns an error when identifiers are invalid or the local manifest file
    /// cannot be removed.
    pub fn remove_checkpoint_local_only(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<(), StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        self.release_migration_pin(sandbox_id, checkpoint_id)?;
        let wal_path = self.pending_upload_path(sandbox_id, checkpoint_id);
        let pending_blobs = fs::read(&wal_path)
            .ok()
            .and_then(|raw| serde_json::from_slice::<PendingRemoteUpload>(&raw).ok())
            .map(|pending| pending.blobs);
        if self
            .remove_pending_remote_upload_checked(sandbox_id, checkpoint_id)
            .unwrap_or(false)
            && let Some(blobs) = pending_blobs
        {
            self.unpin_upload_digests(&blobs);
        }
        self.clear_local_only_manifest(sandbox_id, checkpoint_id);
        match fs::remove_file(self.manifest_path(sandbox_id, checkpoint_id)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(StorageError::Io(error)),
        }
    }

    /// Promotes an existing locally committed checkpoint (e.g., a peer-drain
    /// `LocalOnly` checkpoint whose peer handoff timed out) to the configured
    /// writable remote backend. Returns `Ok(false)` when no writable remote
    /// backend is configured.
    ///
    /// # Errors
    ///
    /// Returns an error when the local manifest or blobs are missing or remote
    /// publication fails.
    pub fn publish_local_checkpoint_to_remote(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<bool, StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let Some(remote) = self.writable_remote() else {
            return Ok(false);
        };
        let manifest_path = self.manifest_path(sandbox_id, checkpoint_id);
        let raw = fs::read(&manifest_path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                StorageError::ManifestNotFound {
                    sandbox_id: sandbox_id.to_owned(),
                    checkpoint_id: checkpoint_id.to_owned(),
                }
            } else {
                StorageError::Io(error)
            }
        })?;
        let manifest: CheckpointManifest =
            serde_json::from_slice(&raw).map_err(StorageError::Json)?;
        let mut raw_digests = BTreeSet::new();
        if let Some(chunk_index) = &manifest.memory_chunk_index {
            raw_digests.insert(chunk_index.chunked_blob.digest.clone());
            if let Some(ws_digest) = chunk_index
                .working_set
                .as_ref()
                .and_then(WorkingSetProfile::packed_blob_digest)
            {
                raw_digests.insert(ws_digest.clone());
            }
        }
        if let Some(ws) = &manifest.working_set {
            let mut ws_digests = Vec::new();
            ws.collect_digests(&mut ws_digests);
            raw_digests.extend(ws_digests);
        }
        let local_rootfs_index =
            fs::read(self.rootfs_chunk_index_path(&manifest.base_layer.digest))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<RootfsChunkIndex>(&bytes).ok())
                .filter(|idx| {
                    idx.rootfs_digest == manifest.base_layer.digest
                        && validate_rootfs_chunk_index(idx).is_ok()
                });
        if let Some(rootfs_idx) = &local_rootfs_index {
            raw_digests.insert(rootfs_idx.chunk_index.chunked_blob.digest.clone());
        }
        let mut uploads = Vec::new();
        for digest in manifest_digests(&manifest) {
            let source = self.object_path(&digest);
            if !source.is_file() {
                return Err(StorageError::BlobNotFound(digest));
            }
            let bytes = fs::metadata(&source).map_err(StorageError::Io)?.len();
            let raw_transport = raw_digests.contains(&digest);
            uploads.push(BlobUpload {
                digest,
                source,
                bytes,
                precompressed_source: None,
                precompression_attempted: false,
                raw_transport,
            });
        }
        remote.publish_checkpoint(&manifest, &uploads)?;
        if let Some(rootfs_idx) = local_rootfs_index
            && remote.supports_range_fetch()
        {
            let chunked_digest = &rootfs_idx.chunk_index.chunked_blob.digest;
            let chunked_path = self.object_path(chunked_digest);
            if chunked_path.is_file() {
                remote.publish_raw_blob(
                    chunked_digest,
                    &chunked_path,
                    rootfs_idx.chunk_index.chunked_blob.bytes,
                )?;
                remote.publish_rootfs_chunk_index(&rootfs_idx)?;
            }
        }
        self.clear_local_only_manifest(sandbox_id, checkpoint_id);
        Ok(true)
    }

    fn migration_pins_dir(&self) -> PathBuf {
        self.root.join("migration_pins")
    }

    fn migration_pin_path(&self, sandbox_id: &str, checkpoint_id: &str) -> PathBuf {
        self.migration_pins_dir()
            .join(format!("{sandbox_id}__{checkpoint_id}.json"))
    }

    /// Creates or refreshes a bounded-TTL local migration pin protecting all
    /// digests referenced by `(sandbox_id, checkpoint_id)` from local GC while
    /// a peer node pulls the checkpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if identifiers are invalid or the lease file cannot be persisted.
    pub fn pin_migration_checkpoint(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        digests: &[Digest],
        ttl: Duration,
    ) -> Result<(), StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        let lease = MigrationPinLease {
            sandbox_id: sandbox_id.to_owned(),
            checkpoint_id: checkpoint_id.to_owned(),
            expires_unix_ms: now_ms.saturating_add(ttl_ms),
            digests: digests.to_vec(),
        };
        fs::create_dir_all(self.migration_pins_dir()).map_err(StorageError::Io)?;
        let encoded = serde_json::to_vec(&lease).map_err(StorageError::Json)?;
        write_atomic_ephemeral(
            &self.migration_pin_path(sandbox_id, checkpoint_id),
            &encoded,
        )
    }

    /// Releases a previously acquired temporary migration pin.
    ///
    /// # Errors
    ///
    /// Returns an error if identifiers are invalid or removing the lease file fails.
    pub fn release_migration_pin(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<(), StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        match fs::remove_file(self.migration_pin_path(sandbox_id, checkpoint_id)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(StorageError::Io(error)),
        }
    }

    /// Returns the number of active (non-expired) local migration pin leases.
    #[must_use]
    pub fn active_migration_pin_count(&self, now: SystemTime) -> usize {
        let now_ms = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let Ok(entries) = fs::read_dir(self.migration_pins_dir()) else {
            return 0;
        };
        entries
            .flatten()
            .filter_map(|entry| fs::read(entry.path()).ok())
            .filter_map(|raw| serde_json::from_slice::<MigrationPinLease>(&raw).ok())
            .filter(|lease| lease.expires_unix_ms > now_ms)
            .count()
    }

    /// Sweeps expired temporary migration pin leases (and removes their expired
    /// local-only migration manifests) so interrupted or abandoned peer migrations
    /// never leak `NVMe` pins.
    ///
    /// # Errors
    ///
    /// Returns an error on unexpected filesystem failures.
    pub fn sweep_expired_migration_pins(&self, now: SystemTime) -> Result<usize, StorageError> {
        let dir = self.migration_pins_dir();
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(StorageError::Io(error)),
        };
        let now_ms = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let mut swept = 0_usize;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read(&path) else {
                continue;
            };
            let Ok(lease) = serde_json::from_slice::<MigrationPinLease>(&raw) else {
                let _ = fs::remove_file(&path);
                swept += 1;
                continue;
            };
            if lease.expires_unix_ms <= now_ms {
                let _ = fs::remove_file(&path);
                let _ =
                    fs::remove_file(self.manifest_path(&lease.sandbox_id, &lease.checkpoint_id));
                self.clear_local_only_manifest(&lease.sandbox_id, &lease.checkpoint_id);
                swept += 1;
            }
        }
        Ok(swept)
    }

    fn exchange_pins_dir(&self) -> PathBuf {
        self.root.join("exchange_pins")
    }

    fn exchange_pin_path(&self, pin_id: &str) -> PathBuf {
        let mut hasher = Sha256::new();
        hasher.update(pin_id.as_bytes());
        let sum = hex_encode(&hasher.finalize());
        self.exchange_pins_dir().join(format!("{sum}.json"))
    }

    /// Creates or appends a reference-derived GC pin protecting coalesced
    /// exchange pack blobs until `unpin_exchange_pack` or optional `expires_unix_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `pin_id` is empty or persisting the lease fails.
    pub fn pin_exchange_pack(
        &self,
        pin_id: &str,
        digests: &[Digest],
        expires_unix_ms: Option<u64>,
    ) -> Result<(), StorageError> {
        if pin_id.trim().is_empty() {
            return Err(StorageError::InvalidPathComponent(pin_id.to_owned()));
        }
        let _pin_guard = self
            .pin_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        fs::create_dir_all(self.exchange_pins_dir()).map_err(StorageError::Io)?;
        let path = self.exchange_pin_path(pin_id);
        let mut merged: BTreeSet<Digest> = match fs::read(&path) {
            Ok(raw) => serde_json::from_slice::<ExchangePinLease>(&raw)
                .map_or_default(|existing| existing.digests.into_iter().collect()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeSet::new(),
            Err(error) => return Err(StorageError::Io(error)),
        };
        merged.extend(digests.iter().cloned());
        let lease = ExchangePinLease {
            pin_id: pin_id.to_owned(),
            expires_unix_ms,
            digests: merged.into_iter().collect(),
        };
        let encoded = serde_json::to_vec(&lease).map_err(StorageError::Json)?;
        write_atomic_ephemeral(&path, &encoded)
    }

    /// Releases all GC pins held by exchange `pin_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `pin_id` is empty or removing the pin file fails.
    pub fn unpin_exchange_pack(&self, pin_id: &str) -> Result<(), StorageError> {
        if pin_id.trim().is_empty() {
            return Err(StorageError::InvalidPathComponent(pin_id.to_owned()));
        }
        let _pin_guard = self
            .pin_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match fs::remove_file(self.exchange_pin_path(pin_id)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(StorageError::Io(error)),
        }
    }

    /// Returns the number of active (non-expired) exchange pack pin leases at `now`.
    #[must_use]
    pub fn active_exchange_pin_count(&self, now: SystemTime) -> usize {
        let now_ms = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let Ok(entries) = fs::read_dir(self.exchange_pins_dir()) else {
            return 0;
        };
        entries
            .flatten()
            .filter_map(|entry| fs::read(entry.path()).ok())
            .filter_map(|raw| serde_json::from_slice::<ExchangePinLease>(&raw).ok())
            .filter(|lease| lease.expires_unix_ms.is_none_or(|exp| exp > now_ms))
            .count()
    }

    /// Sweeps expired exchange pack pin leases at `now` so `gc()` reclaims
    /// unreferenced `Ephemeral` pack blobs cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] on unexpected filesystem errors.
    pub fn sweep_expired_exchange_pins(&self, now: SystemTime) -> Result<usize, StorageError> {
        let _pin_guard = self
            .pin_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = self.exchange_pins_dir();
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(StorageError::Io(error)),
        };
        let now_ms = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let mut swept = 0_usize;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read(&path) else {
                continue;
            };
            let Ok(lease) = serde_json::from_slice::<ExchangePinLease>(&raw) else {
                let _ = fs::remove_file(&path);
                swept += 1;
                continue;
            };
            if lease.expires_unix_ms.is_some_and(|exp| exp <= now_ms) {
                let _ = fs::remove_file(&path);
                swept += 1;
            }
        }
        Ok(swept)
    }

    fn load_active_exchange_pin_digests(&self, now: SystemTime) -> BTreeSet<Digest> {
        let now_ms = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let mut pinned = BTreeSet::new();
        let Ok(entries) = fs::read_dir(self.exchange_pins_dir()) else {
            return pinned;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read(&path)
                && let Ok(lease) = serde_json::from_slice::<ExchangePinLease>(&raw)
                && lease.expires_unix_ms.is_none_or(|exp| exp > now_ms)
            {
                pinned.extend(lease.digests);
            }
        }
        pinned
    }

    /// Removes a manifest while retaining blobs referenced elsewhere.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest or reference index cannot be updated.
    pub fn remove_checkpoint(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<(), StorageError> {
        validate_component(sandbox_id)?;
        validate_component(checkpoint_id)?;
        // Remove the remote commit first. If the object service is
        // unavailable, retaining the local manifest is safer than deleting
        // only one side of the durable checkpoint.
        if let Some(remote) = self.writable_remote() {
            remote.remove_manifest(sandbox_id, checkpoint_id)?;
        }
        let wal_path = self.pending_upload_path(sandbox_id, checkpoint_id);
        let pending_blobs = fs::read(&wal_path)
            .ok()
            .and_then(|raw| serde_json::from_slice::<PendingRemoteUpload>(&raw).ok())
            .map(|pending| pending.blobs);
        if self.remove_pending_remote_upload_checked(sandbox_id, checkpoint_id)?
            && let Some(blobs) = pending_blobs
        {
            self.unpin_upload_digests(&blobs);
        }
        self.clear_local_only_manifest(sandbox_id, checkpoint_id);
        // refs.json is a derived GC index rebuilt by `gc()` and explicit
        // `rebuild_refs()`, so avoid scanning all manifests/pins on remove.
        match fs::remove_file(self.manifest_path(sandbox_id, checkpoint_id)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(StorageError::Io(error)),
        }
    }

    /// Pins a blob for an active sandbox.
    ///
    /// # Errors
    ///
    /// Returns an error when the pin cannot be persisted.
    pub fn pin(&self, owner: &str, digest: &Digest) -> Result<(), StorageError> {
        self.pin_unlocked(owner, std::slice::from_ref(digest))
    }

    /// Pins remote/lazy digests for `owner` without requiring the monolithic
    /// local CAS blob to exist on disk (e.g. cold-node `ublk` lazy rootfs).
    ///
    /// # Errors
    ///
    /// Returns an error when the pin cannot be persisted.
    pub fn pin_lazy_digests(&self, owner: &str, digests: &[Digest]) -> Result<(), StorageError> {
        self.ensure_layout()?;
        self.pin_verified_unlocked(owner, digests)
    }

    fn pin_unlocked(&self, owner: &str, digests: &[Digest]) -> Result<(), StorageError> {
        validate_component(owner)?;
        for digest in digests {
            self.verify_unlocked(digest)?;
        }
        self.pin_verified_unlocked(owner, digests)
    }

    fn pin_verified_unlocked(&self, owner: &str, digests: &[Digest]) -> Result<(), StorageError> {
        validate_component(owner)?;
        let _pin_guard = self
            .pin_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path = self.pin_path(owner);
        let mut pins = match fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice::<BTreeSet<Digest>>(&bytes).map_err(StorageError::Json)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeSet::new(),
            Err(error) => return Err(StorageError::Io(error)),
        };
        pins.extend(digests.iter().cloned());
        let encoded = serde_json::to_vec(&pins).map_err(StorageError::Json)?;
        // Defer rebuilding the derived `refs.json` GC index to `gc()` and
        // explicit `rebuild_refs()` calls so pin writes stay O(1). Runtime
        // sandbox pins only protect live processes on this node (a host reboot
        // tears down the VM anyway), so atomic rename without double-fsync
        // keeps hot launch/resume paths free of storage barrier stalls.
        write_atomic_ephemeral(&path, &encoded)
    }

    /// Removes all pins for one sandbox.
    ///
    /// # Errors
    ///
    /// Returns an error when the pin index cannot be updated.
    pub fn unpin_owner(&self, owner: &str) -> Result<(), StorageError> {
        self.unpin_owner_unlocked(owner)
    }

    fn unpin_owner_unlocked(&self, owner: &str) -> Result<(), StorageError> {
        validate_component(owner)?;
        let _pin_guard = self
            .pin_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Defer rebuilding the derived `refs.json` GC index to `gc()` and
        // explicit `rebuild_refs()` calls so unpin stays O(1).
        match fs::remove_file(self.pin_path(owner)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(StorageError::Io(error)),
        }
    }

    /// Rebuilds reference counts from manifests and active pins.
    ///
    /// # Errors
    ///
    /// Returns an error when a root or the reference index is malformed.
    pub fn rebuild_refs(&self) -> Result<(), StorageError> {
        self.rebuild_refs_unlocked()
    }

    fn rebuild_refs_unlocked(&self) -> Result<(), StorageError> {
        self.ensure_layout()?;
        let mut refs = RefIndex::default();
        for path in self.manifest_paths()? {
            let raw = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(StorageError::Io(error)),
            };
            let manifest: CheckpointManifest =
                serde_json::from_slice(&raw).map_err(StorageError::Json)?;
            for digest in manifest_digests(&manifest) {
                *refs.blobs.entry(digest).or_default() += 1;
            }
        }
        for path in self.pin_paths()? {
            let raw = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(StorageError::Io(error)),
            };
            let pins: BTreeSet<Digest> =
                serde_json::from_slice(&raw).map_err(StorageError::Json)?;
            for digest in pins {
                *refs.blobs.entry(digest).or_default() += 1;
            }
        }
        write_atomic(
            &self.refs_path(),
            &serde_json::to_vec_pretty(&refs).map_err(StorageError::Json)?,
        )
    }

    /// Scans local manifests and hot/warm CAS tiers to produce a sorted,
    /// deduplicated, bounded list of cache-affinity keys (`cp:<sandbox>/<id>`
    /// and `cas:<sha256>`) ready for instant restore or launch on this node.
    #[must_use]
    pub fn cached_affinity_keys(&self, max_entries: usize) -> Vec<String> {
        scan_cached_affinity_keys(&self.root, max_entries)
    }

    /// Runs a mark-and-sweep GC pass without blocking concurrent CAS readers
    /// or writers.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::GcInProgress`] when another non-stale GC pass is
    /// already active, or an I/O error if filesystem operations fail.
    pub fn gc(&self, now: SystemTime) -> Result<GcReport, StorageError> {
        self.ensure_layout()?;
        let _guard = GcGuard::try_acquire(&self.gc_active, &self.root, self.config.gc_grace)?;
        let _ = self.sweep_expired_migration_pins(now)?;
        let _ = self.sweep_expired_exchange_pins(now)?;
        self.rebuild_refs_unlocked()?;
        let refs: RefIndex =
            serde_json::from_slice(&fs::read(self.refs_path()).map_err(StorageError::Io)?)
                .map_err(StorageError::Json)?;
        let pinned = self.load_pinned_digests_at(now)?;
        let template_protected = self
            .template_protected_digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let cutoff = now.checked_sub(self.config.gc_grace).unwrap_or(UNIX_EPOCH);
        let mut report = GcReport {
            scanned_blobs: 0,
            deleted_blobs: 0,
            retained_blobs: 0,
        };
        for object in self.object_paths()? {
            report.scanned_blobs += 1;
            let digest = digest_from_object_path(&object)?;
            let modified = match fs::metadata(&object).and_then(|metadata| metadata.modified()) {
                Ok(modified) => modified,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(StorageError::Io(error)),
            };
            if refs.blobs.contains_key(&digest)
                || pinned.contains(&digest)
                || template_protected.contains(&digest)
                || modified > cutoff
            {
                report.retained_blobs += 1;
            } else {
                // Re-check mtime right before unlink so a concurrent `commit_object`
                // that resurrected this digest cannot have its blob deleted out from under it.
                let fresh_modified =
                    match fs::metadata(&object).and_then(|metadata| metadata.modified()) {
                        Ok(fresh) => fresh,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                        Err(error) => return Err(StorageError::Io(error)),
                    };
                if fresh_modified > cutoff {
                    report.retained_blobs += 1;
                    continue;
                }
                self.invalidate_verified(&digest);
                match fs::remove_file(&object) {
                    Ok(()) => report.deleted_blobs += 1,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(StorageError::Io(error)),
                }
            }
        }
        self.clean_cache()?;
        self.clean_lazy_cache(&refs, cutoff)?;
        // Deliberately do NOT invoke `gc_remote_unlocked()` during per-node local GC:
        // running unguarded remote bucket deletion from every worker deletes live
        // in-flight blobs uploaded by peer workers and poisons `known_remote` caches.
        // Remote bucket GC is strictly opt-in via explicit single-leader `gc_remote()`.
        Ok(report)
    }

    /// Runs mark-and-sweep GC against the remote artifact backend.
    ///
    /// Remote manifests and in-flight checkpoint leases are always roots.
    /// Local manifests and active pins are included as a conservative fence
    /// while another node may still be publishing the same checkpoint.
    ///
    /// # Errors
    ///
    /// Returns an error when another non-stale GC is active or remote listing,
    /// deletion, or local reference inspection fails.
    pub fn gc_remote(&self) -> Result<GcReport, StorageError> {
        self.ensure_layout()?;
        let _guard = GcGuard::try_acquire(&self.gc_active, &self.root, self.config.gc_grace)?;
        let mut report = GcReport {
            scanned_blobs: 0,
            deleted_blobs: 0,
            retained_blobs: 0,
        };
        self.gc_remote_unlocked(&mut report)?;
        Ok(report)
    }

    fn gc_remote_unlocked(&self, report: &mut GcReport) -> Result<(), StorageError> {
        let Some(remote) = self.writable_remote() else {
            return Ok(());
        };
        let mut live = BTreeSet::new();
        for manifest in remote
            .list_manifests()?
            .into_iter()
            .chain(remote.list_pending_manifests()?)
        {
            live.extend(manifest_digests(&manifest));
        }
        // Keep local references until the remote commit has been observed.
        for path in self.manifest_paths()?.into_iter().chain(self.pin_paths()?) {
            let raw = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(StorageError::Io(error)),
            };
            if path.parent().and_then(Path::file_name) == Some(std::ffi::OsStr::new("pins")) {
                let pins: BTreeSet<Digest> =
                    serde_json::from_slice(&raw).map_err(StorageError::Json)?;
                live.extend(pins);
            } else {
                let manifest: CheckpointManifest =
                    serde_json::from_slice(&raw).map_err(StorageError::Json)?;
                live.extend(manifest_digests(&manifest));
            }
        }
        for rootfs_index in remote.list_rootfs_chunk_indices()? {
            if live.contains(&rootfs_index.rootfs_digest) {
                live.insert(rootfs_index.chunk_index.chunked_blob.digest.clone());
                if let Some(ws_digest) = rootfs_index
                    .effective_working_set()
                    .and_then(WorkingSetProfile::packed_blob_digest)
                {
                    live.insert(ws_digest.clone());
                }
            }
        }
        live.extend(self.load_active_exchange_pin_digests(SystemTime::now()));
        for blob in remote.list_blobs()? {
            report.scanned_blobs += 1;
            if live.contains(&blob.digest) {
                report.retained_blobs += 1;
            } else {
                remote.remove_blob(&blob.digest)?;
                report.deleted_blobs += 1;
            }
        }
        Ok(())
    }

    fn ensure_layout(&self) -> Result<(), StorageError> {
        if self.layout_ready.load(Ordering::Acquire) {
            return Ok(());
        }
        for directory in [
            self.root.join("objects/sha256"),
            self.root.join("cache/hot"),
            self.root.join("cache/warm"),
            self.root.join("cache/lazy"),
            self.root.join("cache/peer-ranges"),
            self.root.join("manifests"),
            self.root.join("rootfs-chunks"),
            self.root.join("pins"),
            self.root.join("pending_remote_uploads"),
            self.root.join("staging"),
            self.root.join("writable"),
        ] {
            fs::create_dir_all(directory).map_err(StorageError::Io)?;
        }
        self.layout_ready.store(true, Ordering::Release);
        Ok(())
    }

    fn temp_path(&self, prefix: &str) -> Result<PathBuf, StorageError> {
        self.ensure_layout()?;
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        Ok(self
            .root
            .join("staging")
            .join(format!(".{prefix}-{}-{counter}.tmp", std::process::id())))
    }

    fn object_path(&self, digest: &Digest) -> PathBuf {
        self.root
            .join("objects/sha256")
            .join(&digest.0[..2])
            .join(&digest.0[2..])
    }

    fn cache_path(&self, tier: CacheTier, digest: &Digest) -> PathBuf {
        self.root
            .join("cache")
            .join(tier.directory())
            .join(digest.as_str())
    }

    fn peer_range_path(&self, digest: &Digest, start: u64, end_inclusive: u64) -> PathBuf {
        self.root
            .join("cache/peer-ranges")
            .join(&digest.0[..2])
            .join(digest.as_str())
            .join(format!("{start}-{end_inclusive}.range"))
    }

    fn collect_peer_range_files(&self) -> Vec<(PathBuf, u64, SystemTime)> {
        let base = self.root.join("cache/peer-ranges");
        let mut out = Vec::new();
        let Ok(prefixes) = fs::read_dir(&base) else {
            return out;
        };
        for prefix in prefixes.flatten() {
            let Ok(digests) = fs::read_dir(prefix.path()) else {
                continue;
            };
            for digest_dir in digests.flatten() {
                let Ok(files) = fs::read_dir(digest_dir.path()) else {
                    continue;
                };
                for file in files.flatten() {
                    let path = file.path();
                    if path.extension().and_then(|e| e.to_str()) != Some("range") {
                        continue;
                    }
                    if let Ok(meta) = file.metadata()
                        && meta.is_file()
                    {
                        let modified = meta.modified().unwrap_or(UNIX_EPOCH);
                        out.push((path, meta.len(), modified));
                    }
                }
            }
        }
        out
    }

    fn trim_peer_range_cache(&self, max_bytes: u64) -> u64 {
        let mut files = self.collect_peer_range_files();
        let mut total: u64 = files.iter().map(|(_, len, _)| *len).sum();
        if total <= max_bytes {
            return total;
        }
        files.sort_by_key(|(_, _, modified)| *modified);
        for (path, len, _) in files {
            if total <= max_bytes {
                break;
            }
            if fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(len);
            }
        }
        total
    }

    /// Returns total distinct cached `NVMe` bytes currently held by this
    /// [`LayerStore`] across hot/warm CAS cache tiers (deduplicated by digest so
    /// hardlinks are counted once) plus cached peer range slices.
    #[must_use]
    pub fn cached_nvme_bytes(&self) -> u64 {
        let mut by_digest = BTreeMap::<Digest, u64>::new();
        for tier in [CacheTier::Hot, CacheTier::Warm] {
            if let Ok(entries) = cache_entries(&self.root.join("cache").join(tier.directory())) {
                for entry in entries {
                    by_digest
                        .entry(entry.digest)
                        .and_modify(|size| *size = (*size).max(entry.bytes))
                        .or_insert(entry.bytes);
                }
            }
        }
        let cas_bytes: u64 = by_digest.values().copied().sum();
        let range_bytes: u64 = self
            .collect_peer_range_files()
            .into_iter()
            .map(|(_, len, _)| len)
            .sum();
        cas_bytes.saturating_add(range_bytes)
    }

    /// Evicts up to `target_free_bytes` of unpinned, non-`LocalOnly` cached `NVMe`
    /// artifacts to satisfy a unified host `NVMe` cache budget reclaim request,
    /// returning the authoritative post-eviction [`Self::cached_nvme_bytes`].
    pub fn evict_cache_bytes_for_budget(
        &self,
        target_free_bytes: u64,
        protected: &[&Digest],
    ) -> u64 {
        if target_free_bytes == 0 {
            return self.cached_nvme_bytes();
        }
        let mut freed = 0_u64;

        // 1. Evict oldest peer range slices first (always re-fetchable from remote).
        let mut range_files = self.collect_peer_range_files();
        range_files.sort_by_key(|(_, _, modified)| *modified);
        for (path, len, _) in range_files {
            if freed >= target_free_bytes {
                break;
            }
            if fs::remove_file(&path).is_ok() {
                freed = freed.saturating_add(len);
            }
        }

        if freed < target_free_bytes {
            let pinned = self.load_pinned_digests().unwrap_or_default();
            let local_only_digests = self.load_local_only_manifest_digests();
            let template_protected = self
                .template_protected_digests
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();

            let mut candidates_map = BTreeMap::<Digest, (u64, u8, SystemTime)>::new();
            for tier in [CacheTier::Warm, CacheTier::Hot] {
                if let Ok(entries) = cache_entries(&self.root.join("cache").join(tier.directory()))
                {
                    for entry in entries {
                        let freq = self.cache_frequency(&entry.digest);
                        candidates_map
                            .entry(entry.digest)
                            .and_modify(|(bytes, f, m)| {
                                *bytes = (*bytes).max(entry.bytes);
                                *f = (*f).max(freq);
                                *m = (*m).max(entry.modified);
                            })
                            .or_insert((entry.bytes, freq, entry.modified));
                    }
                }
            }

            let mut evictable: Vec<(Digest, u64, u8, SystemTime, bool)> = candidates_map
                .into_iter()
                .filter_map(|(digest, (bytes, freq, modified))| {
                    let is_protected_or_pinned =
                        protected.contains(&&digest) || pinned.contains(&digest);
                    let is_local_only = local_only_digests.contains(&digest);
                    if !mabox_core::fsm::checkpoint::can_evict_local_blob(
                        self.has_remote(),
                        is_local_only,
                        is_protected_or_pinned,
                    ) {
                        return None;
                    }
                    Some((
                        digest.clone(),
                        bytes,
                        freq,
                        modified,
                        template_protected.contains(&digest),
                    ))
                })
                .collect();

            // Evict cold non-template blobs before template-protected blobs,
            // breaking ties by GDSF score and modification time.
            evictable.sort_by(|left, right| {
                left.4
                    .cmp(&right.4)
                    .then_with(|| {
                        let left_score = u128::from(left.2) * u128::from(right.1.max(1));
                        let right_score = u128::from(right.2) * u128::from(left.1.max(1));
                        left_score.cmp(&right_score)
                    })
                    .then_with(|| left.3.cmp(&right.3))
            });

            for (digest, bytes, _, _, _) in evictable {
                if freed >= target_free_bytes {
                    break;
                }
                let _ = fs::remove_file(self.cache_path(CacheTier::Hot, &digest));
                let _ = fs::remove_file(self.cache_path(CacheTier::Warm, &digest));
                self.invalidate_verified(&digest);
                let _ = fs::remove_file(self.object_path(&digest));
                freed = freed.saturating_add(bytes);
            }
        }

        self.cached_nvme_bytes()
    }

    fn sync_shared_nvme_budget(&self, protected: &[&Digest]) {
        let Some(budget) = &self.nvme_budget else {
            return;
        };
        let used = self.cached_nvme_bytes();
        let effective_limit = budget.record_usage_and_reclaim(NvmeCacheDomain::LayerStore, used);
        if used > effective_limit {
            let new_used =
                self.evict_cache_bytes_for_budget(used.saturating_sub(effective_limit), protected);
            budget.set_usage_only(NvmeCacheDomain::LayerStore, new_used);
        }
    }

    fn record_cache_access(&self, digest: &Digest) {
        if let Ok(mut sketch) = self.cache_frequency.lock() {
            sketch.record(digest);
        }
    }

    fn cache_frequency(&self, digest: &Digest) -> u8 {
        self.cache_frequency
            .lock()
            .map_or(0, |sketch| sketch.estimate(digest))
    }

    fn record_lazy_cache_access(&self, digest: &Digest) {
        if let Ok(mut sketch) = self.lazy_cache_frequency.lock() {
            sketch.record(digest);
        }
    }

    fn lazy_cache_frequency(&self, digest: &Digest) -> u8 {
        self.lazy_cache_frequency
            .lock()
            .map_or(0, |sketch| sketch.estimate(digest))
    }

    fn writable_path(&self, owner: &str) -> PathBuf {
        self.root.join("writable").join(owner).join("rootfs.ext4")
    }

    /// Returns the writable rootfs path for a sandbox owner.
    #[must_use]
    pub fn writable_rootfs_path(&self, owner: &str) -> PathBuf {
        self.writable_path(owner)
    }

    fn manifest_path(&self, sandbox_id: &str, checkpoint_id: &str) -> PathBuf {
        self.root
            .join("manifests")
            .join(sandbox_id)
            .join(format!("{checkpoint_id}.json"))
    }

    fn pin_path(&self, owner: &str) -> PathBuf {
        self.root.join("pins").join(format!("{owner}.json"))
    }

    fn refs_path(&self) -> PathBuf {
        self.root.join("refs.json")
    }

    fn commit_object(temp: &Path, object: &Path) -> Result<(), StorageError> {
        match OpenOptions::new().write(true).open(object) {
            Ok(existing) => {
                // Refresh mtime on deduplication so concurrent lock-free `gc()`
                // passes treat the resurrected blob as freshly written.
                let _ = existing.set_modified(SystemTime::now());
                let _ = fs::remove_file(temp);
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) if object.is_file() => {
                let _ = fs::remove_file(temp);
                return Ok(());
            }
            Err(error) => return Err(StorageError::Io(error)),
        }
        let parent = object
            .parent()
            .ok_or_else(|| StorageError::InvalidPath(object.to_owned()))?;
        fs::create_dir_all(parent).map_err(StorageError::Io)?;
        fs::rename(temp, object).map_err(StorageError::Io)?;
        sync_parent(object)
    }

    fn promote_hot_without_eviction(&self, digest: &Digest) -> Result<(), StorageError> {
        let hot = self.cache_path(CacheTier::Hot, digest);
        if hot.is_file() {
            return Ok(());
        }
        let source = if self.cache_path(CacheTier::Warm, digest).is_file() {
            self.cache_path(CacheTier::Warm, digest)
        } else {
            self.object_path(digest)
        };
        copy_or_link_atomic(&source, &hot)
    }

    fn promote_hot(&self, digest: &Digest) -> Result<(), StorageError> {
        self.promote_hot_with_protected(digest, &[digest])
    }

    fn promote_hot_with_protected(
        &self,
        digest: &Digest,
        protected: &[&Digest],
    ) -> Result<(), StorageError> {
        if self.cache_path(CacheTier::Hot, digest).is_file() {
            return Ok(());
        }
        self.promote_hot_without_eviction(digest)?;
        let hot_capacity =
            self.nvme_budget
                .as_ref()
                .map_or(self.config.hot_cache_capacity_bytes, |budget| {
                    self.config
                        .hot_cache_capacity_bytes
                        .min(budget.total_capacity_bytes())
                });
        self.enforce_cache_capacity(CacheTier::Hot, hot_capacity, true, protected)?;
        self.sync_shared_nvme_budget(protected);
        Ok(())
    }

    fn load_pinned_digests(&self) -> Result<BTreeSet<Digest>, StorageError> {
        self.load_pinned_digests_at(SystemTime::now())
    }

    fn load_pinned_digests_at(&self, now: SystemTime) -> Result<BTreeSet<Digest>, StorageError> {
        let mut pinned = BTreeSet::new();
        for path in self.pin_paths()? {
            let bytes = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(StorageError::Io(error)),
            };
            let owner_pins: BTreeSet<Digest> =
                serde_json::from_slice(&bytes).map_err(StorageError::Json)?;
            pinned.extend(owner_pins);
        }
        {
            let upload_pins = self
                .upload_pinned_digests
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pinned.extend(upload_pins.keys().cloned());
        }
        if let Ok(pending_uploads) = self.list_pending_remote_uploads() {
            for pending in pending_uploads {
                pinned.extend(pending.blobs);
            }
        }
        let now_ms = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        if let Ok(entries) = fs::read_dir(self.migration_pins_dir()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(raw) = fs::read(&path)
                    && let Ok(lease) = serde_json::from_slice::<MigrationPinLease>(&raw)
                    && lease.expires_unix_ms > now_ms
                {
                    pinned.extend(lease.digests);
                }
            }
        }
        pinned.extend(self.load_active_exchange_pin_digests(now));
        Ok(pinned)
    }

    #[allow(clippy::too_many_lines)]
    fn enforce_cache_capacity(
        &self,
        tier: CacheTier,
        capacity: u64,
        demote_to_warm: bool,
        protected: &[&Digest],
    ) -> Result<(), StorageError> {
        let directory = self.root.join("cache").join(tier.directory());
        let mut entries = cache_entries(&directory)?;
        for entry in &mut entries {
            entry.frequency = self.cache_frequency(&entry.digest);
        }
        let mut total = entries.iter().map(|entry| entry.bytes).sum::<u64>();
        if total > capacity {
            let pinned = self.load_pinned_digests()?;
            let local_only_digests = if !demote_to_warm && self.has_remote() {
                self.load_local_only_manifest_digests()
            } else {
                BTreeSet::new()
            };
            let template_protected = self
                .template_protected_digests
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let in_flight_cutoff = SystemTime::now()
                .checked_sub(Duration::from_secs(5))
                .unwrap_or(UNIX_EPOCH);
            let is_protected = |digest: &Digest| protected.contains(&digest);
            // Evict the least useful bytes first. Protected and pinned blobs
            // retain absolute priority, followed by persistent Template /
            // Golden Snapshot blobs so one-shot sandbox images never thrash
            // hot templates even right after a worker restart. Within each
            // class, GDSF's frequency-per-physical-byte score keeps hot objects
            // ahead of cold ones. Creation time only breaks exact score ties.
            entries.sort_by(|left, right| {
                let left_class = (
                    is_protected(&left.digest),
                    pinned.contains(&left.digest) || local_only_digests.contains(&left.digest),
                    template_protected.contains(&left.digest),
                );
                let right_class = (
                    is_protected(&right.digest),
                    pinned.contains(&right.digest) || local_only_digests.contains(&right.digest),
                    template_protected.contains(&right.digest),
                );
                let class_order = left_class.cmp(&right_class);
                if class_order != std::cmp::Ordering::Equal {
                    return class_order;
                }
                let left_score = u128::from(left.frequency) * u128::from(right.bytes.max(1));
                let right_score = u128::from(right.frequency) * u128::from(left.bytes.max(1));
                left_score
                    .cmp(&right_score)
                    .then_with(|| left.modified.cmp(&right.modified))
            });
            for entry in entries {
                if total <= capacity {
                    break;
                }
                if demote_to_warm {
                    let warm_dest = self.cache_path(CacheTier::Warm, &entry.digest);
                    match copy_or_link_atomic(&entry.path, &warm_dest) {
                        Ok(()) => {}
                        Err(StorageError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                        }
                        Err(error) => return Err(error),
                    }
                }
                match fs::remove_file(&entry.path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(StorageError::Io(error)),
                }
                let protected_or_pinned = is_protected(&entry.digest)
                    || pinned.contains(&entry.digest)
                    || entry.modified > in_flight_cutoff
                    || self.cache_path(CacheTier::Hot, &entry.digest).is_file();
                if !demote_to_warm
                    && mabox_core::fsm::checkpoint::can_evict_local_blob(
                        self.has_remote(),
                        local_only_digests.contains(&entry.digest),
                        protected_or_pinned,
                    )
                {
                    self.invalidate_verified(&entry.digest);
                    match fs::remove_file(self.object_path(&entry.digest)) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(StorageError::Io(error)),
                    }
                }
                total = total.saturating_sub(entry.bytes);
            }
        }
        if demote_to_warm {
            let warm_capacity = self
                .nvme_budget
                .as_ref()
                .map_or(self.config.warm_cache_capacity_bytes, |budget| {
                    budget.total_capacity_bytes()
                });
            self.enforce_cache_capacity(CacheTier::Warm, warm_capacity, false, protected)?;
        }
        Ok(())
    }

    fn clean_cache(&self) -> Result<(), StorageError> {
        for tier in [CacheTier::Hot, CacheTier::Warm] {
            for entry in cache_entries(&self.root.join("cache").join(tier.directory()))? {
                if !self.object_path(&entry.digest).is_file() {
                    match fs::remove_file(entry.path) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(StorageError::Io(error)),
                    }
                }
            }
        }
        let hot_capacity =
            self.nvme_budget
                .as_ref()
                .map_or(self.config.hot_cache_capacity_bytes, |budget| {
                    self.config
                        .hot_cache_capacity_bytes
                        .min(budget.total_capacity_bytes())
                });
        self.enforce_cache_capacity(CacheTier::Hot, hot_capacity, true, &[])?;
        self.sync_shared_nvme_budget(&[]);
        Ok(())
    }

    fn clean_lazy_cache(&self, refs: &RefIndex, cutoff: SystemTime) -> Result<(), StorageError> {
        let guard = self.lazy_memory_cache.pin();
        let mut live_paths = BTreeSet::new();
        let mut evict_keys = Vec::new();
        let mut grace_candidates = Vec::new();
        let mut retained_bytes = 0_u64;
        for (digest, entry) in &guard {
            let keep_by_ref = refs.blobs.contains_key(digest);
            let keep_by_grace = fs::metadata(&entry.cache_path)
                .and_then(|meta| meta.modified())
                .is_ok_and(|modified| modified > cutoff);
            let physical_bytes = fs::metadata(&entry.cache_path)
                .map_or_default(|metadata| physical_file_bytes(&metadata));
            if keep_by_ref {
                live_paths.insert(entry.cache_path.clone());
                retained_bytes = retained_bytes.saturating_add(physical_bytes);
            } else if keep_by_grace {
                grace_candidates.push((
                    digest.clone(),
                    entry.cache_path.clone(),
                    physical_bytes,
                    self.lazy_cache_frequency(digest),
                ));
            } else {
                evict_keys.push(digest.clone());
            }
        }

        // Recent lazy restores get a grace period, but an unusual burst of
        // large sparse files must not consume the whole warm-cache budget.
        // Keep the hottest bytes first, with the same frequency-per-physical-
        // byte score used by the CAS tiers. Referenced manifests always win.
        grace_candidates.sort_by(|left, right| {
            let left_score = u128::from(left.3) * u128::from(right.2.max(1));
            let right_score = u128::from(right.3) * u128::from(left.2.max(1));
            right_score
                .cmp(&left_score)
                .then_with(|| left.2.cmp(&right.2))
        });
        for (digest, path, bytes, _) in grace_candidates {
            if retained_bytes.saturating_add(bytes) <= self.config.warm_cache_capacity_bytes {
                live_paths.insert(path);
                retained_bytes = retained_bytes.saturating_add(bytes);
            } else {
                evict_keys.push(digest);
            }
        }
        for digest in evict_keys {
            if let Some(removed) = guard.remove(&digest) {
                removed.cancel_background_prefetch();
            }
        }
        drop(guard);

        let lazy_dir = self.root.join("cache/lazy");
        if lazy_dir.is_dir() {
            for entry in fs::read_dir(&lazy_dir).map_err(StorageError::Io)? {
                let path = entry.map_err(StorageError::Io)?.path();
                if !path.is_file() || live_paths.contains(&path) {
                    continue;
                }
                let modified = match fs::metadata(&path).and_then(|meta| meta.modified()) {
                    Ok(modified) => modified,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(StorageError::Io(error)),
                };
                if modified <= cutoff {
                    match fs::remove_file(&path) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(StorageError::Io(error)),
                    }
                }
            }
        }
        Ok(())
    }

    fn manifest_paths(&self) -> Result<Vec<PathBuf>, StorageError> {
        let root = self.root.join("manifests");
        let mut paths = Vec::new();
        if !root.is_dir() {
            return Ok(paths);
        }
        for owner in fs::read_dir(root).map_err(StorageError::Io)? {
            let owner = owner.map_err(StorageError::Io)?.path();
            if !owner.is_dir() {
                continue;
            }
            for entry in fs::read_dir(owner).map_err(StorageError::Io)? {
                let path = entry.map_err(StorageError::Io)?.path();
                if path
                    .extension()
                    .is_some_and(|extension| extension == "json")
                {
                    paths.push(path);
                }
            }
        }
        Ok(paths)
    }

    fn pin_paths(&self) -> Result<Vec<PathBuf>, StorageError> {
        let root = self.root.join("pins");
        if !root.is_dir() {
            return Ok(Vec::new());
        }
        Ok(fs::read_dir(root)
            .map_err(StorageError::Io)?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            })
            .collect())
    }

    fn object_paths(&self) -> Result<Vec<PathBuf>, StorageError> {
        let root = self.root.join("objects/sha256");
        let mut paths = Vec::new();
        if !root.is_dir() {
            return Ok(paths);
        }
        for prefix in fs::read_dir(root).map_err(StorageError::Io)? {
            let prefix = prefix.map_err(StorageError::Io)?.path();
            if !prefix.is_dir() {
                continue;
            }
            for entry in fs::read_dir(prefix).map_err(StorageError::Io)? {
                let path = entry.map_err(StorageError::Io)?.path();
                if path.is_file() {
                    paths.push(path);
                }
            }
        }
        Ok(paths)
    }
}

fn object_path_under(storage_root: &Path, digest: &Digest) -> Option<PathBuf> {
    if digest.0.len() != DIGEST_HEX_BYTES {
        return None;
    }
    Some(
        storage_root
            .join("objects/sha256")
            .join(&digest.0[..2])
            .join(&digest.0[2..]),
    )
}

fn object_exists_under(storage_root: &Path, digest: &Digest) -> bool {
    object_path_under(storage_root, digest).is_some_and(|path| path.is_file())
}

fn checkpoint_eager_blobs_local(storage_root: &Path, manifest: &CheckpointManifest) -> bool {
    if !object_exists_under(storage_root, &manifest.vm_state.digest) {
        return false;
    }
    if let Some(delta) = &manifest.writable_delta {
        if !object_exists_under(storage_root, &manifest.base_layer.digest) {
            return false;
        }
        if let Some(packed) = &delta.packed_blob
            && !object_exists_under(storage_root, &packed.digest)
        {
            return false;
        }
    } else if !object_exists_under(storage_root, &manifest.writable_layer.digest) {
        return false;
    }
    for layer in &manifest.memory_layers {
        if let Some(packed) = &layer.packed_blob {
            if !object_exists_under(storage_root, &packed.digest) {
                return false;
            }
        } else {
            for chunk in &layer.chunks {
                if !object_exists_under(storage_root, &chunk.blob.digest) {
                    return false;
                }
            }
        }
    }
    true
}

fn scan_local_checkpoint_affinity(
    storage_root: &Path,
) -> (Vec<(SystemTime, String)>, BTreeSet<String>) {
    let mut cp_entries: Vec<(SystemTime, String)> = Vec::new();
    let mut manifest_base_digests: BTreeSet<String> = BTreeSet::new();
    let manifests_root = storage_root.join("manifests");
    let Ok(owners) = fs::read_dir(&manifests_root) else {
        return (cp_entries, manifest_base_digests);
    };
    for owner_entry in owners.flatten() {
        let owner_dir = owner_entry.path();
        if !owner_dir.is_dir() {
            continue;
        }
        let Ok(files) = fs::read_dir(&owner_dir) else {
            continue;
        };
        for file_entry in files.flatten() {
            let path = file_entry.path();
            if path.extension().is_none_or(|ext| ext != "json") {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let Ok(manifest) = serde_json::from_slice::<CheckpointManifest>(&bytes) else {
                continue;
            };
            if !checkpoint_eager_blobs_local(storage_root, &manifest) {
                continue;
            }
            let modified = fs::metadata(&path)
                .and_then(|meta| meta.modified())
                .unwrap_or(UNIX_EPOCH);
            cp_entries.push((
                modified,
                format!("cp:{}/{}", manifest.sandbox_id, manifest.checkpoint_id),
            ));
            if object_exists_under(storage_root, &manifest.base_layer.digest) {
                manifest_base_digests.insert(manifest.base_layer.digest.0.clone());
            }
        }
    }
    (cp_entries, manifest_base_digests)
}

fn scan_local_cas_affinity(
    storage_root: &Path,
    manifest_base_digests: &BTreeSet<String>,
) -> Vec<(bool, SystemTime, u64, String)> {
    let mut cas_map: BTreeMap<String, (bool, SystemTime, u64)> = BTreeMap::new();
    for tier_dir in [
        storage_root.join("cache/hot"),
        storage_root.join("cache/warm"),
    ] {
        let Ok(entries) = fs::read_dir(&tier_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                continue;
            };
            let Ok(digest) = Digest::parse(name) else {
                continue;
            };
            let Some(obj_path) = object_path_under(storage_root, &digest) else {
                continue;
            };
            let Ok(meta) = fs::metadata(&obj_path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let bytes = meta.len();
            let modified = fs::metadata(entry.path())
                .and_then(|m| m.modified())
                .or_else(|_| meta.modified())
                .unwrap_or(UNIX_EPOCH);
            let is_priority =
                manifest_base_digests.contains(&digest.0) || bytes >= AFFINITY_LARGE_BLOB_MIN_BYTES;
            cas_map
                .entry(digest.0)
                .and_modify(|existing| {
                    existing.0 |= is_priority;
                    if modified > existing.1 {
                        existing.1 = modified;
                    }
                    if bytes > existing.2 {
                        existing.2 = bytes;
                    }
                })
                .or_insert((is_priority, modified, bytes));
        }
    }
    for base_hex in manifest_base_digests {
        if cas_map.contains_key(base_hex) {
            continue;
        }
        if let Ok(digest) = Digest::parse(base_hex.clone())
            && let Some(obj_path) = object_path_under(storage_root, &digest)
            && let Ok(meta) = fs::metadata(&obj_path)
            && meta.is_file()
        {
            let modified = meta.modified().unwrap_or(UNIX_EPOCH);
            cas_map.insert(digest.0, (true, modified, meta.len()));
        }
    }
    cas_map
        .into_iter()
        .map(|(hex, (priority, modified, bytes))| (priority, modified, bytes, format!("cas:{hex}")))
        .collect()
}

/// Lock-free filesystem scan of a [`LayerStore`] root returning up to
/// `max_entries` sorted, deduplicated affinity keys (`cp:<sandbox>/<id>` for
/// locally ready checkpoints/Golden Snapshots and `cas:<sha256>` for cached
/// base blobs).
///
/// Safe to invoke concurrently with active sandboxes and template builds
/// without acquiring any runtime shard locks.
#[must_use]
pub fn scan_cached_affinity_keys(storage_root: &Path, max_entries: usize) -> Vec<String> {
    if max_entries == 0 || !storage_root.is_dir() {
        return Vec::new();
    }

    let (mut cp_entries, mut manifest_base_digests) = scan_local_checkpoint_affinity(storage_root);
    // Include active pinned exchange pack blobs as priority CAS affinity keys
    // so even small packs (< 1 MiB) are advertised via heartbeat `cached_artifacts`.
    if let Ok(entries) = fs::read_dir(storage_root.join("exchange_pins")) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read(&path)
                && let Ok(lease) = serde_json::from_slice::<ExchangePinLease>(&raw)
                && lease.expires_unix_ms.is_none_or(|exp| exp > now_ms)
            {
                for digest in lease.digests {
                    if object_exists_under(storage_root, &digest) {
                        manifest_base_digests.insert(digest.0);
                    }
                }
            }
        }
    }
    let mut cas_entries = scan_local_cas_affinity(storage_root, &manifest_base_digests);

    cp_entries.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    cas_entries.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| right.1.cmp(&left.1))
            .then_with(|| right.2.cmp(&left.2))
            .then_with(|| left.3.cmp(&right.3))
    });

    let cas_reserved = cas_entries.len().min(max_entries / 2);
    let cp_budget = max_entries.saturating_sub(cas_reserved);
    let taken_cp = cp_entries.len().min(cp_budget);
    let cas_budget = max_entries.saturating_sub(taken_cp);

    let mut out = Vec::with_capacity(taken_cp + cas_entries.len().min(cas_budget));
    out.extend(cp_entries.into_iter().take(taken_cp).map(|(_, key)| key));
    out.extend(
        cas_entries
            .into_iter()
            .take(cas_budget)
            .map(|(_, _, _, key)| key),
    );
    out.sort();
    out.dedup();
    out
}

fn emit_checkpoint_timing(sandbox_id: &str, checkpoint_id: &str, phase: &str, elapsed: Duration) {
    if std::env::var_os("MABOX_CHECKPOINT_TIMING").is_some() {
        eprintln!(
            "mabox_checkpoint_timing sandbox_id={sandbox_id} checkpoint_id={checkpoint_id} phase={phase} elapsed_ms={}",
            elapsed.as_secs_f64() * 1000.0
        );
    }
}

fn emit_disk_clone_timing(outcome: DiskCloneOutcome, elapsed: Duration) {
    if std::env::var_os("MABOX_CHECKPOINT_TIMING").is_some() {
        eprintln!(
            "mabox_disk_clone mode={} bytes={} elapsed_ms={}",
            outcome.mode.as_str(),
            outcome.bytes,
            elapsed.as_secs_f64() * 1000.0
        );
    }
}

impl ArtifactBackend for LayerStore {
    fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
        let blob = self.put_file(source)?;
        if blob.digest != *digest {
            return Err(StorageError::CorruptBlob {
                expected: digest.clone(),
                actual: blob.digest,
            });
        }
        Ok(blob)
    }

    fn fetch_blob(&self, digest: &Digest, destination: &Path) -> Result<BlobRef, StorageError> {
        self.materialize(digest, destination)?;
        self.verify(digest)
    }

    fn supports_range_fetch(&self) -> bool {
        true
    }

    fn fetch_blob_range(
        &self,
        digest: &Digest,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, StorageError> {
        let object = self.object_path(digest);
        let path = if object.is_file() {
            object
        } else {
            self.resolve_unlocked(digest)?
        };
        let file = File::open(&path).map_err(StorageError::Io)?;
        let file_len = file.metadata().map_err(StorageError::Io)?.len();
        let end = offset
            .checked_add(length)
            .ok_or_else(|| StorageError::Backend("blob range offset overflow".into()))?;
        if end > file_len {
            return Err(StorageError::Backend(format!(
                "blob range [{offset}..{end}) exceeds blob length {file_len} for {digest}"
            )));
        }
        if length == 0 {
            return Ok(Vec::new());
        }
        let expected_len = usize::try_from(length)
            .map_err(|_| StorageError::Backend("blob range length exceeds usize".into()))?;
        let mut buf = vec![0_u8; expected_len];
        #[cfg(unix)]
        file.read_exact_at(&mut buf, offset)
            .map_err(StorageError::Io)?;
        #[cfg(not(unix))]
        {
            let mut file = file;
            file.seek(SeekFrom::Start(offset))
                .map_err(StorageError::Io)?;
            file.read_exact(&mut buf).map_err(StorageError::Io)?;
        }
        Ok(buf)
    }

    fn publish_manifest(&self, manifest: &CheckpointManifest) -> Result<(), StorageError> {
        validate_component(&manifest.sandbox_id)?;
        validate_component(&manifest.checkpoint_id)?;
        let path = self.manifest_path(&manifest.sandbox_id, &manifest.checkpoint_id);
        write_atomic(
            &path,
            &serde_json::to_vec_pretty(manifest).map_err(StorageError::Json)?,
        )
    }

    fn remove_blob(&self, digest: &Digest) -> Result<(), StorageError> {
        self.invalidate_verified(digest);
        match fs::remove_file(self.object_path(digest)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(StorageError::Io(error)),
        }
    }

    fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
        self.object_paths()?
            .into_iter()
            .map(|path| {
                let digest = digest_from_object_path(&path)?;
                let bytes = fs::metadata(path).map_err(StorageError::Io)?.len();
                Ok(BlobRef { digest, bytes })
            })
            .collect()
    }

    fn fetch_manifest(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
    ) -> Result<CheckpointManifest, StorageError> {
        self.load_checkpoint(sandbox_id, checkpoint_id)
    }

    fn remove_manifest(&self, sandbox_id: &str, checkpoint_id: &str) -> Result<(), StorageError> {
        self.remove_checkpoint(sandbox_id, checkpoint_id)
    }

    fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
        self.manifest_paths()?
            .into_iter()
            .map(|path| {
                serde_json::from_slice(&fs::read(path).map_err(StorageError::Io)?)
                    .map_err(StorageError::Json)
            })
            .collect()
    }
}

#[derive(Clone, Copy, Debug)]
enum CacheTier {
    Hot,
    Warm,
}

impl CacheTier {
    fn directory(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Warm => "warm",
        }
    }
}

#[derive(Clone, Debug)]
struct CacheEntry {
    digest: Digest,
    path: PathBuf,
    bytes: u64,
    modified: SystemTime,
    frequency: u8,
}

/// Copies `reader` into `output` while leaving all-zero 64 KiB chunks as sparse
/// filesystem holes so large sparse disk images (e.g. 16 GiB ext4 rootfs blobs)
/// retain their physical sparsity after remote object-store decompression.
fn copy_sparse<R: Read>(reader: &mut R, output: &mut File) -> io::Result<u64> {
    const CHUNK_BYTES: usize = 64 * 1024;
    let mut buf = vec![0_u8; CHUNK_BYTES];
    let mut offset = 0_u64;
    let mut pending_hole = false;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if buf[..n].iter().all(|&b| b == 0) {
            offset = offset.checked_add(n as u64).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "sparse copy length overflow")
            })?;
            pending_hole = true;
        } else {
            if pending_hole {
                output.seek(SeekFrom::Start(offset))?;
                pending_hole = false;
            }
            output.write_all(&buf[..n])?;
            offset = offset.checked_add(n as u64).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "sparse copy length overflow")
            })?;
        }
    }
    if pending_hole {
        output.set_len(offset)?;
    }
    Ok(offset)
}

/// Returns the physical disk footprint of a cached blob (`st_blocks * 512`,
/// capped at logical length) so sparse rootfs/memory images do not trigger
/// spurious cache eviction against `warm_cache_capacity_bytes` / `hot_cache_capacity_bytes`.
fn physical_file_bytes(metadata: &fs::Metadata) -> u64 {
    let logical = metadata.len();
    #[cfg(unix)]
    {
        let blocks = metadata.blocks();
        if blocks > 0 || logical > 64 * 1024 {
            return blocks.saturating_mul(512).min(logical);
        }
    }
    logical
}

fn cache_entries(directory: &Path) -> Result<Vec<CacheEntry>, StorageError> {
    if !directory.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(directory).map_err(StorageError::Io)? {
        let path = entry.map_err(StorageError::Io)?.path();
        if !path.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| StorageError::InvalidPath(path.clone()))?;
        let Ok(digest) = Digest::parse(name) else {
            continue;
        };
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(StorageError::Io(error)),
        };
        entries.push(CacheEntry {
            digest,
            path,
            bytes: physical_file_bytes(&metadata),
            modified: metadata.modified().map_err(StorageError::Io)?,
            frequency: 0,
        });
    }
    Ok(entries)
}

fn digest_from_object_path(path: &Path) -> Result<Digest, StorageError> {
    let prefix = path
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .ok_or_else(|| StorageError::InvalidPath(path.to_owned()))?;
    let rest = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| StorageError::InvalidPath(path.to_owned()))?;
    Digest::parse(format!("{prefix}{rest}"))
}

fn validate_component(component: &str) -> Result<(), StorageError> {
    if component.is_empty()
        || component == "."
        || component == ".."
        || component.contains('/')
        || component.contains('\\')
    {
        return Err(StorageError::InvalidPathComponent(component.to_owned()));
    }
    Ok(())
}

fn validate_object_key(key: &str) -> Result<(), StorageError> {
    if key.is_empty() || key.starts_with('/') || key.contains('\0') {
        return Err(StorageError::InvalidObjectKey(key.to_owned()));
    }
    for component in key.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(StorageError::InvalidObjectKey(key.to_owned()));
        }
    }
    Ok(())
}

fn validate_object_key_prefix(prefix: &str) -> Result<(), StorageError> {
    if prefix.is_empty() {
        return Ok(());
    }
    validate_object_key(prefix.trim_end_matches('/'))
}

fn list_files(root: &Path, directory: &Path, keys: &mut Vec<String>) -> Result<(), StorageError> {
    if !directory.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(directory).map_err(StorageError::Io)? {
        let path = entry.map_err(StorageError::Io)?.path();
        if path.is_dir() {
            list_files(root, &path, keys)?;
        } else if path.is_file() {
            let relative = path
                .strip_prefix(root)
                .map_err(|_| StorageError::InvalidPath(path.clone()))?
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/");
            keys.push(relative);
        }
    }
    Ok(())
}

fn file_blob_ref(source: &Path) -> Result<BlobRef, StorageError> {
    let metadata = fs::symlink_metadata(source).map_err(StorageError::Io)?;
    if !metadata.file_type().is_file() {
        return Err(StorageError::SourceNotRegularFile(source.to_owned()));
    }
    let mut file = File::open(source).map_err(StorageError::Io)?;
    let (digest, bytes) = with_io_buf(|buffer| {
        let mut hasher = Sha256::new();
        let mut bytes = 0_u64;
        loop {
            let read = file.read(buffer).map_err(StorageError::Io)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            bytes = bytes.saturating_add(read as u64);
        }
        Ok::<_, StorageError>((Digest(hex_encode(&hasher.finalize())), bytes))
    })?;
    Ok(BlobRef { digest, bytes })
}

/// Returns allocated data ranges for a sparse file.
///
/// Linux and macOS expose `SEEK_DATA`/`SEEK_HOLE` through `lseek`. Filesystems
/// that do not implement the pair reject the incremental path, preserving the
/// full snapshot fallback instead of mistaking zero-filled holes for dirty
/// guest pages.
#[cfg(unix)]
fn sparse_ranges(file: &File, logical_bytes: u64) -> Result<Vec<(u64, u64)>, StorageError> {
    if logical_bytes == 0 {
        return Ok(Vec::new());
    }
    let mut offset = 0_u64;
    let mut ranges = Vec::new();
    loop {
        let seek_offset = i64::try_from(offset)
            .map_err(|_| StorageError::Backend("sparse file offset exceeds i64".into()))?;
        let data = match lseek(file, seek_offset, Whence::SeekData) {
            Ok(value) => u64::try_from(value).map_err(|_| {
                StorageError::Backend("filesystem returned a negative data offset".into())
            })?,
            Err(Errno::ENXIO) => break,
            Err(error) => {
                return Err(StorageError::Backend(format!(
                    "filesystem does not expose sparse memory ranges: {error}"
                )));
            }
        };
        if data >= logical_bytes {
            break;
        }
        let hole_offset = i64::try_from(data)
            .map_err(|_| StorageError::Backend("sparse file offset exceeds i64".into()))?;
        let hole = match lseek(file, hole_offset, Whence::SeekHole) {
            Ok(value) => u64::try_from(value)
                .map_err(|_| {
                    StorageError::Backend("filesystem returned a negative hole offset".into())
                })?
                .min(logical_bytes),
            Err(error) => {
                return Err(StorageError::Backend(format!(
                    "filesystem does not expose sparse memory holes: {error}"
                )));
            }
        };
        if hole > data {
            ranges.push((data, hole - data));
        }
        if hole >= logical_bytes {
            break;
        }
        offset = hole;
    }
    Ok(ranges)
}

#[cfg(not(unix))]
fn sparse_ranges(_file: &File, logical_bytes: u64) -> Result<Vec<(u64, u64)>, StorageError> {
    if logical_bytes == 0 {
        return Ok(Vec::new());
    }
    Err(StorageError::Backend(
        "filesystem does not expose SEEK_DATA/SEEK_HOLE sparse memory ranges on this platform"
            .into(),
    ))
}

fn temporary_file(prefix: &str) -> Result<PathBuf, StorageError> {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        ".mabox-{prefix}-{}-{counter}.tmp",
        std::process::id()
    ));
    File::create(&path).map_err(StorageError::Io)?;
    Ok(path)
}

struct FileBlockDiff {
    ranges: Vec<(u64, u64)>,
    dirty_bytes: u64,
}

/// Computes the block-aligned, coalesced union of allocated data extents across
/// `base_file` and `writable_file` via `SEEK_DATA`/`SEEK_HOLE`.
///
/// Any region that is a sparse hole in BOTH files is guaranteed all-zero on both
/// sides and can be skipped without reading a single byte. Falls back to the
/// full `[0, total_bytes)` span when the filesystem does not expose sparse ranges.
fn sparse_union_block_spans(
    base_file: &File,
    writable_file: &File,
    total_bytes: u64,
    block_bytes: u32,
) -> Vec<(u64, u64)> {
    if total_bytes == 0 {
        return Vec::new();
    }
    let Ok(base_ranges) = sparse_ranges(base_file, total_bytes) else {
        return vec![(0, total_bytes)];
    };
    let Ok(writable_ranges) = sparse_ranges(writable_file, total_bytes) else {
        return vec![(0, total_bytes)];
    };
    let block = u64::from(block_bytes.max(1));
    let mut intervals: Vec<(u64, u64)> =
        Vec::with_capacity(base_ranges.len().saturating_add(writable_ranges.len()));
    for (start, len) in base_ranges.into_iter().chain(writable_ranges) {
        if len == 0 || start >= total_bytes {
            continue;
        }
        let end_raw = start.saturating_add(len).min(total_bytes);
        let aligned_start = (start / block) * block;
        let aligned_end = end_raw
            .div_ceil(block)
            .saturating_mul(block)
            .min(total_bytes);
        if aligned_end > aligned_start {
            intervals.push((aligned_start, aligned_end));
        }
    }
    if intervals.is_empty() {
        return Vec::new();
    }
    intervals.sort_unstable_by_key(|&(start, _)| start);
    let mut coalesced: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = coalesced.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            coalesced.push((start, end));
        }
    }
    coalesced
}

/// One verified on-disk physical extent returned by Linux `FS_IOC_FIEMAP`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PhysicalExtent {
    logical: u64,
    physical: u64,
    length: u64,
}

/// Queries verified, synced on-disk extents via Linux `FS_IOC_FIEMAP`.
///
/// Extents with uncertain, delayed-allocation, inline, encoded, unaligned,
/// unwritten, or synthetic-merged flags are excluded so callers never skip
/// extents whose physical offsets are not provably identical on disk.
/// Returns `None` if the underlying filesystem does not support `FIEMAP`.
#[cfg(target_os = "linux")]
fn query_fiemap_extents(file: &File) -> Option<Vec<PhysicalExtent>> {
    use fiemap::{Fiemap, FiemapExtentFlags};

    let unsafe_flags = FiemapExtentFlags::UNKNOWN
        | FiemapExtentFlags::DELALLOC
        | FiemapExtentFlags::ENCODED
        | FiemapExtentFlags::DATA_ENCRYPTED
        | FiemapExtentFlags::NOT_ALIGNED
        | FiemapExtentFlags::DATA_INLINE
        | FiemapExtentFlags::DATA_TAIL
        | FiemapExtentFlags::UNWRITTEN
        | FiemapExtentFlags::MERGED;

    // Flush delayed-allocation pages once up front instead of passing FIEMAP_FLAG_SYNC
    // on every 8-extent ioctl page.
    let _ = file.sync_data();

    let mut extents = Vec::new();
    for item in Fiemap::new(file) {
        let ext = item.ok()?;
        if ext.fe_length == 0 || ext.fe_flags.intersects(unsafe_flags) {
            continue;
        }
        extents.push(PhysicalExtent {
            logical: ext.fe_logical,
            physical: ext.fe_physical,
            length: ext.fe_length,
        });
    }
    Some(extents)
}

/// Computes block-aligned `[start, end)` intervals where `base` and `writable`
/// map to the exact same physical block range on the same block device.
///
/// Coalesces contiguous identical physical runs before shrinking inward to
/// `block_bytes` boundaries so partially shared blocks are conservatively kept
/// for byte-by-byte comparison.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn shared_physical_spans(
    base: &[PhysicalExtent],
    writable: &[PhysicalExtent],
    total_bytes: u64,
    block_bytes: u32,
) -> Vec<(u64, u64)> {
    if total_bytes == 0 || base.is_empty() || writable.is_empty() {
        return Vec::new();
    }
    let mut base_sorted = base.to_vec();
    let mut writ_sorted = writable.to_vec();
    base_sorted.sort_unstable_by_key(|e| e.logical);
    writ_sorted.sort_unstable_by_key(|e| e.logical);

    let mut raw_shared: Vec<(u64, u64)> = Vec::new();
    let (mut bi, mut wi) = (0_usize, 0_usize);
    while bi < base_sorted.len() && wi < writ_sorted.len() {
        let b = base_sorted[bi];
        let w = writ_sorted[wi];
        let b_end = b.logical.saturating_add(b.length).min(total_bytes);
        let w_end = w.logical.saturating_add(w.length).min(total_bytes);
        if b.logical >= total_bytes || w.logical >= total_bytes {
            break;
        }
        let lo = b.logical.max(w.logical);
        let hi = b_end.min(w_end);
        if lo < hi {
            let b_phys = b.physical.checked_add(lo - b.logical);
            let w_phys = w.physical.checked_add(lo - w.logical);
            if b_phys.is_some() && b_phys == w_phys {
                if let Some(last) = raw_shared.last_mut()
                    && lo <= last.1
                {
                    last.1 = last.1.max(hi);
                } else {
                    raw_shared.push((lo, hi));
                }
            }
        }
        if b_end <= w_end {
            bi += 1;
        } else {
            wi += 1;
        }
    }

    let block = u64::from(block_bytes.max(1));
    let mut aligned: Vec<(u64, u64)> = Vec::with_capacity(raw_shared.len());
    for (start, end) in raw_shared {
        let aligned_start = start.div_ceil(block).saturating_mul(block);
        let aligned_end = (end / block).saturating_mul(block);
        if aligned_end > aligned_start {
            aligned.push((aligned_start, aligned_end));
        }
    }
    aligned
}

/// Subtracts sorted, disjoint `skip` intervals from sorted, disjoint `spans`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn subtract_spans(spans: &[(u64, u64)], skip: &[(u64, u64)]) -> Vec<(u64, u64)> {
    if spans.is_empty() || skip.is_empty() {
        return spans.to_vec();
    }
    let mut out = Vec::with_capacity(spans.len());
    let mut si = 0_usize;
    for &(mut cur_start, cur_end) in spans {
        if cur_start >= cur_end {
            continue;
        }
        while si < skip.len() && skip[si].1 <= cur_start {
            si += 1;
        }
        let mut idx = si;
        while idx < skip.len() && skip[idx].0 < cur_end {
            let (sk_start, sk_end) = skip[idx];
            if sk_start > cur_start {
                out.push((cur_start, sk_start.min(cur_end)));
            }
            if sk_end >= cur_end {
                cur_start = cur_end;
                break;
            }
            cur_start = cur_start.max(sk_end);
            idx += 1;
        }
        if cur_start < cur_end {
            out.push((cur_start, cur_end));
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn prune_fiemap_shared_spans(
    base_file: &File,
    writable_file: &File,
    spans: Vec<(u64, u64)>,
    total_bytes: u64,
    block_bytes: u32,
) -> Vec<(u64, u64)> {
    if spans.is_empty() {
        return spans;
    }
    let (Ok(base_meta), Ok(writ_meta)) = (base_file.metadata(), writable_file.metadata()) else {
        return spans;
    };
    // Physical offsets are only comparable when both files reside on the exact same device.
    if base_meta.dev() != writ_meta.dev() {
        return spans;
    }
    let (Some(base_extents), Some(writ_extents)) = (
        query_fiemap_extents(base_file),
        query_fiemap_extents(writable_file),
    ) else {
        return spans;
    };
    let shared = shared_physical_spans(&base_extents, &writ_extents, total_bytes, block_bytes);
    subtract_spans(&spans, &shared)
}

#[cfg(not(target_os = "linux"))]
fn prune_fiemap_shared_spans(
    _base_file: &File,
    _writable_file: &File,
    spans: Vec<(u64, u64)>,
    _total_bytes: u64,
    _block_bytes: u32,
) -> Vec<(u64, u64)> {
    spans
}

/// Stream-compares `base_file` and `writable_file` in paired chunks at
/// `block_bytes` granularity across their non-shared sparse data union,
/// skipping regions that are sparse holes in both files or provably share the
/// exact same on-disk physical extents via Linux `FS_IOC_FIEMAP` (XFS/Btrfs reflink).
///
/// Returns `Ok(None)` as soon as `dirty_bytes` exceeds `max_delta_bytes`.
fn diff_files_by_block(
    base_file: &mut File,
    writable_file: &mut File,
    total_bytes: u64,
    block_bytes: u32,
    max_delta_bytes: u64,
) -> Result<Option<FileBlockDiff>, StorageError> {
    let sparse_spans = sparse_union_block_spans(base_file, writable_file, total_bytes, block_bytes);
    let spans = prune_fiemap_shared_spans(
        base_file,
        writable_file,
        sparse_spans,
        total_bytes,
        block_bytes,
    );
    if spans.is_empty() {
        return Ok(Some(FileBlockDiff {
            ranges: Vec::new(),
            dirty_bytes: 0,
        }));
    }

    let mut base_buf = vec![0_u8; DISK_DELTA_COMPARE_CHUNK_BYTES];
    let mut writable_buf = vec![0_u8; DISK_DELTA_COMPARE_CHUNK_BYTES];
    let block_size = block_bytes as usize;
    let mut dirty_bytes = 0_u64;
    let mut ranges: Vec<(u64, u64)> = Vec::new();

    for (span_start, span_end) in spans {
        base_file
            .seek(SeekFrom::Start(span_start))
            .map_err(StorageError::Io)?;
        writable_file
            .seek(SeekFrom::Start(span_start))
            .map_err(StorageError::Io)?;

        let mut offset = span_start;
        while offset < span_end {
            let remaining = span_end - offset;
            let chunk_len = usize::try_from(remaining.min(DISK_DELTA_COMPARE_CHUNK_BYTES as u64))
                .unwrap_or(DISK_DELTA_COMPARE_CHUNK_BYTES);
            base_file
                .read_exact(&mut base_buf[..chunk_len])
                .map_err(StorageError::Io)?;
            writable_file
                .read_exact(&mut writable_buf[..chunk_len])
                .map_err(StorageError::Io)?;

            let mut pos = 0_usize;
            while pos < chunk_len {
                let step = (chunk_len - pos).min(block_size);
                if base_buf[pos..pos + step] != writable_buf[pos..pos + step] {
                    let block_offset = offset + pos as u64;
                    let block_len = step as u64;
                    dirty_bytes = dirty_bytes.checked_add(block_len).ok_or_else(|| {
                        StorageError::Backend("disk delta dirty byte count overflow".into())
                    })?;
                    if dirty_bytes > max_delta_bytes {
                        return Ok(None);
                    }
                    if let Some(last) = ranges.last_mut()
                        && last.0 + last.1 == block_offset
                    {
                        last.1 += block_len;
                    } else {
                        ranges.push((block_offset, block_len));
                    }
                }
                pos += step;
            }
            offset += chunk_len as u64;
        }
    }

    Ok(Some(FileBlockDiff {
        ranges,
        dirty_bytes,
    }))
}

fn validate_memory_layer(
    layer: &MemoryLayerRef,
    expected_logical_bytes: u64,
) -> Result<(), StorageError> {
    if layer.logical_bytes != expected_logical_bytes {
        return Err(StorageError::Backend(format!(
            "memory layer length {} does not match base memory length {expected_logical_bytes}",
            layer.logical_bytes
        )));
    }
    if let Some(packed) = &layer.packed_blob {
        for chunk in &layer.chunks {
            let logical_end = chunk
                .offset_bytes
                .checked_add(chunk.blob.bytes)
                .ok_or_else(|| StorageError::Backend("memory chunk offset overflow".into()))?;
            if logical_end > layer.logical_bytes {
                return Err(StorageError::Backend(
                    "memory chunk extends past logical memory".into(),
                ));
            }
            if chunk.blob.digest != packed.digest {
                return Err(StorageError::Backend(format!(
                    "packed memory chunk digest {} does not match layer packed_blob digest {}",
                    chunk.blob.digest, packed.digest
                )));
            }
            let slice_end = chunk
                .blob_offset_bytes
                .checked_add(chunk.blob.bytes)
                .ok_or_else(|| {
                    StorageError::Backend("packed memory chunk blob offset overflow".into())
                })?;
            if slice_end > packed.bytes {
                return Err(StorageError::Backend(format!(
                    "packed memory chunk slice [{}..{slice_end}) exceeds packed blob length {}",
                    chunk.blob_offset_bytes, packed.bytes
                )));
            }
        }
    } else {
        for chunk in &layer.chunks {
            let logical_end = chunk
                .offset_bytes
                .checked_add(chunk.blob.bytes)
                .ok_or_else(|| StorageError::Backend("memory chunk offset overflow".into()))?;
            if logical_end > layer.logical_bytes {
                return Err(StorageError::Backend(
                    "memory chunk extends past logical memory".into(),
                ));
            }
            if chunk.blob_offset_bytes != 0 {
                return Err(StorageError::Backend(
                    "unpacked memory chunk has non-zero blob_offset_bytes".into(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_disk_delta(
    delta: &DiskDeltaRef,
    expected_logical_bytes: u64,
) -> Result<(), StorageError> {
    if delta.block_bytes == 0 {
        return Err(StorageError::Backend(
            "disk delta block_bytes must be non-zero".into(),
        ));
    }
    if delta.logical_bytes != expected_logical_bytes {
        return Err(StorageError::Backend(format!(
            "disk delta logical length {} does not match base layer length {expected_logical_bytes}",
            delta.logical_bytes
        )));
    }
    match &delta.packed_blob {
        None => {
            if !delta.extents.is_empty() {
                return Err(StorageError::Backend(
                    "disk delta has extents without packed_blob".into(),
                ));
            }
        }
        Some(packed) => {
            if delta.extents.is_empty() {
                return Err(StorageError::Backend(
                    "disk delta has packed_blob without extents".into(),
                ));
            }
            let mut prev_end = 0_u64;
            for extent in &delta.extents {
                if extent.length_bytes == 0 {
                    return Err(StorageError::Backend(
                        "disk delta extent length must be non-zero".into(),
                    ));
                }
                if extent.offset_bytes < prev_end {
                    return Err(StorageError::Backend(
                        "disk delta extents must be sorted and non-overlapping".into(),
                    ));
                }
                let logical_end = extent
                    .offset_bytes
                    .checked_add(extent.length_bytes)
                    .ok_or_else(|| StorageError::Backend("disk delta offset overflow".into()))?;
                if logical_end > delta.logical_bytes {
                    return Err(StorageError::Backend(
                        "disk delta extent extends past logical disk length".into(),
                    ));
                }
                let blob_end = extent
                    .blob_offset_bytes
                    .checked_add(extent.length_bytes)
                    .ok_or_else(|| {
                        StorageError::Backend("disk delta blob offset overflow".into())
                    })?;
                if blob_end > packed.bytes {
                    return Err(StorageError::Backend(format!(
                        "disk delta blob slice [{}..{blob_end}) exceeds packed blob length {}",
                        extent.blob_offset_bytes, packed.bytes
                    )));
                }
                prev_end = logical_end;
            }
        }
    }
    Ok(())
}

fn validate_memory_chunk_index(
    index: &MemoryChunkIndex,
    expected_logical_bytes: u64,
) -> Result<(), StorageError> {
    if index.chunk_bytes == 0 {
        return Err(StorageError::Backend(
            "memory chunk index chunk_bytes must be non-zero".into(),
        ));
    }
    let mut total_raw = 0_u64;
    let last_idx = index.chunks.len().saturating_sub(1);
    for (idx, chunk) in index.chunks.iter().enumerate() {
        if chunk.raw_len == 0 {
            return Err(StorageError::Backend(
                "memory chunk raw_len must be non-zero".into(),
            ));
        }
        if idx < last_idx && chunk.raw_len != index.chunk_bytes {
            return Err(StorageError::Backend(format!(
                "non-final memory chunk {idx} raw_len {} does not match chunk_bytes {}",
                chunk.raw_len, index.chunk_bytes
            )));
        }
        if idx == last_idx && chunk.raw_len > index.chunk_bytes {
            return Err(StorageError::Backend(format!(
                "final memory chunk raw_len {} exceeds chunk_bytes {}",
                chunk.raw_len, index.chunk_bytes
            )));
        }
        total_raw = total_raw
            .checked_add(u64::from(chunk.raw_len))
            .ok_or_else(|| {
                StorageError::Backend("memory chunk total raw length overflow".into())
            })?;
        if chunk.blob_len == 0 {
            if chunk.compressed {
                return Err(StorageError::Backend(format!(
                    "zero memory chunk {idx} cannot be marked compressed"
                )));
            }
            if chunk.raw_sha256.is_some() {
                return Err(StorageError::Backend(format!(
                    "zero memory chunk {idx} must not carry raw_sha256"
                )));
            }
        } else {
            if chunk.raw_sha256.is_none() {
                return Err(StorageError::Backend(format!(
                    "non-zero memory chunk {idx} must carry raw_sha256"
                )));
            }
            let blob_end = chunk
                .blob_offset
                .checked_add(u64::from(chunk.blob_len))
                .ok_or_else(|| StorageError::Backend("memory chunk blob offset overflow".into()))?;
            if blob_end > index.chunked_blob.bytes {
                return Err(StorageError::Backend(format!(
                    "memory chunk {idx} slice [{}..{blob_end}) exceeds chunked_blob length {}",
                    chunk.blob_offset, index.chunked_blob.bytes
                )));
            }
        }
    }
    if total_raw != expected_logical_bytes {
        return Err(StorageError::Backend(format!(
            "memory chunk index raw length {total_raw} does not match base memory length {expected_logical_bytes}"
        )));
    }
    if let Some(ws) = &index.working_set {
        validate_working_set_profile(ws, index)?;
    }
    Ok(())
}

#[must_use]
pub fn manifest_digests(manifest: &CheckpointManifest) -> Vec<Digest> {
    let mut digests = vec![
        manifest.base_layer.digest.clone(),
        manifest.writable_layer.digest.clone(),
        manifest.vm_state.digest.clone(),
        manifest.memory.digest.clone(),
    ];
    if let Some(packed) = manifest
        .writable_delta
        .as_ref()
        .and_then(|delta| delta.packed_blob.as_ref())
    {
        digests.push(packed.digest.clone());
    }
    if let Some(chunk_index) = &manifest.memory_chunk_index {
        digests.push(chunk_index.chunked_blob.digest.clone());
        if let Some(ws_digest) = chunk_index
            .working_set
            .as_ref()
            .and_then(WorkingSetProfile::packed_blob_digest)
        {
            digests.push(ws_digest.clone());
        }
    }
    if let Some(ws) = &manifest.working_set {
        ws.collect_digests(&mut digests);
    }
    for layer in &manifest.memory_layers {
        if let Some(packed) = &layer.packed_blob {
            digests.push(packed.digest.clone());
        } else {
            for chunk in &layer.chunks {
                digests.push(chunk.blob.digest.clone());
            }
        }
    }
    digests
}

fn validate_manifest(
    manifest: &CheckpointManifest,
    sandbox_id: &str,
    checkpoint_id: &str,
    path: &Path,
) -> Result<(), StorageError> {
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION
        || manifest.sandbox_id != sandbox_id
        || manifest.checkpoint_id != checkpoint_id
    {
        return Err(StorageError::InvalidManifest(path.to_owned()));
    }
    if let Some(delta) = &manifest.writable_delta {
        validate_disk_delta(delta, manifest.base_layer.bytes)
            .map_err(|_| StorageError::InvalidManifest(path.to_owned()))?;
    }
    if let Some(chunk_index) = &manifest.memory_chunk_index {
        validate_memory_chunk_index(chunk_index, manifest.memory.bytes)
            .map_err(|_| StorageError::InvalidManifest(path.to_owned()))?;
    }
    if let Some(ws) = &manifest.working_set {
        if let Some(mem_ws) = &ws.memory {
            let res = if let Some(chunk_index) = &manifest.memory_chunk_index {
                validate_working_set_profile(mem_ws, chunk_index)
            } else {
                validate_working_set_profile_standalone(mem_ws, manifest.memory.bytes)
            };
            res.map_err(|_| StorageError::InvalidManifest(path.to_owned()))?;
        }
        if let Some(rootfs_ws) = &ws.rootfs {
            let rootfs_bytes = if manifest.writable_delta.is_some() {
                manifest.base_layer.bytes
            } else {
                manifest.writable_layer.bytes
            };
            validate_working_set_profile_standalone(rootfs_ws, rootfs_bytes)
                .map_err(|_| StorageError::InvalidManifest(path.to_owned()))?;
        }
    }
    for layer in &manifest.memory_layers {
        validate_memory_layer(layer, manifest.memory.bytes)
            .map_err(|_| StorageError::InvalidManifest(path.to_owned()))?;
    }
    Ok(())
}

fn copy_atomic(source: &Path, destination: &Path) -> Result<(), StorageError> {
    copy_atomic_with_sync(source, destination, true)
}

fn copy_ephemeral_atomic(source: &Path, destination: &Path) -> Result<(), StorageError> {
    copy_atomic_with_sync(source, destination, false)
}

fn copy_atomic_with_sync(
    source: &Path,
    destination: &Path,
    sync: bool,
) -> Result<(), StorageError> {
    let parent = destination
        .parent()
        .ok_or_else(|| StorageError::InvalidPath(destination.to_owned()))?;
    fs::create_dir_all(parent).map_err(StorageError::Io)?;
    let temp = temp_sibling(destination);
    match fs::remove_file(&temp) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(StorageError::Io(error)),
    }
    let result = (|| {
        reflink_copy::reflink_or_copy(source, &temp).map_err(StorageError::Io)?;
        if sync {
            File::open(&temp)
                .map_err(StorageError::Io)?
                .sync_all()
                .map_err(StorageError::Io)?;
        }
        fs::rename(&temp, destination).map_err(StorageError::Io)?;
        if sync {
            sync_parent(destination)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn copy_or_link_atomic(source: &Path, destination: &Path) -> Result<(), StorageError> {
    let parent = destination
        .parent()
        .ok_or_else(|| StorageError::InvalidPath(destination.to_owned()))?;
    fs::create_dir_all(parent).map_err(StorageError::Io)?;
    if destination.is_file() {
        return Ok(());
    }
    match fs::hard_link(source, destination) {
        Ok(()) => sync_parent(destination),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(_) => copy_atomic(source, destination),
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    let parent = path
        .parent()
        .ok_or_else(|| StorageError::InvalidPath(path.to_owned()))?;
    fs::create_dir_all(parent).map_err(StorageError::Io)?;
    let temp = temp_sibling(path);
    let mut file = File::create(&temp).map_err(StorageError::Io)?;
    file.write_all(bytes).map_err(StorageError::Io)?;
    file.sync_all().map_err(StorageError::Io)?;
    drop(file);
    fs::rename(temp, path).map_err(StorageError::Io)?;
    sync_parent(path)
}

fn write_atomic_ephemeral(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    let parent = path
        .parent()
        .ok_or_else(|| StorageError::InvalidPath(path.to_owned()))?;
    fs::create_dir_all(parent).map_err(StorageError::Io)?;
    let temp = temp_sibling(path);
    let mut file = File::create(&temp).map_err(StorageError::Io)?;
    file.write_all(bytes).map_err(StorageError::Io)?;
    drop(file);
    fs::rename(temp, path).map_err(StorageError::Io)
}

fn sync_parent(path: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .ok_or_else(|| StorageError::InvalidPath(path.to_owned()))?;
        File::open(parent)
            .map_err(StorageError::Io)?
            .sync_all()
            .map_err(StorageError::Io)
    }
    #[cfg(not(unix))]
    {
        let _ = path
            .parent()
            .ok_or_else(|| StorageError::InvalidPath(path.to_owned()))?;
        Ok(())
    }
}

fn temp_sibling(path: &Path) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("temp");
    path.with_file_name(format!(".{name}.{}.{counter}.tmp", std::process::id()))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn unix_now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u128::from(u64::MAX)),
    )
    .unwrap_or(u64::MAX)
}

fn touch_object_mtime(object: &Path) {
    if let Ok(existing) = OpenOptions::new().write(true).open(object) {
        let _ = existing.set_modified(SystemTime::now());
    }
}

struct GcGuard<'a> {
    in_process: &'a AtomicBool,
    marker_path: PathBuf,
    token: String,
}

impl<'a> GcGuard<'a> {
    fn try_acquire(
        in_process: &'a AtomicBool,
        root: &Path,
        grace: Duration,
    ) -> Result<Self, StorageError> {
        if in_process
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(StorageError::GcInProgress);
        }
        let marker_path = root.join("gc.active");
        let token = format!(
            "{}-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed),
            unix_now_ms()
        );
        for attempt in 0..2 {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&marker_path)
            {
                Ok(mut file) => {
                    if let Err(error) = file.write_all(token.as_bytes()).and_then(|()| file.flush())
                    {
                        drop(file);
                        let _ = fs::remove_file(&marker_path);
                        in_process.store(false, Ordering::Release);
                        return Err(StorageError::Io(error));
                    }
                    return Ok(Self {
                        in_process,
                        marker_path,
                        token,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let stale = fs::metadata(&marker_path)
                        .and_then(|metadata| metadata.modified())
                        .ok()
                        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
                        .is_some_and(|age| age > grace);
                    if stale && attempt == 0 {
                        let _ = fs::remove_file(&marker_path);
                        continue;
                    }
                    in_process.store(false, Ordering::Release);
                    return Err(StorageError::GcInProgress);
                }
                Err(error) => {
                    in_process.store(false, Ordering::Release);
                    return Err(StorageError::Io(error));
                }
            }
        }
        in_process.store(false, Ordering::Release);
        Err(StorageError::GcInProgress)
    }
}

impl Drop for GcGuard<'_> {
    fn drop(&mut self) {
        if let Ok(contents) = fs::read(&self.marker_path)
            && contents == self.token.as_bytes()
        {
            let _ = fs::remove_file(&self.marker_path);
        }
        self.in_process.store(false, Ordering::Release);
    }
}

/// Errors from the storage layer.
#[derive(Debug)]
pub enum StorageError {
    Io(io::Error),
    Json(serde_json::Error),
    Backend(String),
    InvalidDigest(String),
    InvalidPathComponent(String),
    InvalidPath(PathBuf),
    InvalidObjectKey(String),
    SourceNotRegularFile(PathBuf),
    BlobNotFound(Digest),
    ObjectNotFound(String),
    ObjectAlreadyExists,
    CorruptBlob {
        expected: Digest,
        actual: Digest,
    },
    ManifestNotFound {
        sandbox_id: String,
        checkpoint_id: String,
    },
    InvalidManifest(PathBuf),
    GcInProgress,
}

impl fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "storage I/O failed: {error}"),
            Self::Json(error) => write!(formatter, "storage JSON failed: {error}"),
            Self::Backend(error) => write!(formatter, "storage backend failed: {error}"),
            Self::InvalidDigest(value) => write!(formatter, "invalid digest: {value}"),
            Self::InvalidPathComponent(value) => {
                write!(formatter, "invalid path component: {value}")
            }
            Self::InvalidPath(path) => write!(formatter, "invalid path: {}", path.display()),
            Self::InvalidObjectKey(key) => write!(formatter, "invalid object key: {key}"),
            Self::SourceNotRegularFile(path) => write!(
                formatter,
                "source is not a regular file: {}",
                path.display()
            ),
            Self::BlobNotFound(digest) => write!(formatter, "blob not found: {digest}"),
            Self::ObjectNotFound(key) => write!(formatter, "object not found: {key}"),
            Self::ObjectAlreadyExists => formatter.write_str("object already exists"),
            Self::CorruptBlob { expected, actual } => write!(
                formatter,
                "blob digest mismatch, expected {expected}, got {actual}"
            ),
            Self::ManifestNotFound {
                sandbox_id,
                checkpoint_id,
            } => write!(
                formatter,
                "checkpoint manifest {sandbox_id}/{checkpoint_id} not found"
            ),
            Self::InvalidManifest(path) => {
                write!(formatter, "invalid manifest: {}", path.display())
            }
            Self::GcInProgress => formatter.write_str("storage GC is already in progress"),
        }
    }
}

impl std::error::Error for StorageError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::thread;

    struct TestDirectory {
        path: PathBuf,
    }

    impl TestDirectory {
        fn new(name: &str) -> Self {
            let suffix = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("mabox-storage-{name}-{suffix}"));
            fs::create_dir_all(&path).expect("create test directory");
            Self { path }
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[derive(Clone, Debug)]
    struct CountingObjectStore {
        inner: FilesystemObjectStore,
        puts: Arc<AtomicUsize>,
        conditional_puts: Arc<AtomicUsize>,
    }

    impl ObjectStore for CountingObjectStore {
        fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
            self.puts.fetch_add(1, AtomicOrdering::Relaxed);
            self.inner.put(key, source)
        }

        fn contains(&self, key: &str) -> Result<bool, StorageError> {
            self.inner.contains(key)
        }

        fn put_if_absent(&self, key: &str, source: &Path) -> Result<bool, StorageError> {
            self.conditional_puts.fetch_add(1, AtomicOrdering::Relaxed);
            if self.inner.contains(key)? {
                return Ok(false);
            }
            self.put(key, source).map(|_| true)
        }

        fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
            self.inner.get(key, destination)
        }

        fn delete(&self, key: &str) -> Result<(), StorageError> {
            self.inner.delete(key)
        }

        fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
            self.inner.list(prefix)
        }
    }

    #[derive(Clone, Debug, Default)]
    struct StreamingObjectStore {
        objects: Arc<LockFreeMap<String, Vec<u8>>>,
        stream_puts: Arc<AtomicUsize>,
        conditional_puts: Arc<AtomicUsize>,
        contains_calls: Arc<AtomicUsize>,
    }

    impl ObjectStore for StreamingObjectStore {
        fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
            let bytes = fs::read(source).map_err(StorageError::Io)?;
            let length = bytes.len() as u64;
            self.objects.pin().insert(key.to_owned(), bytes);
            Ok(length)
        }

        fn contains(&self, key: &str) -> Result<bool, StorageError> {
            self.contains_calls.fetch_add(1, AtomicOrdering::Relaxed);
            Ok(self.objects.pin().contains_key(key))
        }

        fn put_if_absent(&self, key: &str, source: &Path) -> Result<bool, StorageError> {
            self.conditional_puts.fetch_add(1, AtomicOrdering::Relaxed);
            let bytes = fs::read(source).map_err(StorageError::Io)?;
            Ok(self.objects.pin().try_insert(key.to_owned(), bytes).is_ok())
        }

        fn supports_streaming_put(&self) -> bool {
            true
        }

        fn put_reader(
            &self,
            key: &str,
            mut reader: Box<dyn Read + Send>,
        ) -> Result<u64, StorageError> {
            self.stream_puts.fetch_add(1, AtomicOrdering::Relaxed);
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).map_err(StorageError::Io)?;
            let length = bytes.len() as u64;
            self.objects.pin().insert(key.to_owned(), bytes);
            Ok(length)
        }

        fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
            let bytes = self
                .objects
                .pin()
                .get(key)
                .cloned()
                .ok_or_else(|| StorageError::ObjectNotFound(key.to_owned()))?;
            fs::write(destination, &bytes).map_err(StorageError::Io)?;
            Ok(bytes.len() as u64)
        }

        fn delete(&self, key: &str) -> Result<(), StorageError> {
            self.objects.pin().remove(key);
            Ok(())
        }

        fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
            let mut keys = self
                .objects
                .pin()
                .keys()
                .filter(|key| key.starts_with(prefix))
                .cloned()
                .collect::<Vec<_>>();
            keys.sort();
            Ok(keys)
        }
    }

    #[test]
    fn content_addressing_deduplicates_and_verifies() {
        let directory = TestDirectory::new("dedupe");
        let store = LayerStore::new(&directory.path);
        let first = store.put_bytes(b"immutable layer").expect("put bytes");
        let second = store.put_bytes(b"immutable layer").expect("put duplicate");

        assert_eq!(first, second);
        assert_eq!(
            store.verify(&first.digest).expect("verify").bytes,
            first.bytes
        );
        assert_eq!(
            fs::read(store.resolve(&first.digest).expect("resolve")).expect("read blob"),
            b"immutable layer"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn object_store_contains_skips_existing_cas_object() {
        let directory = TestDirectory::new("remote-cas-dedupe");
        let remote = CountingObjectStore {
            inner: FilesystemObjectStore::new(directory.path.join("remote")),
            puts: Arc::new(AtomicUsize::new(0)),
            conditional_puts: Arc::new(AtomicUsize::new(0)),
        };
        let source = directory.path.join("source");
        fs::write(&source, b"immutable remote payload").expect("write source");
        let digest = Digest::from_bytes(b"immutable remote payload");
        let backend = ObjectArtifactBackend::new(remote.clone());
        let first = backend
            .publish_blob(&digest, &source)
            .expect("publish first object");
        assert!(
            remote
                .contains(&blob_key(&digest))
                .expect("check existing object")
        );
        assert_eq!(
            remote.puts.load(AtomicOrdering::Relaxed),
            1,
            "the initial blob publication performs one put"
        );
        assert_eq!(
            remote.conditional_puts.load(AtomicOrdering::Relaxed),
            1,
            "the initial blob publication uses one conditional CAS write"
        );

        let upload = BlobUpload {
            digest: digest.clone(),
            source: source.clone(),
            bytes: first.bytes,
            precompressed_source: None,
            precompression_attempted: false,
            raw_transport: false,
        };
        let manifest = CheckpointManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            sandbox_id: "sandbox-a".into(),
            checkpoint_id: "checkpoint-1".into(),
            base_layer: first.clone(),
            writable_layer: first.clone(),
            writable_delta: None,
            vm_state: first.clone(),
            memory: first,
            memory_chunk_index: None,
            memory_layers: Vec::new(),
            working_set: None,
            runtime_compat: None,
            created_at_unix_ms: 1,
        };
        remote.puts.store(0, AtomicOrdering::Relaxed);
        remote.conditional_puts.store(0, AtomicOrdering::Relaxed);
        backend
            .publish_checkpoint(&manifest, &[upload])
            .expect("existing CAS object should be reused");
        assert_eq!(
            remote.puts.load(AtomicOrdering::Relaxed),
            2,
            "checkpoint lease and manifest are written, the existing blob is not"
        );
        assert_eq!(
            remote.conditional_puts.load(AtomicOrdering::Relaxed),
            1,
            "existing immutable objects are checked through the conditional CAS path"
        );

        let second_source = directory.path.join("second-source");
        fs::write(&second_source, b"second immutable remote payload").expect("write second source");
        let second_digest = Digest::from_bytes(b"second immutable remote payload");
        let second_blob = BlobRef {
            digest: second_digest.clone(),
            bytes: b"second immutable remote payload".len() as u64,
        };
        let duplicate_upload = BlobUpload {
            digest: second_digest,
            source: second_source,
            bytes: second_blob.bytes,
            precompressed_source: None,
            precompression_attempted: false,
            raw_transport: false,
        };
        let duplicate_manifest = CheckpointManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            sandbox_id: "sandbox-a".into(),
            checkpoint_id: "checkpoint-duplicates".into(),
            base_layer: second_blob.clone(),
            writable_layer: second_blob.clone(),
            writable_delta: None,
            vm_state: second_blob.clone(),
            memory: second_blob,
            memory_chunk_index: None,
            memory_layers: Vec::new(),
            working_set: None,
            runtime_compat: None,
            created_at_unix_ms: 2,
        };
        remote.puts.store(0, AtomicOrdering::Relaxed);
        remote.conditional_puts.store(0, AtomicOrdering::Relaxed);
        backend
            .publish_checkpoint(
                &duplicate_manifest,
                &[
                    duplicate_upload.clone(),
                    duplicate_upload.clone(),
                    duplicate_upload.clone(),
                    duplicate_upload,
                ],
            )
            .expect("duplicate checkpoint references should publish once");
        assert_eq!(
            remote.puts.load(AtomicOrdering::Relaxed),
            3,
            "duplicate immutable references should perform one blob put plus lease and manifest"
        );
        assert_eq!(
            remote.conditional_puts.load(AtomicOrdering::Relaxed),
            1,
            "duplicate immutable references should issue one conditional CAS write"
        );
    }

    #[test]
    fn compressed_transport_can_upload_without_staging_file() {
        let directory = TestDirectory::new("streaming-compression");
        let source = directory.path.join("source");
        fs::write(&source, vec![0_u8; 2 * 1024 * 1024]).expect("write source");
        let inner = StreamingObjectStore::default();
        let stream_puts = Arc::clone(&inner.stream_puts);
        let store = CompressedObjectStore::new(inner.clone(), 1).with_prepared_transport();
        let bytes = store
            .put_precompressed("blobs/streamed", &source, None, true, 2 * 1024 * 1024)
            .expect("stream compressed object");
        assert_eq!(bytes, 2 * 1024 * 1024);
        assert_eq!(stream_puts.load(AtomicOrdering::Relaxed), 1);
        assert!(
            inner
                .contains(
                    &CompressedObjectStore::<StreamingObjectStore>::compressed_key(
                        "blobs/streamed"
                    )
                )
                .expect("check compressed object")
        );
    }

    #[test]
    fn prepared_compressed_cas_uses_conditional_write_without_head() {
        let directory = TestDirectory::new("prepared-conditional-cas");
        let source = directory.path.join("source");
        fs::write(&source, vec![0_u8; 2 * 1024 * 1024]).expect("write source");
        let prepared = directory.path.join("prepared.zst");
        let output = File::create(&prepared).expect("create prepared");
        let mut encoder = zstd::stream::write::Encoder::new(output, 1).expect("encoder");
        let mut input = File::open(&source).expect("open source");
        io::copy(&mut input, &mut encoder).expect("encode source");
        encoder.finish().expect("finish encoder");

        let inner = StreamingObjectStore::default();
        let store = CompressedObjectStore::new(inner.clone(), 1).with_prepared_transport();
        assert!(
            store
                .put_precompressed_if_absent(
                    "blobs/conditional",
                    &source,
                    Some(&prepared),
                    true,
                    2 * 1024 * 1024,
                )
                .expect("publish prepared object")
        );
        assert!(
            !store
                .put_precompressed_if_absent(
                    "blobs/conditional",
                    &source,
                    Some(&prepared),
                    true,
                    2 * 1024 * 1024,
                )
                .expect("reuse prepared object")
        );
        assert_eq!(
            inner.conditional_puts.load(AtomicOrdering::Relaxed),
            2,
            "each publication uses the backend conditional write"
        );
        assert_eq!(
            inner.contains_calls.load(AtomicOrdering::Relaxed),
            0,
            "prepared CAS publication does not issue a separate existence probe"
        );
    }

    #[test]
    fn concurrent_puts_publish_one_blob() {
        let directory = TestDirectory::new("concurrent");
        let store = Arc::new(LayerStore::new(&directory.path));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let store = Arc::clone(&store);
            handles.push(thread::spawn(move || {
                store
                    .put_bytes(b"same concurrent payload")
                    .expect("put bytes")
            }));
        }
        let blobs = handles
            .into_iter()
            .map(|handle| handle.join().expect("join put"))
            .collect::<Vec<_>>();
        assert!(blobs.iter().all(|blob| blob.digest == blobs[0].digest));
        assert_eq!(store.object_paths().expect("list objects").len(), 1);
    }

    #[test]
    fn hot_capacity_demotes_to_warm_and_resolves() {
        let directory = TestDirectory::new("cache");
        let store = LayerStore::with_config(
            &directory.path,
            LayerStoreConfig {
                hot_cache_capacity_bytes: 4,
                warm_cache_capacity_bytes: 128,
                gc_grace: Duration::from_secs(1),
            },
        );
        let blob = store
            .put_bytes(b"payload larger than hot tier")
            .expect("put bytes");
        assert!(!store.cache_path(CacheTier::Hot, &blob.digest).is_file());
        assert!(store.cache_path(CacheTier::Warm, &blob.digest).is_file());
        assert_eq!(
            store.verify(&blob.digest).expect("verify").bytes,
            blob.bytes
        );
        assert!(store.cache_path(CacheTier::Warm, &blob.digest).is_file());
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn writable_layer_and_checkpoint_restore_are_isolated() {
        let directory = TestDirectory::new("checkpoint");
        let store = LayerStore::new(&directory.path);
        let base = store.put_bytes(b"base rootfs").expect("put base");
        let writable = store
            .create_writable_layer("sandbox-a", &base.digest)
            .expect("create writable");
        fs::write(&writable.path, b"guest mutation").expect("mutate writable");

        let staging = directory.path.join("input");
        fs::create_dir_all(&staging).expect("create staging");
        let snapshot = staging.join("snapshot");
        let memory = staging.join("memory");
        fs::write(&snapshot, b"vm state").expect("write snapshot");
        fs::write(&memory, b"memory state").expect("write memory");
        let manifest = store
            .commit_checkpoint(
                "sandbox-a",
                "checkpoint-1",
                &base.digest,
                &writable.path,
                &snapshot,
                &memory,
            )
            .expect("commit checkpoint");

        assert_eq!(
            fs::read(&snapshot).expect("source snapshot remains"),
            b"vm state"
        );
        assert_eq!(
            fs::read(&memory).expect("source memory remains"),
            b"memory state"
        );

        fs::write(&writable.path, b"different live state").expect("change live state");
        let restored = store
            .restore_checkpoint("sandbox-a", "checkpoint-1")
            .expect("restore checkpoint");
        assert_eq!(restored.manifest, manifest);
        assert_eq!(
            fs::read(restored.writable_rootfs).expect("read restored"),
            b"guest mutation"
        );
        assert_eq!(
            fs::read(restored.snapshot_path).expect("read snapshot"),
            b"vm state"
        );
        assert_eq!(
            fs::read(restored.memory_path).expect("read memory"),
            b"memory state"
        );
        let forked = store
            .restore_checkpoint_as("sandbox-b", "sandbox-a", "checkpoint-1")
            .expect("restore checkpoint as fork");
        assert_eq!(
            fs::read(forked.writable_rootfs).expect("read forked rootfs"),
            b"guest mutation"
        );
        store.unpin_owner("sandbox-b").expect("unpin fork");

        let prepared = store
            .prepare_checkpoint_as("sandbox-c", "sandbox-a", "checkpoint-1")
            .expect("prepare checkpoint without memory materialization");
        assert_eq!(
            fs::read(&prepared.writable_rootfs).expect("read prepared rootfs"),
            b"guest mutation"
        );
        assert!(
            !directory
                .path
                .join("staging")
                .read_dir()
                .expect("read staging")
                .flatten()
                .any(|entry| entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".restored-memory"))
        );
        let finished = store
            .finish_prepared_checkpoint(prepared)
            .expect("finish prepared checkpoint");
        assert_eq!(
            fs::read(finished.memory_path).expect("read prepared memory"),
            b"memory state"
        );
        store.unpin_owner("sandbox-c").expect("unpin prepared");

        let aborted = store
            .prepare_checkpoint_as("sandbox-d", "sandbox-a", "checkpoint-1")
            .expect("prepare checkpoint for abort");
        store
            .abort_prepared_checkpoint(&aborted)
            .expect("abort prepared checkpoint");
        assert!(!store.pin_path("sandbox-d").is_file());

        store
            .remove_checkpoint("sandbox-a", "checkpoint-1")
            .expect("remove checkpoint");
        store.unpin_owner("sandbox-a").expect("unpin sandbox");
        let report = store
            .gc(SystemTime::now() + Duration::from_secs(301))
            .expect("gc");
        assert!(report.deleted_blobs >= 4);
    }

    #[test]
    fn prepared_checkpoint_can_materialize_private_memory_without_rehashing() {
        let directory = TestDirectory::new("prepared-private-memory");
        let store = LayerStore::new(&directory.path);
        let base = store.put_bytes(b"base rootfs").expect("put base");
        let writable = store
            .create_writable_layer("sandbox-a", &base.digest)
            .expect("create writable");
        let input = directory.path.join("input");
        fs::create_dir_all(&input).expect("create input");
        let snapshot = input.join("snapshot");
        let memory = input.join("memory");
        fs::write(&snapshot, b"vm state").expect("write snapshot");
        fs::write(&memory, b"memory state").expect("write memory");
        store
            .commit_checkpoint(
                "sandbox-a",
                "checkpoint-1",
                &base.digest,
                &writable.path,
                &snapshot,
                &memory,
            )
            .expect("commit checkpoint");

        let prepared = store
            .prepare_checkpoint_as("sandbox-child", "sandbox-a", "checkpoint-1")
            .expect("prepare checkpoint");
        let destination = directory.path.join("sandbox-child").join("restore.mem");
        let restored = store
            .finish_prepared_checkpoint_to(prepared, &destination)
            .expect("materialize private memory");
        assert_eq!(restored.memory_path, destination);
        assert_eq!(
            fs::read(&restored.memory_path).expect("read private memory"),
            b"memory state"
        );
        store
            .unpin_owner("sandbox-child")
            .expect("unpin child checkpoint");
    }

    #[test]
    fn incremental_checkpoint_rebases_sparse_memory_layers() {
        let directory = TestDirectory::new("incremental-checkpoint");
        let store = LayerStore::new(&directory.path);
        let base = store.put_bytes(b"base rootfs").expect("put base");
        let writable = store
            .create_writable_layer("sandbox-a", &base.digest)
            .expect("create writable");
        fs::write(&writable.path, b"guest mutation").expect("mutate writable");

        let staging = directory.path.join("input");
        fs::create_dir_all(&staging).expect("create staging");
        let snapshot = staging.join("snapshot");
        let memory = staging.join("memory");
        fs::write(&snapshot, b"vm state").expect("write snapshot");
        fs::write(&memory, b"base-memory").expect("write memory");
        store
            .commit_checkpoint(
                "sandbox-a",
                "checkpoint-1",
                &base.digest,
                &writable.path,
                &snapshot,
                &memory,
            )
            .expect("commit base checkpoint");

        let next_snapshot = staging.join("snapshot-next");
        let next_memory = staging.join("memory-next");
        fs::write(&next_snapshot, b"vm state next").expect("write next snapshot");
        let mut diff = File::create(&next_memory).expect("create sparse diff");
        diff.write_all(b"base-memory").expect("write fallback diff");
        diff.seek(SeekFrom::Start(5)).expect("seek diff");
        diff.write_all(b"MEM").expect("write dirty range");
        diff.sync_all().expect("sync diff");

        let manifest = store
            .commit_incremental_checkpoint(
                "sandbox-a",
                "checkpoint-2",
                "sandbox-a",
                "checkpoint-1",
                &base.digest,
                &writable.path,
                &next_snapshot,
                &next_memory,
            )
            .expect("commit incremental checkpoint");
        assert_eq!(manifest.memory_layers.len(), 1);
        let restored = store
            .restore_checkpoint("sandbox-a", "checkpoint-2")
            .expect("restore incremental checkpoint");
        assert_eq!(
            fs::read(restored.memory_path).expect("read rebased memory"),
            b"base-MEMory"
        );
    }

    #[test]
    fn corrupt_blob_is_rejected() {
        let directory = TestDirectory::new("corrupt");
        let store = LayerStore::new(&directory.path);
        let blob = store.put_bytes(b"original").expect("put bytes");
        fs::write(store.resolve(&blob.digest).expect("resolve"), b"tampered").expect("tamper");
        assert!(matches!(
            store.verify(&blob.digest),
            Err(StorageError::CorruptBlob { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_is_not_imported_as_a_rootfs() {
        use std::os::unix::fs::symlink;

        let directory = TestDirectory::new("symlink");
        let source = directory.path.join("source");
        let target = directory.path.join("target");
        fs::write(&target, b"target").expect("write target");
        symlink(&target, &source).expect("create symlink");
        let error = LayerStore::new(&directory.path)
            .put_file(&source)
            .expect_err("symlink must be rejected");
        assert!(matches!(error, StorageError::SourceNotRegularFile(_)));
    }

    #[test]
    fn object_backend_publishes_blobs_and_manifests() {
        let directory = TestDirectory::new("object-backend");
        let object_store = FilesystemObjectStore::new(directory.path.join("remote"));
        let backend = ObjectArtifactBackend::new(object_store.clone());
        let source = directory.path.join("source");
        fs::write(&source, b"remote payload").expect("write source");
        let digest = Digest::from_bytes(b"remote payload");
        let blob = backend
            .publish_blob(&digest, &source)
            .expect("publish blob");
        assert_eq!(blob.bytes, 14);

        let destination = directory.path.join("cache").join("blob");
        let fetched = backend
            .fetch_blob(&digest, &destination)
            .expect("fetch blob");
        assert_eq!(fetched, blob);
        assert_eq!(
            fs::read(&destination).expect("read fetched"),
            b"remote payload"
        );

        let manifest = CheckpointManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            sandbox_id: "sandbox-a".into(),
            checkpoint_id: "checkpoint-1".into(),
            base_layer: blob.clone(),
            writable_layer: blob.clone(),
            writable_delta: None,
            vm_state: blob.clone(),
            memory: blob,
            memory_chunk_index: None,
            memory_layers: Vec::new(),
            working_set: None,
            runtime_compat: None,
            created_at_unix_ms: 1,
        };
        backend
            .publish_manifest(&manifest)
            .expect("publish manifest");
        assert_eq!(
            backend
                .fetch_manifest("sandbox-a", "checkpoint-1")
                .expect("fetch manifest"),
            manifest
        );
        assert_eq!(
            backend.list_manifests().expect("list manifests"),
            vec![manifest]
        );
        backend
            .remove_manifest("sandbox-a", "checkpoint-1")
            .expect("remove manifest");
        assert!(matches!(
            backend.fetch_manifest("sandbox-a", "checkpoint-1"),
            Err(StorageError::ObjectNotFound(_))
        ));
        assert!(matches!(
            object_store.get("../escape", &destination),
            Err(StorageError::InvalidObjectKey(_))
        ));
    }

    #[test]
    fn compressed_object_store_roundtrips_and_lists_logical_keys() {
        let directory = TestDirectory::new("compressed-object-store");
        let inner = FilesystemObjectStore::new(directory.path.join("remote"));
        let store = CompressedObjectStore::new(inner.clone(), 1);
        let source = directory.path.join("source");
        fs::write(&source, vec![0_u8; 2 * 1024 * 1024]).expect("write compressible source");

        assert_eq!(
            store.put("blobs/zero", &source).expect("put compressed"),
            2 * 1024 * 1024
        );
        assert_eq!(
            store.list("blobs/").expect("list compressed"),
            vec!["blobs/zero"]
        );
        assert!(
            inner
                .list("__mabox_zstd_v1/blobs/")
                .expect("list encoded object")
                .iter()
                .any(|key| key.ends_with("blobs/zero"))
        );

        let destination = directory.path.join("destination");
        assert_eq!(
            store
                .get("blobs/zero", &destination)
                .expect("get compressed"),
            2 * 1024 * 1024
        );
        assert_eq!(
            fs::read(&destination).expect("read destination"),
            fs::read(&source).unwrap()
        );
        store.delete("blobs/zero").expect("delete compressed");
        assert_eq!(
            store.list("blobs/").expect("list after delete"),
            Vec::<String>::new()
        );

        inner
            .put("blobs/raw", &source)
            .expect("write legacy raw object");
        let legacy = directory.path.join("legacy");
        store.get("blobs/raw", &legacy).expect("get legacy raw");
        assert_eq!(
            fs::read(legacy).expect("read legacy"),
            fs::read(source).unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn compressed_object_store_fetches_across_filesystems() {
        use std::os::unix::fs::MetadataExt;

        let directory = TestDirectory::new("compressed-cross-device");
        let temp_device = fs::metadata(&directory.path)
            .expect("stat temp directory")
            .dev();
        let configured = std::env::var_os("MABOX_TEST_CROSS_DEVICE_DIR");
        let target_dir = configured
            .as_ref()
            .map_or_else(|| PathBuf::from("/dev/shm"), PathBuf::from);
        let distinct_device = fs::metadata(&target_dir)
            .is_ok_and(|metadata| metadata.is_dir() && metadata.dev() != temp_device);
        if !distinct_device && configured.is_none() {
            // Linux normally exposes a tmpfs at /dev/shm. Hosts without a
            // second writable filesystem can exercise this via the override.
            eprintln!("skipping cross-filesystem restore: set MABOX_TEST_CROSS_DEVICE_DIR");
            return;
        }
        assert!(
            distinct_device,
            "target directory must be on another filesystem"
        );

        let suffix = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let test_path = target_dir.join(format!(
            "mabox-cross-device-{}-{suffix}",
            std::process::id()
        ));
        match fs::create_dir(&test_path) {
            Ok(()) => {}
            Err(error)
                if configured.is_none() && error.kind() == io::ErrorKind::PermissionDenied =>
            {
                eprintln!("skipping cross-filesystem restore: {error}");
                return;
            }
            Err(error) => panic!("create cross-filesystem destination: {error}"),
        }
        let target = TestDirectory { path: test_path };

        let inner = FilesystemObjectStore::new(directory.path.join("remote"));
        let store = CompressedObjectStore::new(inner.clone(), 1);
        let source = directory.path.join("source");
        let payload = vec![0_u8; 4096];
        fs::write(&source, &payload).expect("write source object");
        let key = "blobs/cross-device";
        let compressed_key = CompressedObjectStore::<FilesystemObjectStore>::compressed_key(key);
        store.put(key, &source).expect("publish compressed object");
        assert!(
            inner
                .contains(&compressed_key)
                .expect("check compressed key")
        );

        let destination = target.path.join("restored");
        let restored_bytes = store
            .get(key, &destination)
            .expect("restore across filesystems");
        assert_eq!(restored_bytes, 4096);
        assert_eq!(
            fs::read(destination).expect("read restored object"),
            payload
        );
    }

    #[test]
    fn compressed_object_store_accepts_prepared_transport_bytes() {
        let directory = TestDirectory::new("prepared-compressed-object-store");
        let inner = FilesystemObjectStore::new(directory.path.join("remote"));
        let store = CompressedObjectStore::new(inner.clone(), 1);
        let source = directory.path.join("source");
        fs::write(&source, vec![0_u8; 2 * 1024 * 1024]).expect("write source");
        let prepared = directory.path.join("prepared.zst");
        let output = File::create(&prepared).expect("create prepared");
        let mut encoder = zstd::stream::write::Encoder::new(output, 1).expect("encoder");
        let mut input = File::open(&source).expect("open source");
        io::copy(&mut input, &mut encoder).expect("encode source");
        encoder.finish().expect("finish encoder");

        assert_eq!(
            store
                .put_precompressed(
                    "blobs/prepared",
                    &source,
                    Some(&prepared),
                    true,
                    2 * 1024 * 1024,
                )
                .expect("put prepared"),
            2 * 1024 * 1024
        );
        let destination = directory.path.join("destination");
        store
            .get("blobs/prepared", &destination)
            .expect("get prepared");
        assert_eq!(
            fs::read(destination).expect("read destination"),
            fs::read(source).unwrap()
        );
        assert!(
            inner
                .list("__mabox_zstd_v1/blobs/")
                .expect("list encoded")
                .iter()
                .any(|key| key.ends_with("blobs/prepared"))
        );
    }

    #[test]
    fn s3_object_store_builds_without_network_access() {
        let store = S3ObjectStore::new(
            "https://objects.example.test",
            "mabox",
            "us-east-1",
            Some("access-key"),
            Some("secret-key"),
            None,
        )
        .expect("S3 adapter configuration");
        assert!(format!("{store:?}").contains("objects.example.test"));
    }

    struct MockS3State {
        connections: AtomicUsize,
        requests: AtomicUsize,
        head_requests: AtomicUsize,
        range_requests: AtomicUsize,
        aborted_uploads: AtomicUsize,
        next_upload_id: AtomicUsize,
        seen_if_none_match: Mutex<Vec<Option<String>>>,
        complete_if_none_match: Mutex<Vec<Option<String>>>,
        multipart_uploads: Mutex<BTreeMap<String, BTreeMap<u32, Vec<u8>>>>,
        objects: Mutex<BTreeMap<String, Vec<u8>>>,
        shutdown: AtomicBool,
    }

    struct MockHttpRequest {
        method: String,
        path: String,
        query: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    struct MockS3Server {
        addr: std::net::SocketAddr,
        state: Arc<MockS3State>,
        accept_thread: Option<thread::JoinHandle<()>>,
    }

    impl MockS3Server {
        fn start() -> Self {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock S3 listener");
            let addr = listener.local_addr().expect("mock S3 local addr");
            let state = Arc::new(MockS3State {
                connections: AtomicUsize::new(0),
                requests: AtomicUsize::new(0),
                head_requests: AtomicUsize::new(0),
                range_requests: AtomicUsize::new(0),
                aborted_uploads: AtomicUsize::new(0),
                next_upload_id: AtomicUsize::new(1),
                seen_if_none_match: Mutex::new(Vec::new()),
                complete_if_none_match: Mutex::new(Vec::new()),
                multipart_uploads: Mutex::new(BTreeMap::new()),
                objects: Mutex::new(BTreeMap::new()),
                shutdown: AtomicBool::new(false),
            });
            let thread_state = Arc::clone(&state);
            let accept_thread = thread::spawn(move || {
                let mut workers = Vec::new();
                while let Ok((stream, _)) = listener.accept() {
                    if thread_state.shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    thread_state.connections.fetch_add(1, Ordering::SeqCst);
                    let conn_state = Arc::clone(&thread_state);
                    workers.push(thread::spawn(move || {
                        Self::serve_connection(stream, &conn_state);
                    }));
                }
                for worker in workers {
                    let _ = worker.join();
                }
            });
            Self {
                addr,
                state,
                accept_thread: Some(accept_thread),
            }
        }

        fn endpoint(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn insert_object(&self, path: &str, bytes: Vec<u8>) {
            self.state
                .objects
                .lock()
                .expect("lock mock objects")
                .insert(path.to_owned(), bytes);
        }

        fn get_object(&self, path: &str) -> Option<Vec<u8>> {
            self.state
                .objects
                .lock()
                .expect("lock mock objects")
                .get(path)
                .cloned()
        }

        fn connection_count(&self) -> usize {
            self.state.connections.load(Ordering::SeqCst)
        }

        fn request_count(&self) -> usize {
            self.state.requests.load(Ordering::SeqCst)
        }

        fn head_count(&self) -> usize {
            self.state.head_requests.load(Ordering::SeqCst)
        }

        fn range_count(&self) -> usize {
            self.state.range_requests.load(Ordering::SeqCst)
        }

        fn aborted_upload_count(&self) -> usize {
            self.state.aborted_uploads.load(Ordering::SeqCst)
        }

        fn seen_if_none_match(&self) -> Vec<Option<String>> {
            self.state
                .seen_if_none_match
                .lock()
                .expect("lock if-none-match log")
                .clone()
        }

        fn complete_if_none_match(&self) -> Vec<Option<String>> {
            self.state
                .complete_if_none_match
                .lock()
                .expect("lock complete if-none-match log")
                .clone()
        }

        fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
            query.split('&').find_map(|pair| {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                (k == key).then_some(v)
            })
        }

        fn parse_byte_range(header: &str, total: usize) -> Option<(usize, usize)> {
            let spec = header.strip_prefix("bytes=")?;
            let (start_str, end_str) = spec.split_once('-')?;
            let start = start_str.parse::<usize>().ok()?;
            let end = if end_str.is_empty() {
                total.checked_sub(1)?
            } else {
                end_str.parse::<usize>().ok()?.min(total.checked_sub(1)?)
            };
            (start <= end && end < total).then_some((start, end))
        }

        fn read_request(
            reader: &mut io::BufReader<std::net::TcpStream>,
        ) -> Option<MockHttpRequest> {
            use std::io::BufRead;

            let mut request_line = String::new();
            match reader.read_line(&mut request_line) {
                Ok(0) | Err(_) => return None,
                Ok(_) => {}
            }
            let mut parts = request_line.split_whitespace();
            let method = parts.next()?.to_owned();
            let raw_target = parts.next()?;
            let (path_str, query_str) = raw_target.split_once('?').unwrap_or((raw_target, ""));
            let path = path_str.to_owned();
            let query = query_str.to_owned();

            let mut headers = BTreeMap::new();
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => return None,
                    Ok(_) => {}
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
                }
            }

            let content_length = headers
                .get("content-length")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = vec![0_u8; content_length];
            if content_length > 0 && reader.read_exact(&mut body).is_err() {
                return None;
            }
            Some(MockHttpRequest {
                method,
                path,
                query,
                headers,
                body,
            })
        }

        fn handle_get(
            writer: &mut std::net::TcpStream,
            state: &MockS3State,
            path: &str,
            headers: &BTreeMap<String, String>,
            connection_header: &str,
        ) -> io::Result<()> {
            let object = state
                .objects
                .lock()
                .expect("lock mock objects")
                .get(path)
                .cloned();
            let Some(data) = object else {
                return write!(
                    writer,
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: {connection_header}\r\n\r\n"
                );
            };
            if let Some(range_header) = headers.get("range") {
                state.range_requests.fetch_add(1, Ordering::SeqCst);
                if let Some((start, end)) = Self::parse_byte_range(range_header, data.len()) {
                    let slice = &data[start..=end];
                    write!(
                        writer,
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{end}/{}\r\nConnection: {connection_header}\r\n\r\n",
                        slice.len(),
                        data.len()
                    )?;
                    return writer.write_all(slice);
                }
                return write!(
                    writer,
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: {connection_header}\r\n\r\n"
                );
            }
            write!(
                writer,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {connection_header}\r\n\r\n",
                data.len()
            )?;
            writer.write_all(&data)
        }

        fn handle_post(
            writer: &mut std::net::TcpStream,
            state: &MockS3State,
            path: &str,
            query: &str,
            headers: &BTreeMap<String, String>,
            connection_header: &str,
        ) -> io::Result<()> {
            let key = path
                .strip_prefix("/mabox/")
                .unwrap_or(path.trim_start_matches('/'));
            if Self::query_param(query, "uploads").is_some() {
                let upload_id = format!(
                    "upload-{}",
                    state.next_upload_id.fetch_add(1, Ordering::SeqCst)
                );
                state
                    .multipart_uploads
                    .lock()
                    .expect("lock multipart uploads")
                    .insert(upload_id.clone(), BTreeMap::new());
                let xml = format!(
                    "<InitiateMultipartUploadResult><Bucket>mabox</Bucket><Key>{key}</Key><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>"
                );
                return write!(
                    writer,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: {connection_header}\r\n\r\n{xml}",
                    xml.len()
                );
            }
            if let Some(upload_id) = Self::query_param(query, "uploadId") {
                let if_none_match = headers.get("if-none-match").cloned();
                state
                    .complete_if_none_match
                    .lock()
                    .expect("lock complete if-none-match log")
                    .push(if_none_match.clone());
                let mut objects = state.objects.lock().expect("lock mock objects");
                if if_none_match.as_deref() == Some("*") && objects.contains_key(path) {
                    drop(objects);
                    return write!(
                        writer,
                        "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: {connection_header}\r\n\r\n"
                    );
                }
                let parts = state
                    .multipart_uploads
                    .lock()
                    .expect("lock multipart uploads")
                    .remove(upload_id)
                    .unwrap_or_default();
                let assembled: Vec<u8> = parts.into_values().flatten().collect();
                objects.insert(path.to_owned(), assembled);
                drop(objects);
                let xml = format!(
                    "<CompleteMultipartUploadResult><Bucket>mabox</Bucket><Key>{key}</Key><ETag>\"mp-etag\"</ETag></CompleteMultipartUploadResult>"
                );
                return write!(
                    writer,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: {connection_header}\r\n\r\n{xml}",
                    xml.len()
                );
            }
            write!(
                writer,
                "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: {connection_header}\r\n\r\n"
            )
        }

        fn handle_put(
            writer: &mut std::net::TcpStream,
            state: &MockS3State,
            path: String,
            query: &str,
            headers: &BTreeMap<String, String>,
            body: Vec<u8>,
            connection_header: &str,
        ) -> io::Result<()> {
            if let Some(upload_id) = Self::query_param(query, "uploadId") {
                let part_number = Self::query_param(query, "partNumber")
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(0);
                state
                    .multipart_uploads
                    .lock()
                    .expect("lock multipart uploads")
                    .entry(upload_id.to_owned())
                    .or_default()
                    .insert(part_number, body);
                return write!(
                    writer,
                    "HTTP/1.1 200 OK\r\nETag: \"part-{part_number}\"\r\nContent-Length: 0\r\nConnection: {connection_header}\r\n\r\n"
                );
            }
            let if_none_match = headers.get("if-none-match").cloned();
            state
                .seen_if_none_match
                .lock()
                .expect("lock if-none-match log")
                .push(if_none_match.clone());
            let mut objects = state.objects.lock().expect("lock mock objects");
            if if_none_match.as_deref() == Some("*") && objects.contains_key(&path) {
                drop(objects);
                return write!(
                    writer,
                    "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: {connection_header}\r\n\r\n"
                );
            }
            objects.insert(path, body);
            drop(objects);
            write!(
                writer,
                "HTTP/1.1 200 OK\r\nETag: \"mock-etag\"\r\nContent-Length: 0\r\nConnection: {connection_header}\r\n\r\n"
            )
        }

        fn serve_connection(stream: std::net::TcpStream, state: &MockS3State) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let Ok(mut writer) = stream.try_clone() else {
                return;
            };
            let mut reader = io::BufReader::new(stream);

            while let Some(MockHttpRequest {
                method,
                path,
                query,
                headers,
                body,
            }) = Self::read_request(&mut reader)
            {
                state.requests.fetch_add(1, Ordering::SeqCst);
                let should_close = headers
                    .get("connection")
                    .is_some_and(|value| value.eq_ignore_ascii_case("close"));
                let connection_header = if should_close { "close" } else { "keep-alive" };

                let write_result = match method.as_str() {
                    "HEAD" => {
                        state.head_requests.fetch_add(1, Ordering::SeqCst);
                        let len = state
                            .objects
                            .lock()
                            .expect("lock mock objects")
                            .get(&path)
                            .map(Vec::len);
                        if let Some(len) = len {
                            write!(
                                writer,
                                "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nAccept-Ranges: bytes\r\nConnection: {connection_header}\r\n\r\n"
                            )
                        } else {
                            write!(
                                writer,
                                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: {connection_header}\r\n\r\n"
                            )
                        }
                    }
                    "GET" => {
                        Self::handle_get(&mut writer, state, &path, &headers, connection_header)
                    }
                    "POST" => Self::handle_post(
                        &mut writer,
                        state,
                        &path,
                        &query,
                        &headers,
                        connection_header,
                    ),
                    "PUT" => Self::handle_put(
                        &mut writer,
                        state,
                        path,
                        &query,
                        &headers,
                        body,
                        connection_header,
                    ),
                    "DELETE" => {
                        if let Some(upload_id) = Self::query_param(&query, "uploadId") {
                            state
                                .multipart_uploads
                                .lock()
                                .expect("lock multipart uploads")
                                .remove(upload_id);
                            state.aborted_uploads.fetch_add(1, Ordering::SeqCst);
                            write!(
                                writer,
                                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: {connection_header}\r\n\r\n"
                            )
                        } else if state
                            .objects
                            .lock()
                            .expect("lock mock objects")
                            .remove(&path)
                            .is_some()
                        {
                            write!(
                                writer,
                                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: {connection_header}\r\n\r\n"
                            )
                        } else {
                            write!(
                                writer,
                                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: {connection_header}\r\n\r\n"
                            )
                        }
                    }
                    _ => write!(
                        writer,
                        "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: {connection_header}\r\n\r\n"
                    ),
                };

                if write_result.and_then(|()| writer.flush()).is_err() || should_close {
                    break;
                }
            }
        }
    }

    impl Drop for MockS3Server {
        fn drop(&mut self) {
            self.state.shutdown.store(true, Ordering::SeqCst);
            let _ = std::net::TcpStream::connect(self.addr);
            if let Some(handle) = self.accept_thread.take() {
                let _ = handle.join();
            }
        }
    }

    #[test]
    fn s3_object_store_reuses_pooled_connections_across_range_gets() {
        let server = MockS3Server::start();
        let payload: Vec<u8> = (0_usize..65_536)
            .map(|idx| u8::try_from((idx * 13 + (idx >> 8) * 7) & 0xFF).expect("masked byte"))
            .collect();
        server.insert_object("/mabox/blobs/pooled", payload.clone());

        let store = S3ObjectStore::new(
            &server.endpoint(),
            "mabox",
            "us-east-1",
            Some("access-key"),
            Some("secret-key"),
            None,
        )
        .expect("build S3 store");

        // Sequential range reads must reuse the exact same keep-alive TCP connection.
        for slot in 0_u64..8 {
            let offset = slot * 4096;
            let got = store
                .get_range("blobs/pooled", offset, 4096)
                .expect("sequential range get");
            let start = usize::try_from(offset).expect("offset fits usize");
            assert_eq!(got, &payload[start..start + 4096]);
        }
        assert_eq!(server.request_count(), 8);
        assert!(
            server.connection_count() <= 2,
            "expected pooled keep-alive reuse across 8 sequential requests, got {} connections",
            server.connection_count()
        );

        // Cloning S3ObjectStore must share the same pooled client and runtime.
        let cloned = store.clone();
        for slot in 8_u64..12 {
            let offset = slot * 4096;
            let got = cloned
                .get_range("blobs/pooled", offset, 4096)
                .expect("cloned sequential range get");
            let start = usize::try_from(offset).expect("offset fits usize");
            assert_eq!(got, &payload[start..start + 4096]);
        }
        assert_eq!(server.request_count(), 12);
        assert!(
            server.connection_count() <= 2,
            "expected cloned store to share pooled keep-alive connections across 12 requests, got {} connections",
            server.connection_count()
        );

        // Concurrent range reads share bounded pooled connections (far fewer
        // TCP connections than total HTTP requests; hyper returns keep-alive
        // sockets to its idle pool asynchronously after body completion, so up
        // to ~2 sockets per concurrent worker may be opened under slow CI/cov).
        std::thread::scope(|scope| {
            for worker in 0_u64..4 {
                let worker_store = store.clone();
                let payload_ref = &payload;
                scope.spawn(move || {
                    for iter in 0_u64..8 {
                        let offset = ((worker * 8 + iter) % 16) * 4096;
                        let got = worker_store
                            .get_range("blobs/pooled", offset, 4096)
                            .expect("concurrent range get");
                        let start = usize::try_from(offset).expect("offset fits usize");
                        assert_eq!(got, &payload_ref[start..start + 4096]);
                    }
                });
            }
        });
        assert_eq!(server.request_count(), 44);
        assert!(
            server.connection_count() <= 8,
            "expected bounded pooled connection reuse across {} requests, got {} connections",
            server.request_count(),
            server.connection_count()
        );
    }

    #[test]
    fn s3_object_store_put_if_absent_sends_if_none_match_and_handles_412() {
        let directory = TestDirectory::new("s3-conditional-put");
        let server = MockS3Server::start();
        let store = S3ObjectStore::new(
            &server.endpoint(),
            "mabox",
            "us-east-1",
            Some("access-key"),
            Some("secret-key"),
            None,
        )
        .expect("build S3 store");

        let first_source = directory.path.join("first.bin");
        let second_source = directory.path.join("second.bin");
        fs::write(&first_source, b"first-immutable-payload").expect("write first");
        fs::write(&second_source, b"second-should-not-overwrite").expect("write second");

        let created = store
            .put_if_absent("blobs/conditional", &first_source)
            .expect("first conditional put");
        assert!(created);
        assert_eq!(server.head_count(), 0);

        let inserted_again = store
            .put_if_absent("blobs/conditional", &second_source)
            .expect("second conditional put maps 412 to Ok(false)");
        assert!(!inserted_again);
        assert_eq!(server.head_count(), 0);
        assert_eq!(
            server.seen_if_none_match(),
            vec![Some("*".to_owned()), Some("*".to_owned())]
        );

        let downloaded = directory.path.join("downloaded.bin");
        let size = store
            .get("blobs/conditional", &downloaded)
            .expect("get preserved object");
        assert_eq!(size, b"first-immutable-payload".len() as u64);
        assert_eq!(
            fs::read(&downloaded).expect("read downloaded"),
            b"first-immutable-payload"
        );

        assert!(store.contains("blobs/conditional").expect("contains hit"));
        assert!(!store.contains("blobs/missing").expect("contains miss"));

        let streamed_bytes = store
            .put_reader(
                "blobs/streamed",
                Box::new(io::Cursor::new(b"streamed-s3-body".to_vec())),
            )
            .expect("streaming put");
        assert_eq!(streamed_bytes, b"streamed-s3-body".len() as u64);
        let streamed_dst = directory.path.join("streamed.bin");
        store
            .get("blobs/streamed", &streamed_dst)
            .expect("get streamed object");
        assert_eq!(
            fs::read(&streamed_dst).expect("read streamed"),
            b"streamed-s3-body"
        );

        store
            .delete("blobs/conditional")
            .expect("delete existing object");
        store
            .delete("blobs/never-existed")
            .expect("delete missing object is idempotent");
    }

    #[test]
    fn s3_object_store_striped_large_object_get_reassembles_exact_bytes() {
        let directory = TestDirectory::new("s3-striped-get");
        let server = MockS3Server::start();
        let total_len =
            usize::try_from(S3_PARALLEL_DOWNLOAD_STRIPE_BYTES).expect("stripe size fits usize") * 2
                + 12_345;
        let payload: Vec<u8> = (0..total_len)
            .map(|idx| {
                u8::try_from((idx * 31 + (idx >> 8) * 17 + (idx >> 16) * 5) & 0xFF)
                    .expect("masked byte")
            })
            .collect();
        server.insert_object("/mabox/blobs/large-striped", payload.clone());
        server.insert_object("/mabox/manifests/sb/cp.json", b"{\"ok\":true}".to_vec());

        let store = S3ObjectStore::new(
            &server.endpoint(),
            "mabox",
            "us-east-1",
            Some("access-key"),
            Some("secret-key"),
            None,
        )
        .expect("build S3 store");

        let large_dst = directory.path.join("large.bin");
        let downloaded_len = store
            .get("blobs/large-striped", &large_dst)
            .expect("striped get large object");
        assert_eq!(downloaded_len, total_len as u64);
        assert_eq!(
            fs::read(&large_dst).expect("read reassembled file"),
            payload
        );
        #[cfg(unix)]
        {
            assert_eq!(server.head_count(), 1);
            assert_eq!(server.range_count(), 3);
            assert!(server.connection_count() <= DEFAULT_S3_CONCURRENT_DOWNLOADS);
        }

        // Small non-blob manifests skip the HEAD probe and use single GET.
        let heads_before = server.head_count();
        let manifest_dst = directory.path.join("manifest.json");
        let manifest_len = store
            .get("manifests/sb/cp.json", &manifest_dst)
            .expect("get small manifest");
        assert_eq!(manifest_len, b"{\"ok\":true}".len() as u64);
        assert_eq!(
            fs::read(&manifest_dst).expect("read manifest"),
            b"{\"ok\":true}"
        );
        assert_eq!(server.head_count(), heads_before);
    }

    #[test]
    fn s3_object_store_endpoint_style_detection() {
        let express = S3ObjectStore::new(
            "https://s3express-use1-az4.us-east-1.amazonaws.com",
            "mabox--use1-az4--x-s3",
            "us-east-1",
            Some("access-key"),
            Some("secret-key"),
            None,
        )
        .expect("S3 Express store");
        assert!(!express.bucket.is_path_style());
        assert!(express.bucket.is_subdomain_style());
        assert_eq!(
            express.bucket.url(),
            "https://mabox--use1-az4--x-s3.s3express-use1-az4.us-east-1.amazonaws.com"
        );

        let express_upper = S3ObjectStore::new(
            "https://S3EXPRESS-usw2-az1.us-west-2.amazonaws.com:443/",
            "mabox--usw2-az1--x-s3",
            "us-west-2",
            Some("access-key"),
            Some("secret-key"),
            None,
        )
        .expect("uppercase S3 Express store");
        assert!(!express_upper.bucket.is_path_style());

        let regional = S3ObjectStore::new(
            "https://s3.us-east-1.amazonaws.com",
            "mabox",
            "us-east-1",
            Some("access-key"),
            Some("secret-key"),
            None,
        )
        .expect("standard S3 store");
        assert!(regional.bucket.is_path_style());
        assert_eq!(
            regional.bucket.url(),
            "https://s3.us-east-1.amazonaws.com/mabox"
        );

        let minio = S3ObjectStore::new(
            "http://127.0.0.1:9000",
            "mabox",
            "us-east-1",
            Some("access-key"),
            Some("secret-key"),
            None,
        )
        .expect("MinIO store");
        assert!(minio.bucket.is_path_style());
        assert_eq!(minio.bucket.url(), "http://127.0.0.1:9000/mabox");

        let path_with_express_segment = S3ObjectStore::new(
            "https://minio.example.test/s3express-prefix",
            "mabox",
            "us-east-1",
            Some("access-key"),
            Some("secret-key"),
            None,
        )
        .expect("path-prefixed custom S3 store");
        assert!(path_with_express_segment.bucket.is_path_style());

        assert_eq!(
            minio.concurrent_downloads(),
            DEFAULT_S3_CONCURRENT_DOWNLOADS
        );
        assert_eq!(
            minio
                .clone()
                .with_concurrent_downloads(0)
                .concurrent_downloads(),
            1
        );
        assert_eq!(minio.with_concurrent_downloads(8).concurrent_downloads(), 8);
    }

    #[test]
    fn s3_object_store_multipart_put_and_conditional_complete() {
        let directory = TestDirectory::new("s3-multipart-put");
        let server = MockS3Server::start();
        let store = S3ObjectStore::new(
            &server.endpoint(),
            "mabox",
            "us-east-1",
            Some("access-key"),
            Some("secret-key"),
            None,
        )
        .expect("build S3 store");

        let payload_len = s3::bucket::CHUNK_SIZE + 4096;
        let payload: Vec<u8> = (0..payload_len)
            .map(|idx| u8::try_from((idx * 19 + (idx >> 8) * 11) & 0xFF).expect("masked byte"))
            .collect();
        let source = directory.path.join("multipart.bin");
        fs::write(&source, &payload).expect("write multipart source");

        let put_bytes = store
            .put("blobs/mp-regular", &source)
            .expect("regular multipart put");
        assert_eq!(put_bytes, payload_len as u64);
        assert_eq!(
            server.get_object("/mabox/blobs/mp-regular"),
            Some(payload.clone())
        );

        let inserted = store
            .put_if_absent("blobs/mp-cond", &source)
            .expect("conditional multipart put (absent)");
        assert!(inserted);
        assert_eq!(server.get_object("/mabox/blobs/mp-cond"), Some(payload));

        // Second put_if_absent short-circuits via pooled HEAD before uploading parts.
        let requests_before = server.request_count();
        let inserted_again = store
            .put_if_absent("blobs/mp-cond", &source)
            .expect("conditional multipart put (exists via HEAD)");
        assert!(!inserted_again);
        assert_eq!(server.request_count(), requests_before + 1);

        // Simulated race after HEAD miss: conditional CompleteMultipartUpload
        // receives 412, aborts the upload, and returns Ok(false).
        let race_inserted = store
            .put_multipart("blobs/mp-cond", &source, true)
            .expect("conditional multipart race maps 412 to Ok(false)");
        assert!(!race_inserted);
        assert_eq!(server.aborted_upload_count(), 1);
        assert_eq!(
            server.complete_if_none_match(),
            vec![None, Some("*".to_owned()), Some("*".to_owned())]
        );
    }

    #[test]
    fn layer_store_fetches_missing_checkpoint_data_from_remote_backend() {
        let directory = TestDirectory::new("remote-layer-store");
        let remote = FilesystemObjectStore::new(directory.path.join("remote"));
        let backend = Arc::new(ObjectArtifactBackend::new(remote));
        let local = LayerStore::with_backend(
            directory.path.join("writer"),
            LayerStoreConfig::default(),
            backend.clone(),
        );
        let base = local.put_bytes(b"base rootfs").expect("publish base");
        let writable = local
            .create_writable_layer("sandbox-a", &base.digest)
            .expect("create writable");
        fs::write(&writable.path, b"mutated rootfs").expect("mutate rootfs");
        let snapshot = directory.path.join("snapshot");
        let memory = directory.path.join("memory");
        fs::write(&snapshot, b"snapshot").expect("write snapshot");
        fs::write(&memory, b"memory").expect("write memory");
        local
            .commit_checkpoint(
                "sandbox-a",
                "checkpoint-1",
                &base.digest,
                &writable.path,
                &snapshot,
                &memory,
            )
            .expect("publish checkpoint");

        let restored_store = LayerStore::with_backend(
            directory.path.join("reader"),
            LayerStoreConfig::default(),
            backend,
        );
        let restored = restored_store
            .restore_checkpoint_as("sandbox-b", "sandbox-a", "checkpoint-1")
            .expect("restore from remote");
        assert_eq!(
            fs::read(restored.writable_rootfs).expect("read restored rootfs"),
            b"mutated rootfs"
        );
        assert_eq!(
            fs::read(restored.snapshot_path).expect("read restored snapshot"),
            b"snapshot"
        );
        assert_eq!(
            fs::read(restored.memory_path).expect("read restored memory"),
            b"memory"
        );
    }

    #[test]
    fn restore_refetches_a_local_blob_after_remote_durability_commit() {
        let directory = TestDirectory::new("remote-refetch");
        let remote = FilesystemObjectStore::new(directory.path.join("remote"));
        let backend = Arc::new(ObjectArtifactBackend::new(remote));
        let store = LayerStore::with_backend(
            directory.path.join("writer"),
            LayerStoreConfig::default(),
            backend,
        );
        let base = store.put_bytes(b"base").expect("publish base");
        let writable = store
            .create_writable_layer("sandbox-a", &base.digest)
            .expect("create writable");
        fs::write(&writable.path, b"writable").expect("write writable");
        let snapshot = directory.path.join("snapshot");
        let memory = directory.path.join("memory");
        fs::write(&snapshot, b"snapshot").expect("write snapshot");
        fs::write(&memory, b"memory").expect("write memory");
        let manifest = store
            .commit_checkpoint(
                "sandbox-a",
                "checkpoint-1",
                &base.digest,
                &writable.path,
                &snapshot,
                &memory,
            )
            .expect("publish checkpoint");

        fs::write(store.object_path(&manifest.memory.digest), b"truncated")
            .expect("corrupt local memory object");
        fs::write(
            store.object_path(&manifest.writable_layer.digest),
            b"truncated",
        )
        .expect("corrupt local writable object");
        let restored = store
            .restore_checkpoint_as("sandbox-b", "sandbox-a", "checkpoint-1")
            .expect("refetch corrupted local object");
        assert_eq!(
            fs::read(restored.writable_rootfs).expect("read refetched writable object"),
            b"writable"
        );
        assert_eq!(
            fs::read(restored.memory_path).expect("read restored memory"),
            b"memory"
        );
    }

    #[test]
    fn two_node_restore_survives_source_cache_eviction() {
        let directory = TestDirectory::new("two-node-restore");
        let remote = FilesystemObjectStore::new(directory.path.join("remote"));
        let backend = Arc::new(ObjectArtifactBackend::new(remote.clone()));

        // The writer and reader have independent node-local roots. Only the
        // object backend is shared, which models two workers on separate
        // machines with a durable remote artifact service.
        let writer_root = directory.path.join("writer-node");
        let writer =
            LayerStore::with_backend(&writer_root, LayerStoreConfig::default(), backend.clone());
        let base = writer.put_bytes(b"base-layer").expect("publish base");
        let writable = writer
            .create_writable_layer("sandbox-source", &base.digest)
            .expect("create source layer");
        fs::write(&writable.path, b"disk-state-from-source").expect("write disk state");
        let snapshot = directory.path.join("source.snapshot");
        let memory = directory.path.join("source.memory");
        fs::write(&snapshot, b"vm-state-from-source").expect("write vm state");
        fs::write(&memory, b"memory-state-from-source").expect("write memory state");
        let manifest = writer
            .commit_checkpoint(
                "sandbox-source",
                "checkpoint-cross-node",
                &base.digest,
                &writable.path,
                &snapshot,
                &memory,
            )
            .expect("publish source checkpoint");

        // Simulate source-node loss or cache eviction. The immutable remote
        // manifest and blobs remain available for a different worker.
        fs::remove_dir_all(&writer_root).expect("evict source node cache");
        assert!(
            remote
                .list("manifests/")
                .expect("list remote manifests")
                .iter()
                .any(|key| key.contains("checkpoint-cross-node"))
        );

        let target_root = directory.path.join("target-node");
        let target = LayerStore::with_backend(&target_root, LayerStoreConfig::default(), backend);
        let restored = target
            .restore_checkpoint_as("sandbox-target", "sandbox-source", "checkpoint-cross-node")
            .expect("restore on target node");
        assert_eq!(restored.manifest, manifest);
        assert_ne!(restored.writable_rootfs, writable.path);
        assert_eq!(
            fs::read(restored.writable_rootfs).expect("read target disk state"),
            b"disk-state-from-source"
        );
        assert_eq!(
            fs::read(restored.snapshot_path).expect("read target vm state"),
            b"vm-state-from-source"
        );
        assert_eq!(
            fs::read(restored.memory_path).expect("read target memory state"),
            b"memory-state-from-source"
        );
    }

    #[test]
    #[allow(clippy::default_trait_access)]
    fn gcs_error_classifiers_match_rpc_and_http_statuses() {
        use google_cloud_gax::error::Error as GaxError;
        use google_cloud_gax::error::rpc::Status as GaxStatus;

        let rpc_not_found = GaxError::service(
            GaxStatus::default()
                .set_code(GcsRpcCode::NotFound)
                .set_message("No such object: bucket/blobs/sha256/ab/cd"),
        );
        assert!(GcsObjectStore::is_not_found(&rpc_not_found));
        assert!(!GcsObjectStore::is_precondition_failed(&rpc_not_found));

        let http_not_found = GaxError::http(404, Default::default(), bytes::Bytes::new());
        assert!(GcsObjectStore::is_not_found(&http_not_found));

        let rpc_precondition = GaxError::service(
            GaxStatus::default()
                .set_code(GcsRpcCode::FailedPrecondition)
                .set_message("At least one of the pre-conditions you specified did not hold."),
        );
        assert!(GcsObjectStore::is_precondition_failed(&rpc_precondition));
        assert!(!GcsObjectStore::is_not_found(&rpc_precondition));

        let http_precondition = GaxError::http(412, Default::default(), bytes::Bytes::new());
        assert!(GcsObjectStore::is_precondition_failed(&http_precondition));

        let permission_denied = GaxError::service(
            GaxStatus::default()
                .set_code(GcsRpcCode::PermissionDenied)
                .set_message("Access denied"),
        );
        assert!(!GcsObjectStore::is_not_found(&permission_denied));
        assert!(!GcsObjectStore::is_precondition_failed(&permission_denied));
    }

    #[test]
    fn verified_cache_detects_large_blob_in_place_corruption() {
        let directory = TestDirectory::new("verified-cache-corrupt");
        let store = LayerStore::new(&directory.path);
        let payload = vec![0xAB_u8; 128 * 1024];
        let blob = store.put_bytes(&payload).expect("put large blob");
        // First verify hits the lock-free verified fingerprint cache.
        assert_eq!(store.verify(&blob.digest).expect("cached verify"), blob);

        // Overwrite with exact same length: ctime/mtime change invalidates cache.
        let mut tampered = payload;
        tampered[4096] ^= 0xFF;
        let path = store.resolve(&blob.digest).expect("resolve");
        fs::write(&path, &tampered).expect("tamper large blob");
        assert!(matches!(
            store.verify(&blob.digest),
            Err(StorageError::CorruptBlob { .. })
        ));
    }

    #[test]
    fn compressed_put_precompressed_if_absent_skips_recompression_for_existing_blob() {
        let directory = TestDirectory::new("compressed-if-absent-skip");
        let source = directory.path.join("payload.bin");
        fs::write(&source, vec![0x42_u8; 128 * 1024]).expect("write source");
        let inner = StreamingObjectStore::default();
        let store = CompressedObjectStore::new(inner.clone(), 1024);

        assert!(
            store
                .put_precompressed_if_absent("blobs/reuse", &source, None, false, 128 * 1024)
                .expect("first upload")
        );
        assert!(
            !store
                .put_precompressed_if_absent("blobs/reuse", &source, None, false, 128 * 1024)
                .expect("second upload skips existing")
        );
        assert_eq!(inner.stream_puts.load(AtomicOrdering::Relaxed), 0);
        assert!(inner.contains_calls.load(AtomicOrdering::Relaxed) >= 2);
    }

    #[test]
    fn positive_remote_existence_cache_skips_repeat_probes_and_invalidates_on_remove() {
        let directory = TestDirectory::new("positive-existence-cache");
        let remote = CountingObjectStore {
            inner: FilesystemObjectStore::new(directory.path.join("remote")),
            puts: Arc::new(AtomicUsize::new(0)),
            conditional_puts: Arc::new(AtomicUsize::new(0)),
        };
        let source = directory.path.join("blob.bin");
        fs::write(&source, b"cached remote payload").expect("write source");
        let digest = Digest::from_bytes(b"cached remote payload");
        let backend = ObjectArtifactBackend::new(remote.clone()).with_positive_existence_cache();

        backend
            .publish_blob(&digest, &source)
            .expect("first publish");
        assert_eq!(remote.conditional_puts.load(AtomicOrdering::Relaxed), 1);

        // Second publish hits the lock-free papaya cache without touching remote.
        backend
            .publish_blob(&digest, &source)
            .expect("cached publish");
        assert_eq!(remote.conditional_puts.load(AtomicOrdering::Relaxed), 1);

        // Removal invalidates the cache entry so a subsequent publish hits remote again.
        backend.remove_blob(&digest).expect("remove blob");
        backend
            .publish_blob(&digest, &source)
            .expect("re-publish after remove");
        assert_eq!(remote.conditional_puts.load(AtomicOrdering::Relaxed), 2);
    }

    #[test]
    fn lock_free_parallel_puts_and_restores_succeed_without_store_lock() {
        let directory = TestDirectory::new("lock-free-parallel");
        let store = LayerStore::new(&directory.path);
        let base = store.put_bytes(&vec![0x11_u8; 128 * 1024]).expect("base");
        thread::scope(|scope| {
            for worker in 0..8_usize {
                let store = store.clone();
                let base_digest = base.digest.clone();
                scope.spawn(move || {
                    for iter in 0..4_usize {
                        let data = format!("worker-{worker}-iter-{iter}").into_bytes();
                        let b = store.put_bytes(&data).expect("put bytes");
                        assert_eq!(store.verify(&b.digest).expect("verify"), b);
                        assert_eq!(
                            store.verify(&base_digest).expect("verify base").bytes,
                            128 * 1024
                        );
                    }
                });
            }
        });
    }

    fn mutate_in_place(path: &Path, writes: &[(u64, &[u8])]) {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .expect("open file for in-place mutation");
        for &(offset, payload) in writes {
            file.seek(SeekFrom::Start(offset)).expect("seek file");
            file.write_all(payload).expect("write mutation");
        }
        file.sync_all().expect("sync mutated file");
    }

    fn assert_cas_blob_intact(store: &LayerStore, expected: &BlobRef, expected_bytes: &[u8]) {
        let object = store.object_path(&expected.digest);
        assert_eq!(fs::read(&object).expect("read CAS object"), expected_bytes);
        assert_eq!(
            file_blob_ref(&object).expect("rehash CAS object"),
            *expected
        );
        assert_eq!(
            store.verify(&expected.digest).expect("verify CAS object"),
            *expected
        );
    }

    #[test]
    fn cow_reflink_copy_atomic_isolates_mutations_from_cas_blob() {
        let directory = TestDirectory::new("cow-reflink-isolation");
        let store = LayerStore::new(&directory.path);
        let original_base: Vec<u8> = (0_usize..(256 * 1024))
            .map(|i| u8::try_from((i.wrapping_mul(31).wrapping_add(7)) % 256).expect("byte"))
            .collect();
        let base = store.put_bytes(&original_base).expect("put base blob");

        // Mutate a writable layer in-place (without truncating) to verify CoW
        // reflink isolation from the immutable CAS object.
        let writable = store
            .create_writable_layer("sandbox-a", &base.digest)
            .expect("create writable layer");
        mutate_in_place(
            &writable.path,
            &[
                (0, b"MUTATED-ROOTFS-HEAD"),
                (128 * 1024, b"MUTATED-ROOTFS-MID"),
            ],
        );
        assert_cas_blob_intact(&store, &base, &original_base);

        // Commit a checkpoint with a 256 KiB memory image, restore to a private
        // memory file via copy_atomic, and mutate both restored files in-place.
        let staging = directory.path.join("input");
        fs::create_dir_all(&staging).expect("create staging");
        let snapshot = staging.join("snapshot");
        let memory = staging.join("memory");
        let original_memory: Vec<u8> = (0_usize..(256 * 1024))
            .map(|i| u8::try_from((i.wrapping_mul(17).wrapping_add(3)) % 256).expect("byte"))
            .collect();
        fs::write(&snapshot, b"vm state payload").expect("write snapshot");
        fs::write(&memory, &original_memory).expect("write memory");
        let committed_writable = fs::read(&writable.path).expect("read committed writable");
        let manifest = store
            .commit_checkpoint(
                "sandbox-a",
                "checkpoint-1",
                &base.digest,
                &writable.path,
                &snapshot,
                &memory,
            )
            .expect("commit checkpoint");

        let prepared = store
            .prepare_checkpoint_as("sandbox-child", "sandbox-a", "checkpoint-1")
            .expect("prepare checkpoint");
        let restored_mem = directory.path.join("child-restore").join("restore.mem");
        let restored = store
            .finish_prepared_checkpoint_to(prepared, &restored_mem)
            .expect("finish prepared checkpoint");
        mutate_in_place(
            &restored.memory_path,
            &[(0, b"CHILD-MEM-MUTATION"), (200 * 1024, b"CHILD-MEM-TAIL")],
        );
        mutate_in_place(&restored.writable_rootfs, &[(0, b"CHILD-ROOTFS-MUTATION")]);

        assert_cas_blob_intact(&store, &manifest.memory, &original_memory);
        assert_cas_blob_intact(&store, &manifest.base_layer, &original_base);
        assert_eq!(manifest.writable_layer, manifest.base_layer);
        let packed_disk_delta = manifest
            .writable_delta
            .as_ref()
            .and_then(|delta| delta.packed_blob.as_ref())
            .expect("small rootfs mutation should emit a disk delta packed blob");
        assert_eq!(
            store
                .verify(&packed_disk_delta.digest)
                .expect("packed disk delta CAS blob stays intact"),
            *packed_disk_delta
        );
        let re_restored = store
            .restore_checkpoint_as("sandbox-child-2", "sandbox-a", "checkpoint-1")
            .expect("re-restore checkpoint after child mutation");
        assert_eq!(
            fs::read(&re_restored.writable_rootfs).expect("read re-restored rootfs"),
            committed_writable
        );

        // Verify copy_atomic leaves no temp file behind when source is missing.
        let err_dir = directory.path.join("copy-err");
        let err_dest = err_dir.join("out.bin");
        assert!(copy_atomic(&directory.path.join("missing.bin"), &err_dest).is_err());
        assert_eq!(
            fs::read_dir(&err_dir).expect("read err dir").count(),
            0,
            "failed copy_atomic must not leave temp files behind"
        );
    }

    #[test]
    fn deferred_refs_rebuild_preserves_gc_pin_protection_and_explicit_rebuild() {
        let directory = TestDirectory::new("deferred-refs-gc");
        let store = LayerStore::new(&directory.path);
        let pinned = store.put_bytes(b"pinned blob").expect("put pinned");
        let unpinned = store.put_bytes(b"unpinned blob").expect("put unpinned");

        store.pin("owner-1", &pinned.digest).expect("pin blob");
        assert!(
            !store.refs_path().exists(),
            "pin should defer refs.json rebuild to gc() or rebuild_refs()"
        );

        // GC rebuilds refs.json before sweeping, so the pinned blob is kept and
        // the unpinned blob is collected.
        let first_gc = store
            .gc(SystemTime::now() + Duration::from_secs(301))
            .expect("first gc");
        assert_eq!(first_gc.retained_blobs, 1);
        assert_eq!(first_gc.deleted_blobs, 1);
        assert_eq!(
            store.verify(&pinned.digest).expect("pinned retained"),
            pinned
        );
        assert!(matches!(
            store.verify(&unpinned.digest),
            Err(StorageError::BlobNotFound(_))
        ));

        store.unpin_owner("owner-1").expect("unpin owner");
        // Explicit rebuild_refs refreshes refs.json on demand.
        store.rebuild_refs().expect("explicit rebuild_refs");
        let refs: RefIndex =
            serde_json::from_slice(&fs::read(store.refs_path()).expect("read refs.json"))
                .expect("parse refs.json");
        assert!(refs.blobs.is_empty());

        let second_gc = store
            .gc(SystemTime::now() + Duration::from_secs(301))
            .expect("second gc");
        assert_eq!(second_gc.deleted_blobs, 1);
        assert!(matches!(
            store.verify(&pinned.digest),
            Err(StorageError::BlobNotFound(_))
        ));
    }

    #[test]
    fn thread_local_io_buf_handles_nested_reentrancy_without_panicking() {
        let (outer_len, inner_len) = with_io_buf(|outer| {
            outer[0] = 0xAA;
            let inner_len = with_io_buf(|inner| {
                inner[0] = 0x55;
                inner.len()
            });
            assert_eq!(outer[0], 0xAA);
            (outer.len(), inner_len)
        });
        assert_eq!(outer_len, COPY_BUFFER_BYTES);
        assert_eq!(inner_len, COPY_BUFFER_BYTES);
    }

    #[derive(Clone, Debug)]
    struct TrackingObjectStore {
        inner: FilesystemObjectStore,
        get_calls: Arc<AtomicUsize>,
        downloaded_keys: Arc<LockFreeMap<String, usize>>,
    }

    impl TrackingObjectStore {
        fn new(root: impl Into<PathBuf>) -> Self {
            Self {
                inner: FilesystemObjectStore::new(root),
                get_calls: Arc::new(AtomicUsize::new(0)),
                downloaded_keys: Arc::new(LockFreeMap::new()),
            }
        }

        fn reset_tracking(&self) {
            self.get_calls.store(0, AtomicOrdering::SeqCst);
            self.downloaded_keys.pin().clear();
        }
    }

    impl ObjectStore for TrackingObjectStore {
        fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
            self.inner.put(key, source)
        }

        fn contains(&self, key: &str) -> Result<bool, StorageError> {
            self.inner.contains(key)
        }

        fn put_if_absent(&self, key: &str, source: &Path) -> Result<bool, StorageError> {
            self.inner.put_if_absent(key, source)
        }

        fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
            self.get_calls.fetch_add(1, AtomicOrdering::SeqCst);
            self.downloaded_keys.pin().update_or_insert_with(
                key.to_owned(),
                |count| count + 1,
                || 1,
            );
            self.inner.get(key, destination)
        }

        fn delete(&self, key: &str) -> Result<(), StorageError> {
            self.inner.delete(key)
        }

        fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
            self.inner.list(prefix)
        }
    }

    #[test]
    fn object_backend_list_blobs_does_not_download_objects() {
        let directory = TestDirectory::new("list-blobs-no-get");
        let tracking = TrackingObjectStore::new(directory.path.join("remote"));
        let backend = Arc::new(ObjectArtifactBackend::new(tracking.clone()));
        let store = LayerStore::with_backend(
            directory.path.join("local"),
            LayerStoreConfig::default(),
            backend.clone(),
        );

        let first = store.put_bytes(b"orphan blob one").expect("put first blob");
        let second = store
            .put_bytes(b"orphan blob two")
            .expect("put second blob");
        // Add a `.zst` suffix key for `first` to verify suffix stripping and deduplication.
        let zst_source = directory.path.join("dummy.zst");
        fs::write(&zst_source, b"compressed representation").expect("write zst dummy");
        let zst_key = format!("{}.zst", blob_key(&first.digest));
        tracking.put(&zst_key, &zst_source).expect("put zst key");

        tracking.reset_tracking();
        let listed = backend.list_blobs().expect("list remote blobs");
        assert_eq!(
            tracking.get_calls.load(AtomicOrdering::SeqCst),
            0,
            "list_blobs must derive digests from keys without calling ObjectStore::get"
        );
        let listed_digests: BTreeSet<Digest> = listed.into_iter().map(|blob| blob.digest).collect();
        let expected_digests = BTreeSet::from([first.digest.clone(), second.digest.clone()]);
        assert_eq!(listed_digests, expected_digests);

        // Remote GC enumerates and removes unreferenced blobs without any downloads.
        let report = store.gc_remote().expect("gc remote");
        assert_eq!(report.scanned_blobs, 2);
        assert_eq!(report.deleted_blobs, 2);
        assert_eq!(report.retained_blobs, 0);
        assert_eq!(
            tracking.get_calls.load(AtomicOrdering::SeqCst),
            0,
            "gc_remote must not download blobs while scanning"
        );

        // Also verify with CompressedObjectStore wrapper.
        let compressed_tracking =
            TrackingObjectStore::new(directory.path.join("remote-compressed"));
        let compressed_store = CompressedObjectStore::with_defaults(compressed_tracking.clone());
        let compressed_backend = ObjectArtifactBackend::new(compressed_store);
        let payload = vec![0x5A_u8; 64 * 1024];
        let payload_path = directory.path.join("payload.bin");
        fs::write(&payload_path, &payload).expect("write payload");
        let payload_digest = Digest::from_bytes(&payload);
        compressed_backend
            .publish_blob(&payload_digest, &payload_path)
            .expect("publish compressed blob");

        compressed_tracking.reset_tracking();
        let compressed_listed = compressed_backend
            .list_blobs()
            .expect("list compressed blobs");
        assert_eq!(
            compressed_tracking.get_calls.load(AtomicOrdering::SeqCst),
            0,
            "list_blobs over CompressedObjectStore must perform zero get calls"
        );
        assert_eq!(compressed_listed.len(), 1);
        assert_eq!(compressed_listed[0].digest, payload_digest);
    }

    #[test]
    fn prepare_checkpoint_skips_unused_base_layer_download() {
        let directory = TestDirectory::new("skip-base-layer-download");
        let tracking = TrackingObjectStore::new(directory.path.join("remote"));
        let backend =
            Arc::new(ObjectArtifactBackend::new(tracking.clone()).with_positive_existence_cache());
        let writer = LayerStore::with_backend(
            directory.path.join("writer"),
            LayerStoreConfig::default(),
            backend.clone(),
        );

        let base = writer
            .put_bytes(b"unused-base-rootfs-layer-payload")
            .expect("publish base");
        let writable = writer
            .create_writable_layer("sandbox-src", &base.digest)
            .expect("create writable");
        fs::write(&writable.path, b"mutated-writable-rootfs-payload").expect("write writable");
        let snapshot = directory.path.join("vm.snapshot");
        let memory = directory.path.join("vm.memory");
        fs::write(&snapshot, b"vm-state-payload").expect("write snapshot");
        fs::write(&memory, b"guest-memory-payload").expect("write memory");
        let manifest = writer
            .commit_checkpoint(
                "sandbox-src",
                "checkpoint-1",
                &base.digest,
                &writable.path,
                &snapshot,
                &memory,
            )
            .expect("commit checkpoint");

        tracking.reset_tracking();
        let reader = LayerStore::with_backend(
            directory.path.join("reader"),
            LayerStoreConfig::default(),
            backend,
        );
        let restored = reader
            .restore_checkpoint_as("sandbox-dst", "sandbox-src", "checkpoint-1")
            .expect("restore checkpoint on fresh node");

        assert_eq!(restored.manifest.base_layer.digest, base.digest);
        assert_eq!(
            fs::read(&restored.writable_rootfs).expect("read restored writable"),
            b"mutated-writable-rootfs-payload"
        );
        assert_eq!(
            fs::read(&restored.snapshot_path).expect("read restored snapshot"),
            b"vm-state-payload"
        );
        assert_eq!(
            fs::read(&restored.memory_path).expect("read restored memory"),
            b"guest-memory-payload"
        );

        let downloaded = tracking.downloaded_keys.pin();
        assert!(
            !downloaded.contains_key(&blob_key(&base.digest)),
            "restore must not download unused base_layer blob"
        );
        assert!(downloaded.contains_key(&blob_key(&manifest.writable_layer.digest)));
        assert!(downloaded.contains_key(&blob_key(&manifest.vm_state.digest)));
        assert!(downloaded.contains_key(&blob_key(&manifest.memory.digest)));

        // Base layer remains reachable for remote GC via manifest lineage.
        let gc_report = reader.gc_remote().expect("gc remote");
        assert_eq!(gc_report.deleted_blobs, 0);
        assert_eq!(gc_report.retained_blobs, 4);
    }

    #[test]
    fn remote_backed_cache_eviction_reclaims_unpinned_object_bytes() {
        let directory = TestDirectory::new("remote-cache-reclaim");
        let remote = FilesystemObjectStore::new(directory.path.join("remote"));
        let backend = Arc::new(ObjectArtifactBackend::new(remote));
        let tight_config = LayerStoreConfig {
            hot_cache_capacity_bytes: 32 * 1024,
            warm_cache_capacity_bytes: 160 * 1024,
            gc_grace: Duration::from_secs(300),
        };
        let store = LayerStore::with_backend(
            directory.path.join("remote-backed"),
            tight_config.clone(),
            backend,
        );

        // Use >= VERIFIED_CACHE_MIN_BYTES (64 KiB) blobs so verified_cache eviction is also tested.
        let pinned = store
            .put_bytes(&vec![0xBB_u8; 72 * 1024])
            .expect("put pinned blob");
        store
            .pin("active-sandbox", &pinned.digest)
            .expect("pin active blob");

        let unpinned = store
            .put_bytes(&vec![0xAA_u8; 72 * 1024])
            .expect("put unpinned blob");
        assert!(store.object_path(&unpinned.digest).is_file());
        assert!(
            store
                .cache_path(CacheTier::Warm, &unpinned.digest)
                .is_file()
        );
        assert!(store.verified_cache.pin().contains_key(&unpinned.digest));

        // Age `unpinned` deterministically so eviction order does not depend on coarse mtime ticks.
        let past = SystemTime::now() - Duration::from_secs(60);
        OpenOptions::new()
            .write(true)
            .open(store.object_path(&unpinned.digest))
            .expect("open unpinned object")
            .set_modified(past)
            .expect("age unpinned mtime");

        // Adding a third 72 KiB blob pushes warm cache to 216 KiB > 160 KiB,
        // evicting the unpinned blob from cache/warm AND unlinking objects/sha256/.
        let newest = store
            .put_bytes(&vec![0xCC_u8; 72 * 1024])
            .expect("put newest blob");
        assert!(
            !store.object_path(&unpinned.digest).exists(),
            "remote-backed eviction must unlink unpinned blob from objects/sha256/"
        );
        assert!(!store.cache_path(CacheTier::Warm, &unpinned.digest).exists());
        assert!(!store.cache_path(CacheTier::Hot, &unpinned.digest).exists());
        assert!(
            !store.verified_cache.pin().contains_key(&unpinned.digest),
            "evicted object must be removed from verified_cache"
        );
        assert!(
            store.object_path(&pinned.digest).is_file(),
            "pinned blob must remain in objects/sha256/ during cache eviction"
        );
        assert!(store.object_path(&newest.digest).is_file());

        // Evicted unpinned blob can still be transparently re-fetched from remote.
        assert_eq!(
            store
                .verify(&unpinned.digest)
                .expect("refetch evicted unpinned blob"),
            unpinned
        );

        // Local-only stores must never drop objects/sha256/ during cache eviction.
        let local_only = LayerStore::with_config(directory.path.join("local-only"), tight_config);
        let first_local = local_only
            .put_bytes(&vec![0x11_u8; 72 * 1024])
            .expect("put first local blob");
        let second_local = local_only
            .put_bytes(&vec![0x22_u8; 72 * 1024])
            .expect("put second local blob");
        let third_local = local_only
            .put_bytes(&vec![0x33_u8; 72 * 1024])
            .expect("put third local blob");
        assert!(local_only.object_path(&first_local.digest).is_file());
        assert!(local_only.object_path(&second_local.digest).is_file());
        assert!(local_only.object_path(&third_local.digest).is_file());
    }

    #[test]
    fn compressed_object_store_compresses_2mib_delta_chunks() {
        assert_eq!(DEFAULT_COMPRESSION_MIN_BYTES, 4 * 1024);
        assert_eq!(DEFAULT_COMPRESSION_LEVEL, 3);

        let directory = TestDirectory::new("compress-2mib-delta");
        let inner = FilesystemObjectStore::new(directory.path.join("remote"));
        let store = CompressedObjectStore::new(inner.clone(), DEFAULT_COMPRESSION_MIN_BYTES);
        assert_eq!(store.minimum_bytes(), 4 * 1024);
        assert_eq!(store.level(), 3);

        // 2 MiB compressible incremental memory delta chunk.
        let delta_payload = vec![0x3C_u8; 2 * 1024 * 1024];
        let delta_path = directory.path.join("delta-2mib.bin");
        fs::write(&delta_path, &delta_payload).expect("write 2 MiB delta");
        store
            .put("blobs/delta-2mib", &delta_path)
            .expect("put 2 MiB delta");
        let compressed_delta_key =
            CompressedObjectStore::<FilesystemObjectStore>::compressed_key("blobs/delta-2mib");
        assert!(
            inner
                .contains(&compressed_delta_key)
                .expect("check compressed delta key")
        );
        let compressed_delta_len = fs::metadata(inner.root().join(&compressed_delta_key))
            .expect("stat compressed delta")
            .len();
        assert!(
            compressed_delta_len < 64 * 1024,
            "expected 2 MiB compressible delta to compress well below 64 KiB, got {compressed_delta_len}"
        );
        let restored_delta = directory.path.join("restored-delta.bin");
        store
            .get("blobs/delta-2mib", &restored_delta)
            .expect("get 2 MiB delta");
        assert_eq!(
            fs::read(&restored_delta).expect("read delta"),
            delta_payload
        );

        // 64 KiB compressible vm_state blob via with_defaults().
        let default_store = CompressedObjectStore::with_defaults(inner.clone());
        assert_eq!(default_store.minimum_bytes(), DEFAULT_COMPRESSION_MIN_BYTES);
        assert_eq!(default_store.level(), DEFAULT_COMPRESSION_LEVEL);
        let vm_state_payload = vec![0x7E_u8; 64 * 1024];
        let vm_state_path = directory.path.join("vm-state-64k.bin");
        fs::write(&vm_state_path, &vm_state_payload).expect("write 64 KiB vm_state");
        default_store
            .put("blobs/vm-state-64k", &vm_state_path)
            .expect("put 64 KiB vm_state");
        let compressed_vm_state_key =
            CompressedObjectStore::<FilesystemObjectStore>::compressed_key("blobs/vm-state-64k");
        assert!(
            inner
                .contains(&compressed_vm_state_key)
                .expect("check compressed vm_state key")
        );
        let restored_vm_state = directory.path.join("restored-vm-state.bin");
        default_store
            .get("blobs/vm-state-64k", &restored_vm_state)
            .expect("get 64 KiB vm_state");
        assert_eq!(
            fs::read(&restored_vm_state).expect("read vm_state"),
            vm_state_payload
        );

        // Payloads below the 4 KiB threshold are uploaded raw.
        let tiny_path = directory.path.join("tiny-1k.bin");
        fs::write(&tiny_path, vec![0_u8; 1024]).expect("write tiny blob");
        default_store
            .put("blobs/tiny-1k", &tiny_path)
            .expect("put tiny blob");
        assert!(
            inner
                .contains("blobs/tiny-1k")
                .expect("raw tiny key exists")
        );

        // Custom min_bytes and level constructor.
        let custom_store = CompressedObjectStore::with_min_bytes_and_level(inner, 4 * 1024, 6);
        assert_eq!(custom_store.minimum_bytes(), 4 * 1024);
        assert_eq!(custom_store.level(), 6);
        custom_store
            .put("blobs/custom-level", &vm_state_path)
            .expect("put custom level blob");
        let restored_custom = directory.path.join("restored-custom.bin");
        custom_store
            .get("blobs/custom-level", &restored_custom)
            .expect("get custom level blob");
        assert_eq!(
            fs::read(&restored_custom).expect("read custom level blob"),
            vm_state_payload
        );
    }

    #[test]
    fn publish_blob_skips_rehash_when_known_remote() {
        let directory = TestDirectory::new("publish-blob-skip-rehash");
        let remote = CountingObjectStore {
            inner: FilesystemObjectStore::new(directory.path.join("remote")),
            puts: Arc::new(AtomicUsize::new(0)),
            conditional_puts: Arc::new(AtomicUsize::new(0)),
        };
        let backend = ObjectArtifactBackend::new(remote.clone()).with_positive_existence_cache();
        let source = directory.path.join("payload.bin");
        let payload = b"known-remote-blob-payload";
        fs::write(&source, payload).expect("write payload");
        let digest = Digest::from_bytes(payload);

        let published = backend
            .publish_blob(&digest, &source)
            .expect("initial publish");
        assert_eq!(published.bytes, payload.len() as u64);
        assert_eq!(remote.conditional_puts.load(AtomicOrdering::Relaxed), 1);

        // Mutate the local file in-place with identical length: because `digest`
        // is already confirmed durable in `known_remote`, `publish_blob` skips
        // both SHA-256 re-hashing and remote probes.
        let mut same_len = payload.to_vec();
        same_len[0] ^= 0xFF;
        fs::write(&source, &same_len).expect("overwrite with same length");
        let cached = backend
            .publish_blob(&digest, &source)
            .expect("known-remote publish skips re-hash");
        assert_eq!(cached, published);
        assert_eq!(remote.conditional_puts.load(AtomicOrdering::Relaxed), 1);

        // After invalidating via remove_blob, publish_blob hashes again and catches corruption.
        backend.remove_blob(&digest).expect("remove blob");
        assert!(matches!(
            backend.publish_blob(&digest, &source),
            Err(StorageError::CorruptBlob { .. })
        ));
    }

    const fn assert_send_sync<T: Send + Sync>() {}

    struct Xorshift64(u64);

    impl Xorshift64 {
        fn new(seed: u64) -> Self {
            Self(if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            })
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn fill_bytes(&mut self, out: &mut [u8]) {
            let mut i = 0;
            while i < out.len() {
                let word = self.next_u64().to_le_bytes();
                let take = (out.len() - i).min(word.len());
                out[i..i + take].copy_from_slice(&word[..take]);
                i += take;
            }
        }
    }

    fn write_sparse_diff_file(path: &Path, logical_bytes: u64, writes: &[(u64, &[u8])]) {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)
            .expect("create sparse diff file");
        // Prime sparse extent tracking past the APFS sparse threshold so both
        // macOS APFS and Linux ext4/xfs/tmpfs retain exact holes across close.
        let sentinel_offset = logical_bytes.max(16 * 1024 * 1024);
        file.seek(SeekFrom::Start(sentinel_offset))
            .expect("seek sentinel");
        file.write_all(&[1_u8]).expect("write sentinel");
        file.sync_all().expect("sync sparse sentinel");

        for &(offset, payload) in writes {
            file.seek(SeekFrom::Start(offset)).expect("seek diff write");
            file.write_all(payload).expect("write diff extent");
        }
        file.sync_all().expect("sync diff writes");
        file.set_len(logical_bytes)
            .expect("truncate sparse diff to logical length");
    }

    #[derive(Clone, Debug)]
    struct UploadTrackingObjectStore {
        inner: FilesystemObjectStore,
        uploaded_keys: Arc<LockFreeMap<String, usize>>,
        blob_puts: Arc<AtomicUsize>,
    }

    impl UploadTrackingObjectStore {
        fn new(root: impl Into<PathBuf>) -> Self {
            Self {
                inner: FilesystemObjectStore::new(root),
                uploaded_keys: Arc::new(LockFreeMap::new()),
                blob_puts: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn reset_uploads(&self) {
            self.uploaded_keys.pin().clear();
            self.blob_puts.store(0, AtomicOrdering::SeqCst);
        }
    }

    impl ObjectStore for UploadTrackingObjectStore {
        fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
            self.uploaded_keys
                .pin()
                .update_or_insert_with(key.to_owned(), |count| count + 1, || 1);
            if key.starts_with("blobs/sha256/") {
                self.blob_puts.fetch_add(1, AtomicOrdering::SeqCst);
            }
            self.inner.put(key, source)
        }

        fn contains(&self, key: &str) -> Result<bool, StorageError> {
            self.inner.contains(key)
        }

        fn put_if_absent(&self, key: &str, source: &Path) -> Result<bool, StorageError> {
            if self.inner.contains(key)? {
                return Ok(false);
            }
            self.put(key, source).map(|_| true)
        }

        fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
            self.inner.get(key, destination)
        }

        fn supports_range_get(&self) -> bool {
            self.inner.supports_range_get()
        }

        fn get_range(&self, key: &str, offset: u64, length: u64) -> Result<Vec<u8>, StorageError> {
            self.inner.get_range(key, offset, length)
        }

        fn delete(&self, key: &str) -> Result<(), StorageError> {
            self.inner.delete(key)
        }

        fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
            self.inner.list(prefix)
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn packed_incremental_checkpoint_uploads_single_remote_blob_per_layer() {
        const MEM_BYTES: usize = 4 * 1024 * 1024;
        const EXTENT_COUNT: usize = 20;
        const EXTENT_BYTES: usize = 16 * 1024;
        const EXTENT_STRIDE: usize = 128 * 1024;

        let directory = TestDirectory::new("packed-single-upload");
        let remote = UploadTrackingObjectStore::new(directory.path.join("remote"));
        let backend: Arc<dyn ArtifactBackend> =
            Arc::new(ObjectArtifactBackend::new(remote.clone()).with_positive_existence_cache());
        let writer = LayerStore::with_backend(
            directory.path.join("writer"),
            LayerStoreConfig::default(),
            backend.clone(),
        );

        let base = writer.put_bytes(b"base-rootfs").expect("put base");
        let writable = writer
            .create_writable_layer("sandbox-a", &base.digest)
            .expect("create writable");
        fs::write(&writable.path, b"writable-state").expect("write writable");

        let mut rng = Xorshift64::new(0xA11C_E001);
        let mut expected_memory = vec![0_u8; MEM_BYTES];
        rng.fill_bytes(&mut expected_memory);
        let base_snapshot = directory.path.join("cp1.snapshot");
        let base_memory = directory.path.join("cp1.mem");
        fs::write(&base_snapshot, b"vm-state-1").expect("write base snapshot");
        fs::write(&base_memory, &expected_memory).expect("write base memory");
        writer
            .commit_checkpoint(
                "sandbox-a",
                "cp-1",
                &base.digest,
                &writable.path,
                &base_snapshot,
                &base_memory,
            )
            .expect("commit base checkpoint");

        // Build 20 disjoint sparse dirty extents across the 4 MiB image.
        let mut payloads = Vec::with_capacity(EXTENT_COUNT);
        for idx in 0..EXTENT_COUNT {
            let mut extent = vec![0_u8; EXTENT_BYTES];
            rng.fill_bytes(&mut extent);
            let offset = idx * EXTENT_STRIDE;
            expected_memory[offset..offset + EXTENT_BYTES].copy_from_slice(&extent);
            payloads.push((offset as u64, extent));
        }
        let write_refs: Vec<(u64, &[u8])> = payloads
            .iter()
            .map(|(offset, data)| (*offset, data.as_slice()))
            .collect();
        let diff_memory = directory.path.join("cp2.diff.mem");
        write_sparse_diff_file(&diff_memory, MEM_BYTES as u64, &write_refs);
        let diff_snapshot = directory.path.join("cp2.snapshot");
        fs::write(&diff_snapshot, b"vm-state-2").expect("write diff snapshot");

        remote.reset_uploads();
        let manifest = writer
            .commit_incremental_checkpoint(
                "sandbox-a",
                "cp-2",
                "sandbox-a",
                "cp-1",
                &base.digest,
                &writable.path,
                &diff_snapshot,
                &diff_memory,
            )
            .expect("commit packed incremental checkpoint");

        assert_eq!(manifest.memory_layers.len(), 1);
        let layer = &manifest.memory_layers[0];
        let packed = layer
            .packed_blob
            .as_ref()
            .expect("incremental layer must emit a single packed_blob");
        assert_eq!(layer.chunks.len(), EXTENT_COUNT);
        assert_eq!(packed.bytes, (EXTENT_COUNT * EXTENT_BYTES) as u64);
        for (idx, chunk) in layer.chunks.iter().enumerate() {
            assert_eq!(chunk.offset_bytes, (idx * EXTENT_STRIDE) as u64);
            assert_eq!(chunk.blob.digest, packed.digest);
            assert_eq!(chunk.blob.bytes, EXTENT_BYTES as u64);
            assert_eq!(chunk.blob_offset_bytes, (idx * EXTENT_BYTES) as u64);
        }

        // Only 2 new CAS blobs should be uploaded: new `vm_state` + 1 packed memory blob
        // (NOT 20 separate memory chunk blobs!).
        let uploaded_blob_keys: Vec<String> = remote
            .uploaded_keys
            .pin()
            .keys()
            .filter(|key| key.starts_with("blobs/sha256/"))
            .cloned()
            .collect();
        assert_eq!(
            remote.blob_puts.load(AtomicOrdering::SeqCst),
            2,
            "expected exactly 1 vm_state blob + 1 packed memory blob, got {uploaded_blob_keys:?}"
        );
        assert!(uploaded_blob_keys.contains(&blob_key(&manifest.vm_state.digest)));
        assert!(uploaded_blob_keys.contains(&blob_key(&packed.digest)));

        // Restore on a fresh node sharing only the remote backend and verify bit-for-bit equality.
        let reader = LayerStore::with_backend(
            directory.path.join("reader"),
            LayerStoreConfig::default(),
            backend,
        );
        let restored = reader
            .restore_checkpoint_as("sandbox-b", "sandbox-a", "cp-2")
            .expect("restore packed incremental checkpoint on fresh node");
        assert_eq!(
            fs::read(&restored.memory_path).expect("read restored memory"),
            expected_memory
        );

        let prepared = reader
            .prepare_checkpoint_as("sandbox-ephem", "sandbox-a", "cp-2")
            .expect("prepare packed checkpoint");
        let ephem_path = directory.path.join("ephem-restore.mem");
        let ephem = reader
            .finish_prepared_checkpoint_ephemeral_to(prepared, &ephem_path)
            .expect("ephemeral restore packed checkpoint");
        assert_eq!(
            fs::read(&ephem.memory_path).expect("read ephemeral restored memory"),
            expected_memory
        );

        // Remote GC must retain the packed blob along with all live checkpoint blobs.
        let gc = reader.gc_remote().expect("remote gc");
        assert_eq!(gc.deleted_blobs, 0);
        assert!(gc.retained_blobs >= 6);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn memory_snapshot_view_oracle_matches_materialized_across_five_generations() {
        const MEM_BYTES: usize = 4 * 1024 * 1024;
        const BLOCK: usize = 16 * 1024;
        const PAGE: usize = 4096;

        assert_send_sync::<MemorySnapshotView>();

        let directory = TestDirectory::new("snapshot-view-oracle-5gen");
        let store = LayerStore::new(&directory.path);
        let base = store.put_bytes(b"oracle-base-rootfs").expect("put base");
        let writable = store
            .create_writable_layer("sandbox-oracle", &base.digest)
            .expect("create writable");
        fs::write(&writable.path, b"oracle-writable").expect("write writable");

        let mut rng = Xorshift64::new(0x5EED_CAFE_F00D_1234);
        let mut expected = vec![0_u8; MEM_BYTES];
        rng.fill_bytes(&mut expected);
        // Carve a few explicit all-zero regions in the base memory itself.
        expected[3 * BLOCK..4 * BLOCK].fill(0);
        expected[120 * BLOCK..122 * BLOCK].fill(0);

        let snap0 = directory.path.join("snap-0");
        let mem0 = directory.path.join("mem-0");
        fs::write(&snap0, b"vm-state-0").expect("write snap 0");
        fs::write(&mem0, &expected).expect("write base mem");
        let mut parent_id = String::from("cp-0");
        let mut latest_manifest = store
            .commit_checkpoint(
                "sandbox-oracle",
                &parent_id,
                &base.digest,
                &writable.path,
                &snap0,
                &mem0,
            )
            .expect("commit base checkpoint");

        // Five incremental generations with overlapping dirty writes (left/right
        // partial overlap, interior splits, wider overwrites) and explicit
        // all-zero overwrites on previously non-zero pages.
        let generation_plans: [Vec<(usize, usize, bool)>; 5] = [
            // Gen 1: initial disjoint dirty extents including a 64 KiB block we will later split
            vec![
                (0, 2 * BLOCK, false),
                (10 * BLOCK, 4 * BLOCK, false), // [10..14) will be split in Gen 2
                (30 * BLOCK, 2 * BLOCK, false),
                (50 * BLOCK, BLOCK, true), // zero out non-zero base page
                (200 * BLOCK, 3 * BLOCK, false),
            ],
            // Gen 2: strict interior split of [10..14) with zeros, right-overlap on [30..32)
            vec![
                (11 * BLOCK, 2 * BLOCK, true), // splits Gen 1 [10..14) into [10..11), zero [11..13), [13..14)
                (31 * BLOCK, 2 * BLOCK, false), // partial right overlap on [30..32) -> extends to 33
                (70 * BLOCK, 2 * BLOCK, false),
                (120 * BLOCK, BLOCK, false), // overwrite base zero region with data
                (255 * BLOCK, BLOCK, false), // very last 16 KiB of 4 MiB image
            ],
            // Gen 3: left-overlap on [31..33), overwrite interior zero [12..13) with data, zero Gen 1 head
            vec![
                (0, BLOCK, true),               // zero out Gen 1 [0..1), leaving Gen 1 [1..2) intact
                (12 * BLOCK, BLOCK, false), // leaves [11..12) zero, [12..13) data, [13..14) Gen 1
                (29 * BLOCK, 3 * BLOCK, false), // overlaps [29..32), partially covering Gen 1 & Gen 2
                (90 * BLOCK, 4 * BLOCK, false),
                (201 * BLOCK, BLOCK, true), // zero middle of Gen 1 [200..203)
            ],
            // Gen 4: wide swallow across [89..95), zero out previously dirtied Gen 2 [70..72)
            vec![
                (70 * BLOCK, 2 * BLOCK, true),  // zero previously non-zero Gen 2 region
                (89 * BLOCK, 6 * BLOCK, false), // completely swallows Gen 3 [90..94)
                (150 * BLOCK, 2 * BLOCK, false),
                (154 * BLOCK, 2 * BLOCK, false),
            ],
            // Gen 5: bridge across [151..155), zero out part of Gen 4 [91..93), re-dirty tail
            vec![
                (11 * BLOCK, BLOCK, true),       // re-zero [11..12)
                (91 * BLOCK, 2 * BLOCK, true),   // punch zero hole inside Gen 4 [89..95)
                (151 * BLOCK, 4 * BLOCK, false), // bridges Gen 4 [150..152) and [154..156)
                (254 * BLOCK, 2 * BLOCK, true),  // zero out last 32 KiB including Gen 2 tail
            ],
        ];

        for (gen_idx, plan) in generation_plans.iter().enumerate() {
            let cp_id = format!("cp-{}", gen_idx + 1);
            let mut extent_buffers: Vec<(u64, Vec<u8>)> = Vec::with_capacity(plan.len());
            for &(offset, len, is_zero) in plan {
                let mut payload = vec![0_u8; len];
                if !is_zero {
                    rng.fill_bytes(&mut payload);
                    // Ensure at least one non-zero byte in every 4 KiB page.
                    for page in payload.chunks_mut(PAGE) {
                        if page.iter().all(|&b| b == 0) {
                            page[0] = 0x5A;
                        }
                    }
                }
                expected[offset..offset + len].copy_from_slice(&payload);
                extent_buffers.push((offset as u64, payload));
            }
            let write_refs: Vec<(u64, &[u8])> = extent_buffers
                .iter()
                .map(|(offset, data)| (*offset, data.as_slice()))
                .collect();
            let diff_path = directory.path.join(format!("diff-{cp_id}.mem"));
            write_sparse_diff_file(&diff_path, MEM_BYTES as u64, &write_refs);

            let snap_path = directory.path.join(format!("snap-{cp_id}"));
            fs::write(&snap_path, format!("vm-state-{cp_id}")).expect("write gen snapshot");

            latest_manifest = store
                .commit_incremental_checkpoint(
                    "sandbox-oracle",
                    &cp_id,
                    "sandbox-oracle",
                    &parent_id,
                    &base.digest,
                    &writable.path,
                    &snap_path,
                    &diff_path,
                )
                .expect("commit incremental generation");
            assert_eq!(latest_manifest.memory_layers.len(), gen_idx + 1);
            assert!(latest_manifest.memory_layers[gen_idx].packed_blob.is_some());
            parent_id = cp_id;
        }

        let view = store
            .open_memory_snapshot_view(&latest_manifest)
            .expect("open 5-generation memory snapshot view");
        assert_eq!(view.logical_bytes(), MEM_BYTES as u64);
        assert_eq!(view.layer_count(), 5);
        assert!(view.extent_count() > 0);

        // 1. Exhaustive aligned 4 KiB page oracle across the entire 4 MiB image.
        let mut page_buf = vec![0_u8; PAGE];
        let mut observed_zero_pages = 0_usize;
        let mut observed_data_pages = 0_usize;
        for page_idx in 0..(MEM_BYTES / PAGE) {
            let offset = page_idx * PAGE;
            let kind = view
                .read_at(offset as u64, &mut page_buf)
                .expect("read aligned 4 KiB page");
            let expected_page = &expected[offset..offset + PAGE];
            assert_eq!(
                page_buf.as_slice(),
                expected_page,
                "4 KiB page mismatch at offset {offset}"
            );
            let expected_kind = if expected_page.iter().all(|&b| b == 0) {
                observed_zero_pages += 1;
                MemoryReadKind::Zero
            } else {
                observed_data_pages += 1;
                MemoryReadKind::Data
            };
            assert_eq!(
                kind, expected_kind,
                "MemoryReadKind mismatch at offset {offset}"
            );
        }
        assert!(
            observed_zero_pages >= 20,
            "expected explicit zero-overwritten pages, got {observed_zero_pages}"
        );
        assert!(observed_data_pages > 0);

        // Specifically verify pages that were non-zero in base or earlier layers
        // and explicitly overwritten with zeros in later layers return Zero.
        for zero_block in [0, 11, 50, 70, 71, 91, 92, 201, 254, 255] {
            let offset = (zero_block * BLOCK) as u64;
            let kind = view
                .read_at(offset, &mut page_buf)
                .expect("read zero-overwritten page");
            assert_eq!(kind, MemoryReadKind::Zero);
            assert!(page_buf.iter().all(|&b| b == 0));
        }

        // 2. Unaligned cross-extent spans (spanning base, multiple diff layers,
        //    zero-overwritten extents, and boundary edges).
        let unaligned_spans: &[(usize, usize)] = &[
            (0, 1),
            (7, 15),
            (BLOCK - 13, 2 * BLOCK + 29),
            (10 * BLOCK - 100, 5 * BLOCK + 250),
            (11 * BLOCK + 5, BLOCK - 10), // strictly inside zero-overwritten extent
            (28 * BLOCK + 333, 6 * BLOCK + 777),
            (69 * BLOCK + 4095, 3 * BLOCK + 3),
            (88 * BLOCK + 1, 8 * BLOCK + 511),
            (149 * BLOCK + 17, 8 * BLOCK + 33),
            (199 * BLOCK + 500, 5 * BLOCK),
            (MEM_BYTES - 4097, 4097),
            (MEM_BYTES - 1, 1),
            (MEM_BYTES, 0),
        ];
        for &(offset, len) in unaligned_spans {
            let mut span_buf = vec![0xCC_u8; len];
            let kind = view
                .read_at(offset as u64, &mut span_buf)
                .expect("read unaligned cross-extent span");
            let expected_slice = &expected[offset..offset + len];
            assert_eq!(
                span_buf.as_slice(),
                expected_slice,
                "unaligned span mismatch at [{offset}..{})",
                offset + len
            );
            let expected_kind = if expected_slice.iter().all(|&b| b == 0) {
                MemoryReadKind::Zero
            } else {
                MemoryReadKind::Data
            };
            assert_eq!(kind, expected_kind);
        }

        // Out-of-bounds reads must fail closed.
        let mut one_byte = [0_u8; 1];
        assert!(view.read_at(MEM_BYTES as u64, &mut one_byte).is_err());
        assert!(view.read_at(u64::MAX, &mut one_byte).is_err());
        assert!(view.read_at((MEM_BYTES + 1) as u64, &mut []).is_err());

        // 3. Concurrent lock-free reads from multiple threads sharing one view.
        let shared_view = Arc::new(view);
        let shared_expected = Arc::new(expected.clone());
        thread::scope(|scope| {
            for worker in 0..4_u64 {
                let view = Arc::clone(&shared_view);
                let expected_ref = Arc::clone(&shared_expected);
                scope.spawn(move || {
                    let mut local_rng = Xorshift64::new(0xBEEF_0001 + worker);
                    let mut buf = vec![0_u8; 65_537];
                    for _ in 0..64 {
                        let len = usize::try_from(local_rng.next_u64() % 65_536 + 1).expect("len");
                        let max_off = MEM_BYTES - len;
                        let offset = usize::try_from(local_rng.next_u64() % (max_off as u64 + 1))
                            .expect("offset");
                        let slice = &mut buf[..len];
                        let kind = view.read_at(offset as u64, slice).expect("concurrent read");
                        assert_eq!(slice, &expected_ref[offset..offset + len]);
                        let expected_kind = if slice.iter().all(|&b| b == 0) {
                            MemoryReadKind::Zero
                        } else {
                            MemoryReadKind::Data
                        };
                        assert_eq!(kind, expected_kind);
                    }
                });
            }
        });

        // 4. Bit-for-bit match against both ephemeral and durable materialized restores.
        let ephem_dest = directory.path.join("oracle-ephem.mem");
        let prepared_ephem = store
            .prepare_checkpoint_as("oracle-ephem", "sandbox-oracle", "cp-5")
            .expect("prepare ephemeral restore");
        let restored_ephem = store
            .finish_prepared_checkpoint_ephemeral_to(prepared_ephem, &ephem_dest)
            .expect("finish ephemeral restore");
        assert_eq!(
            fs::read(&restored_ephem.memory_path).expect("read ephemeral memory"),
            expected
        );

        let durable_dest = directory.path.join("oracle-durable.mem");
        let prepared_durable = store
            .prepare_checkpoint_as("oracle-durable", "sandbox-oracle", "cp-5")
            .expect("prepare durable restore");
        let restored_durable = store
            .finish_prepared_checkpoint_to(prepared_durable, &durable_dest)
            .expect("finish durable restore");
        assert_eq!(
            fs::read(&restored_durable.memory_path).expect("read durable memory"),
            expected
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn legacy_unpacked_manifest_still_restores_and_opens_view() {
        const MEM_BYTES: usize = 64 * 1024;

        let directory = TestDirectory::new("legacy-unpacked-manifest");
        let store = LayerStore::new(&directory.path);

        let base_layer = store.put_bytes(b"legacy-base").expect("put base");
        let writable_layer = store.put_bytes(b"legacy-writable").expect("put writable");
        let vm_state = store.put_bytes(b"legacy-vm-state").expect("put vm state");

        let mut base_mem = vec![0x11_u8; MEM_BYTES];
        base_mem[48 * 1024..52 * 1024].fill(0);
        let memory = store.put_bytes(&base_mem).expect("put base memory");

        let chunk1_data = vec![0x22_u8; 8 * 1024];
        let chunk2_data = vec![0x33_u8; 4 * 1024];
        let chunk3_data = vec![0x44_u8; 8 * 1024];
        let chunk4_zero = vec![0_u8; 4 * 1024];
        let chunk1 = store.put_bytes(&chunk1_data).expect("put chunk1");
        let chunk2 = store.put_bytes(&chunk2_data).expect("put chunk2");
        let chunk3 = store.put_bytes(&chunk3_data).expect("put chunk3");
        let chunk4 = store.put_bytes(&chunk4_zero).expect("put chunk4");

        // Write a pre-Wave-4 JSON manifest that has neither `packed_blob` nor `blob_offset_bytes`.
        let legacy_json = serde_json::json!({
            "schema_version": MANIFEST_SCHEMA_VERSION,
            "sandbox_id": "legacy-sb",
            "checkpoint_id": "cp-legacy",
            "base_layer": base_layer,
            "writable_layer": writable_layer,
            "vm_state": vm_state,
            "memory": memory,
            "memory_layers": [
                {
                    "logical_bytes": MEM_BYTES,
                    "chunks": [
                        { "offset_bytes": 4096, "blob": chunk1 },
                        { "offset_bytes": 24576, "blob": chunk2 }
                    ]
                },
                {
                    "logical_bytes": MEM_BYTES,
                    "chunks": [
                        { "offset_bytes": 8192, "blob": chunk3 },
                        { "offset_bytes": 32768, "blob": chunk4 }
                    ]
                }
            ],
            "created_at_unix_ms": 123_456
        });
        let manifest_path = store.manifest_path("legacy-sb", "cp-legacy");
        write_atomic(
            &manifest_path,
            &serde_json::to_vec_pretty(&legacy_json).expect("serialize legacy json"),
        )
        .expect("write legacy manifest");

        let manifest = store
            .load_checkpoint("legacy-sb", "cp-legacy")
            .expect("load legacy unpacked manifest");
        assert_eq!(manifest.memory_layers.len(), 2);
        assert!(manifest.memory_layers[0].packed_blob.is_none());
        assert!(manifest.memory_layers[1].packed_blob.is_none());
        assert!(
            manifest
                .memory_layers
                .iter()
                .flat_map(|layer| &layer.chunks)
                .all(|chunk| chunk.blob_offset_bytes == 0)
        );

        let mut expected = base_mem;
        expected[4096..4096 + 8192].copy_from_slice(&chunk1_data);
        expected[24576..24576 + 4096].copy_from_slice(&chunk2_data);
        expected[8192..8192 + 8192].copy_from_slice(&chunk3_data);
        expected[32768..32768 + 4096].copy_from_slice(&chunk4_zero);

        let view = store
            .open_memory_snapshot_view(&manifest)
            .expect("open view over legacy unpacked manifest");
        assert_eq!(view.logical_bytes(), MEM_BYTES as u64);
        assert_eq!(view.layer_count(), 2);

        let mut full_via_view = vec![0_u8; MEM_BYTES];
        assert_eq!(
            view.read_at(0, &mut full_via_view)
                .expect("read full legacy view"),
            MemoryReadKind::Data
        );
        assert_eq!(full_via_view, expected);

        let mut zero_page = vec![0xFF_u8; 4096];
        assert_eq!(
            view.read_at(32768, &mut zero_page)
                .expect("read zero legacy chunk"),
            MemoryReadKind::Zero
        );
        assert!(zero_page.iter().all(|&b| b == 0));

        let prepared_durable = store
            .prepare_checkpoint_as("legacy-durable", "legacy-sb", "cp-legacy")
            .expect("prepare legacy checkpoint");
        let durable_path = directory.path.join("legacy-durable.mem");
        let restored_durable = store
            .finish_prepared_checkpoint_to(prepared_durable, &durable_path)
            .expect("durable restore legacy checkpoint");
        assert_eq!(
            fs::read(&restored_durable.memory_path).expect("read durable legacy memory"),
            expected
        );

        let prepared_ephem = store
            .prepare_checkpoint_as("legacy-ephem", "legacy-sb", "cp-legacy")
            .expect("prepare legacy ephemeral checkpoint");
        let ephem_path = directory.path.join("legacy-ephem.mem");
        let restored_ephem = store
            .finish_prepared_checkpoint_ephemeral_to(prepared_ephem, &ephem_path)
            .expect("ephemeral restore legacy checkpoint");
        assert_eq!(
            fs::read(&restored_ephem.memory_path).expect("read ephemeral legacy memory"),
            expected
        );

        // GC must retain every standalone legacy chunk blob.
        let gc = store
            .gc(SystemTime::now() + Duration::from_secs(301))
            .expect("gc legacy store");
        assert_eq!(gc.deleted_blobs, 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn packed_layer_rejects_corrupted_blob_or_out_of_bounds_slice() {
        const MEM_BYTES: usize = 256 * 1024;
        const BLOCK: usize = 16 * 1024;

        let directory = TestDirectory::new("packed-fail-closed");
        let store = LayerStore::new(&directory.path);
        let base = store.put_bytes(b"base-rootfs").expect("put base");
        let writable = store
            .create_writable_layer("sandbox-a", &base.digest)
            .expect("create writable");
        fs::write(&writable.path, b"writable").expect("write writable");

        let snap1 = directory.path.join("snap-1");
        let mem1 = directory.path.join("mem-1");
        fs::write(&snap1, b"vm-state-1").expect("write snap 1");
        fs::write(&mem1, vec![0x11_u8; MEM_BYTES]).expect("write mem 1");
        store
            .commit_checkpoint(
                "sandbox-a",
                "cp-1",
                &base.digest,
                &writable.path,
                &snap1,
                &mem1,
            )
            .expect("commit base");

        let ext_a = vec![0xAA_u8; BLOCK];
        let ext_b = vec![0xBB_u8; BLOCK];
        let diff_path = directory.path.join("diff-2.mem");
        write_sparse_diff_file(
            &diff_path,
            MEM_BYTES as u64,
            &[(0, &ext_a), ((4 * BLOCK) as u64, &ext_b)],
        );
        let snap2 = directory.path.join("snap-2");
        fs::write(&snap2, b"vm-state-2").expect("write snap 2");
        let manifest = store
            .commit_incremental_checkpoint(
                "sandbox-a",
                "cp-2",
                "sandbox-a",
                "cp-1",
                &base.digest,
                &writable.path,
                &snap2,
                &diff_path,
            )
            .expect("commit packed incremental checkpoint");
        let packed = manifest.memory_layers[0]
            .packed_blob
            .clone()
            .expect("packed blob present");

        // 1. Out-of-bounds `blob_offset_bytes + bytes > packed.bytes`.
        let mut oob_manifest = manifest.clone();
        oob_manifest.checkpoint_id = "cp-oob".into();
        oob_manifest.memory_layers[0].chunks[0].blob_offset_bytes = packed.bytes;
        assert!(store.open_memory_snapshot_view(&oob_manifest).is_err());
        write_atomic(
            &store.manifest_path("sandbox-a", "cp-oob"),
            &serde_json::to_vec_pretty(&oob_manifest).expect("encode oob"),
        )
        .expect("write oob manifest");
        assert!(matches!(
            store.load_checkpoint("sandbox-a", "cp-oob"),
            Err(StorageError::InvalidManifest(_))
        ));
        assert!(
            store
                .prepare_checkpoint_as("owner-oob", "sandbox-a", "cp-oob")
                .is_err()
        );

        // 2. Chunk digest mismatch against `packed_blob.digest`.
        let mut bad_digest_manifest = manifest.clone();
        bad_digest_manifest.memory_layers[0].chunks[0].blob.digest =
            Digest::from_bytes(b"different-blob");
        assert!(
            store
                .open_memory_snapshot_view(&bad_digest_manifest)
                .is_err()
        );

        // 3. Inflated `packed_blob.bytes` larger than the verified CAS object length.
        let mut inflated_manifest = manifest.clone();
        inflated_manifest.memory_layers[0]
            .packed_blob
            .as_mut()
            .expect("packed")
            .bytes += 4096;
        assert!(store.open_memory_snapshot_view(&inflated_manifest).is_err());

        // 4. Unpacked layer (`packed_blob: None`) with non-zero `blob_offset_bytes`.
        let mut bad_unpacked = manifest.clone();
        bad_unpacked.memory_layers[0].packed_blob = None;
        bad_unpacked.memory_layers[0].chunks[0].blob_offset_bytes = 4096;
        assert!(store.open_memory_snapshot_view(&bad_unpacked).is_err());

        // 5. Corrupted packed CAS blob bytes on disk must fail closed with `CorruptBlob`.
        let packed_path = store.object_path(&packed.digest);
        let mut tampered = fs::read(&packed_path).expect("read packed CAS object");
        tampered[0] ^= 0xFF;
        fs::write(&packed_path, &tampered).expect("tamper packed CAS object");
        assert!(matches!(
            store.open_memory_snapshot_view(&manifest),
            Err(StorageError::CorruptBlob { .. })
        ));
        assert!(matches!(
            store.prepare_checkpoint_as("owner-corrupt", "sandbox-a", "cp-2"),
            Err(StorageError::CorruptBlob { .. })
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn resolve_prepared_full_memory_readonly_and_streaming_large_pack() {
        const MEM_BYTES: usize = 8 * 1024 * 1024;
        const EXTENT_BYTES: usize = 1024 * 1024;

        let directory = TestDirectory::new("readonly-and-large-pack");
        let store = LayerStore::new(&directory.path);
        let base = store.put_bytes(b"base").expect("put base");
        let writable = store
            .create_writable_layer("sb-1", &base.digest)
            .expect("create writable");
        fs::write(&writable.path, b"writable").expect("write writable");

        let mut rng = Xorshift64::new(0x1234_5678_9ABC_DEF0);
        let mut expected = vec![0_u8; MEM_BYTES];
        rng.fill_bytes(&mut expected);
        let snap1 = directory.path.join("snap1");
        let mem1 = directory.path.join("mem1");
        fs::write(&snap1, b"vm1").expect("write snap1");
        fs::write(&mem1, &expected).expect("write mem1");
        let full_manifest = store
            .commit_checkpoint(
                "sb-1",
                "cp-full",
                &base.digest,
                &writable.path,
                &snap1,
                &mem1,
            )
            .expect("commit full");

        // Zero-copy read-only resolution of full snapshot returns the pinned CAS path directly.
        let prepared_full = store
            .prepare_checkpoint_as("ro-owner", "sb-1", "cp-full")
            .expect("prepare full");
        let ro_restored = store
            .resolve_prepared_full_memory_readonly(prepared_full)
            .expect("resolve readonly full memory");
        assert_eq!(
            ro_restored.memory_path,
            store.object_path(&full_manifest.memory.digest)
        );
        assert!(store.pin_path("ro-owner").is_file());
        store.unpin_owner("ro-owner").expect("unpin ro-owner");

        // Also exercise ephemeral restore on a full (non-layered) checkpoint.
        let prepared_full_ephem = store
            .prepare_checkpoint_as("ephem-full-owner", "sb-1", "cp-full")
            .expect("prepare full ephemeral");
        let ephem_full_dest = directory.path.join("ephem-full.mem");
        let ephem_full = store
            .finish_prepared_checkpoint_ephemeral_to(prepared_full_ephem, &ephem_full_dest)
            .expect("finish full ephemeral");
        assert_eq!(
            fs::read(&ephem_full.memory_path).expect("read full ephemeral"),
            expected
        );

        // Exercise the > 4 MiB streaming temp-file packing path (5 MiB total dirty bytes).
        let mut large_extents = Vec::new();
        for idx in 0..5_usize {
            let mut payload = vec![0_u8; EXTENT_BYTES];
            rng.fill_bytes(&mut payload);
            let offset = idx * (EXTENT_BYTES + 256 * 1024);
            expected[offset..offset + EXTENT_BYTES].copy_from_slice(&payload);
            large_extents.push((offset as u64, payload));
        }
        let write_refs: Vec<(u64, &[u8])> = large_extents
            .iter()
            .map(|(offset, data)| (*offset, data.as_slice()))
            .collect();
        let diff_large = directory.path.join("diff-large.mem");
        write_sparse_diff_file(&diff_large, MEM_BYTES as u64, &write_refs);
        let snap2 = directory.path.join("snap2");
        fs::write(&snap2, b"vm2").expect("write snap2");
        let large_manifest = store
            .commit_incremental_checkpoint(
                "sb-1",
                "cp-large",
                "sb-1",
                "cp-full",
                &base.digest,
                &writable.path,
                &snap2,
                &diff_large,
            )
            .expect("commit large streaming packed diff");
        let packed = large_manifest.memory_layers[0]
            .packed_blob
            .as_ref()
            .expect("large packed blob");
        assert_eq!(packed.bytes, (5 * EXTENT_BYTES) as u64);
        assert_eq!(large_manifest.memory_layers[0].chunks.len(), 5);

        // Layered checkpoints must be rejected by `resolve_prepared_full_memory_readonly` and unpinned.
        let prepared_layered = store
            .prepare_checkpoint_as("ro-layered-owner", "sb-1", "cp-large")
            .expect("prepare layered");
        assert!(
            store
                .resolve_prepared_full_memory_readonly(prepared_layered)
                .is_err()
        );
        assert!(!store.pin_path("ro-layered-owner").exists());

        // Ephemeral restore and view match the expected 8 MiB image bit-for-bit.
        let view = store
            .open_memory_snapshot_view(&large_manifest)
            .expect("open view over 5 MiB packed diff");
        let mut via_view = vec![0_u8; MEM_BYTES];
        assert_eq!(
            view.read_at(0, &mut via_view).expect("read 8 MiB via view"),
            MemoryReadKind::Data
        );
        assert_eq!(via_view, expected);

        // Exercise zero-dirty-bytes incremental layer (all holes -> packed_blob: None, chunks: []).
        let empty_diff = directory.path.join("diff-empty.mem");
        write_sparse_diff_file(&empty_diff, MEM_BYTES as u64, &[]);
        let snap3 = directory.path.join("snap3");
        fs::write(&snap3, b"vm3").expect("write snap3");
        let empty_manifest = store
            .commit_incremental_checkpoint(
                "sb-1",
                "cp-empty",
                "sb-1",
                "cp-large",
                &base.digest,
                &writable.path,
                &snap3,
                &empty_diff,
            )
            .expect("commit empty sparse diff");
        assert_eq!(empty_manifest.memory_layers.len(), 2);
        assert!(empty_manifest.memory_layers[1].packed_blob.is_none());
        assert_eq!(empty_manifest.memory_layers[1].chunks.len(), 0);
        let empty_view = store
            .open_memory_snapshot_view(&empty_manifest)
            .expect("open view with trailing empty layer");
        assert_eq!(empty_view.layer_count(), 2);
        let mut via_empty_view = vec![0_u8; MEM_BYTES];
        empty_view
            .read_at(0, &mut via_empty_view)
            .expect("read empty layer view");
        assert_eq!(via_empty_view, expected);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn disk_delta_zero_dirty_and_partial_dirty_round_trips_and_skips_full_upload() {
        const DISK_BYTES: usize = 1024 * 1024;
        const BLOCK: usize = DISK_DELTA_BLOCK_BYTES as usize;
        const MEM_BYTES: usize = 256 * 1024;

        let directory = TestDirectory::new("disk-delta-roundtrip");
        let remote = UploadTrackingObjectStore::new(directory.path.join("remote"));
        let backend: Arc<dyn ArtifactBackend> =
            Arc::new(ObjectArtifactBackend::new(remote.clone()).with_positive_existence_cache());
        let writer = LayerStore::with_backend(
            directory.path.join("writer"),
            LayerStoreConfig::default(),
            backend.clone(),
        );

        let mut rng = Xorshift64::new(0xD15C_DE17_A001);
        let mut base_disk = vec![0_u8; DISK_BYTES];
        rng.fill_bytes(&mut base_disk);
        let base = writer.put_bytes(&base_disk).expect("publish base rootfs");
        assert_eq!(remote.blob_puts.load(AtomicOrdering::SeqCst), 1);
        assert!(
            remote
                .uploaded_keys
                .pin()
                .contains_key(&blob_key(&base.digest))
        );

        let writable = writer
            .create_writable_layer("sb-disk", &base.digest)
            .expect("create writable rootfs");
        let mut base_mem = vec![0_u8; MEM_BYTES];
        rng.fill_bytes(&mut base_mem);
        let snap0 = directory.path.join("snap-0");
        let mem0 = directory.path.join("mem-0");
        fs::write(&snap0, b"vm-state-0").expect("write snap 0");
        fs::write(&mem0, &base_mem).expect("write mem 0");

        // 1. Zero-dirty checkpoint: base rootfs is NOT re-uploaded, packed_blob is None.
        remote.reset_uploads();
        let cp_zero = writer
            .commit_checkpoint(
                "sb-disk",
                "cp-zero",
                &base.digest,
                &writable.path,
                &snap0,
                &mem0,
            )
            .expect("commit zero-dirty checkpoint");
        assert_eq!(cp_zero.writable_layer, base);
        let zero_delta = cp_zero
            .writable_delta
            .as_ref()
            .expect("zero-dirty checkpoint must record writable_delta");
        assert_eq!(zero_delta.logical_bytes, DISK_BYTES as u64);
        assert_eq!(zero_delta.block_bytes, DISK_DELTA_BLOCK_BYTES);
        assert!(zero_delta.packed_blob.is_none());
        assert_eq!(zero_delta.extents.len(), 0);
        assert_eq!(disk_delta_stats(&cp_zero), (0, DISK_BYTES as u64));
        assert!(
            !remote
                .uploaded_keys
                .pin()
                .contains_key(&blob_key(&base.digest)),
            "base rootfs must not be re-uploaded on zero-dirty checkpoint"
        );
        assert_eq!(
            remote.blob_puts.load(AtomicOrdering::SeqCst),
            2,
            "only vm_state and base memory should upload on zero-dirty checkpoint"
        );

        // 2. Partial-dirty (~2.7%, 7 blocks across 4 extents, including coalescing across
        //    the 64 KiB comparison chunk boundary at offset 512 KiB).
        let mut expected_cp2 = base_disk.clone();
        let dirty_ranges_cp2: &[(usize, usize)] = &[
            (0, 2 * BLOCK),           // blocks 0..2 -> coalesced 8 KiB
            (17 * BLOCK, BLOCK),      // block 17 -> 4 KiB
            (127 * BLOCK, 3 * BLOCK), // blocks 127..130 -> straddles 512 KiB chunk boundary
            (255 * BLOCK, BLOCK),     // last block -> 4 KiB
        ];
        for &(offset, len) in dirty_ranges_cp2 {
            let mut patch = vec![0_u8; len];
            rng.fill_bytes(&mut patch);
            patch[0] = base_disk[offset].wrapping_add(1);
            for block_off in (0..len).step_by(BLOCK) {
                patch[block_off] = base_disk[offset + block_off].wrapping_add(1);
            }
            expected_cp2[offset..offset + len].copy_from_slice(&patch);
            mutate_in_place(&writable.path, &[(offset as u64, &patch)]);
        }

        let snap1 = directory.path.join("snap-1");
        let diff_mem1 = directory.path.join("diff-mem-1");
        fs::write(&snap1, b"vm-state-1").expect("write snap 1");
        let mem_patch = vec![0x55_u8; 4096];
        write_sparse_diff_file(&diff_mem1, MEM_BYTES as u64, &[(4096, &mem_patch)]);

        remote.reset_uploads();
        let cp_partial = writer
            .commit_incremental_checkpoint(
                "sb-disk",
                "cp-partial",
                "sb-disk",
                "cp-zero",
                &base.digest,
                &writable.path,
                &snap1,
                &diff_mem1,
            )
            .expect("commit partial-dirty incremental checkpoint");
        assert_eq!(cp_partial.writable_layer, base);
        let partial_delta = cp_partial
            .writable_delta
            .as_ref()
            .expect("partial-dirty checkpoint must emit writable_delta");
        assert_eq!(partial_delta.logical_bytes, DISK_BYTES as u64);
        assert_eq!(partial_delta.block_bytes, DISK_DELTA_BLOCK_BYTES);
        assert_eq!(partial_delta.extents.len(), 4);
        assert_eq!(partial_delta.extents[0].offset_bytes, 0);
        assert_eq!(partial_delta.extents[0].length_bytes, (2 * BLOCK) as u64);
        assert_eq!(partial_delta.extents[0].blob_offset_bytes, 0);
        assert_eq!(partial_delta.extents[1].offset_bytes, (17 * BLOCK) as u64);
        assert_eq!(partial_delta.extents[1].length_bytes, BLOCK as u64);
        assert_eq!(
            partial_delta.extents[1].blob_offset_bytes,
            (2 * BLOCK) as u64
        );
        assert_eq!(partial_delta.extents[2].offset_bytes, (127 * BLOCK) as u64);
        assert_eq!(partial_delta.extents[2].length_bytes, (3 * BLOCK) as u64);
        assert_eq!(
            partial_delta.extents[2].blob_offset_bytes,
            (3 * BLOCK) as u64
        );
        assert_eq!(partial_delta.extents[3].offset_bytes, (255 * BLOCK) as u64);
        assert_eq!(partial_delta.extents[3].length_bytes, BLOCK as u64);
        assert_eq!(
            partial_delta.extents[3].blob_offset_bytes,
            (6 * BLOCK) as u64
        );
        let partial_packed = partial_delta
            .packed_blob
            .as_ref()
            .expect("partial disk delta must have packed_blob");
        assert_eq!(partial_packed.bytes, (7 * BLOCK) as u64);
        assert_eq!(
            disk_delta_stats(&cp_partial),
            ((7 * BLOCK) as u64, DISK_BYTES as u64)
        );
        {
            let uploaded = remote.uploaded_keys.pin();
            assert!(
                !uploaded.contains_key(&blob_key(&base.digest)),
                "base rootfs must NEVER be re-uploaded on partial-dirty checkpoint"
            );
            assert!(uploaded.contains_key(&blob_key(&partial_packed.digest)));
        }
        assert_eq!(
            remote.blob_puts.load(AtomicOrdering::SeqCst),
            3,
            "expected only vm_state + packed memory delta + packed disk delta uploads"
        );

        // 3. Revert previously dirty blocks (0..2 and 255) back to exact base bytes,
        //    and dirty one new block (64).
        let mut expected_cp3 = expected_cp2.clone();
        expected_cp3[0..2 * BLOCK].copy_from_slice(&base_disk[0..2 * BLOCK]);
        expected_cp3[255 * BLOCK..256 * BLOCK]
            .copy_from_slice(&base_disk[255 * BLOCK..256 * BLOCK]);
        let mut block64_patch = vec![0_u8; BLOCK];
        rng.fill_bytes(&mut block64_patch);
        block64_patch[0] = base_disk[64 * BLOCK].wrapping_add(7);
        expected_cp3[64 * BLOCK..65 * BLOCK].copy_from_slice(&block64_patch);
        mutate_in_place(
            &writable.path,
            &[
                (0, &base_disk[0..2 * BLOCK]),
                ((255 * BLOCK) as u64, &base_disk[255 * BLOCK..256 * BLOCK]),
                ((64 * BLOCK) as u64, &block64_patch),
            ],
        );

        let snap2 = directory.path.join("snap-2");
        fs::write(&snap2, b"vm-state-2").expect("write snap 2");
        remote.reset_uploads();
        let cp_reverted = writer
            .commit_checkpoint(
                "sb-disk",
                "cp-reverted",
                &base.digest,
                &writable.path,
                &snap2,
                &mem0,
            )
            .expect("commit checkpoint after reverting dirty blocks");
        let reverted_delta = cp_reverted
            .writable_delta
            .as_ref()
            .expect("reverted checkpoint must emit writable_delta");
        assert_eq!(
            disk_delta_stats(&cp_reverted),
            ((5 * BLOCK) as u64, DISK_BYTES as u64)
        );
        let reverted_packed = reverted_delta
            .packed_blob
            .as_ref()
            .expect("reverted disk delta packed blob");
        assert_eq!(reverted_packed.bytes, (5 * BLOCK) as u64);
        assert!(
            !remote
                .uploaded_keys
                .pin()
                .contains_key(&blob_key(&base.digest))
        );
        assert!(
            remote
                .uploaded_keys
                .pin()
                .contains_key(&blob_key(&reverted_packed.digest))
        );

        // Restore all three checkpoints on a fresh reader node sharing only remote.
        let reader = LayerStore::with_backend(
            directory.path.join("reader"),
            LayerStoreConfig::default(),
            backend,
        );
        let r_zero = reader
            .restore_checkpoint_as("restore-zero", "sb-disk", "cp-zero")
            .expect("restore zero-dirty checkpoint");
        assert_eq!(
            fs::read(&r_zero.writable_rootfs).expect("read restored zero rootfs"),
            base_disk
        );
        // Materialized writable rootfs must be writable in-place.
        mutate_in_place(&r_zero.writable_rootfs, &[(0, b"WRITABLE-CHECK")]);

        let r_partial = reader
            .restore_checkpoint_as("restore-partial", "sb-disk", "cp-partial")
            .expect("restore partial-dirty checkpoint");
        assert_eq!(
            fs::read(&r_partial.writable_rootfs).expect("read restored partial rootfs"),
            expected_cp2
        );

        let r_reverted = reader
            .restore_checkpoint_as("restore-reverted", "sb-disk", "cp-reverted")
            .expect("restore reverted-blocks checkpoint");
        assert_eq!(
            fs::read(&r_reverted.writable_rootfs).expect("read restored reverted rootfs"),
            expected_cp3
        );

        // Both local and remote GC must retain disk delta packed blobs.
        let local_gc = writer
            .gc(SystemTime::now() + Duration::from_secs(301))
            .expect("local gc");
        assert_eq!(local_gc.deleted_blobs, 0);
        let remote_gc = reader.gc_remote().expect("remote gc");
        assert_eq!(remote_gc.deleted_blobs, 0);
        assert_eq!(
            writer
                .verify(&partial_packed.digest)
                .expect("partial disk delta retained"),
            *partial_packed
        );
        assert_eq!(
            writer
                .verify(&reverted_packed.digest)
                .expect("reverted disk delta retained"),
            *reverted_packed
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn disk_delta_corrupt_packed_blob_fails_closed() {
        const DISK_BYTES: usize = 256 * 1024;
        const BLOCK: usize = DISK_DELTA_BLOCK_BYTES as usize;

        let directory = TestDirectory::new("disk-delta-corrupt");
        let store = LayerStore::new(&directory.path);
        let base_disk = vec![0x2A_u8; DISK_BYTES];
        let base = store.put_bytes(&base_disk).expect("put base disk");
        let writable = store
            .create_writable_layer("sb-corrupt", &base.digest)
            .expect("create writable");
        mutate_in_place(
            &writable.path,
            &[
                (BLOCK as u64, &vec![0x99_u8; BLOCK]),
                ((10 * BLOCK) as u64, &vec![0x77_u8; 2 * BLOCK]),
            ],
        );
        let snap = directory.path.join("snap");
        let mem = directory.path.join("mem");
        fs::write(&snap, b"vm-state").expect("write snap");
        fs::write(&mem, b"guest-mem").expect("write mem");
        let manifest = store
            .commit_checkpoint(
                "sb-corrupt",
                "cp-1",
                &base.digest,
                &writable.path,
                &snap,
                &mem,
            )
            .expect("commit disk delta checkpoint");
        let delta = manifest
            .writable_delta
            .as_ref()
            .expect("writable_delta present");
        let packed = delta
            .packed_blob
            .as_ref()
            .expect("packed_blob present")
            .clone();

        // Validate malformed disk delta manifests fail closed on load.
        let invalid_cases: Vec<(&str, DiskDeltaRef)> = vec![
            (
                "cp-bad-block",
                DiskDeltaRef {
                    block_bytes: 0,
                    ..delta.clone()
                },
            ),
            (
                "cp-bad-logical",
                DiskDeltaRef {
                    logical_bytes: DISK_BYTES as u64 + 4096,
                    ..delta.clone()
                },
            ),
            (
                "cp-packed-empty-extents",
                DiskDeltaRef {
                    extents: Vec::new(),
                    ..delta.clone()
                },
            ),
            (
                "cp-none-nonempty-extents",
                DiskDeltaRef {
                    packed_blob: None,
                    ..delta.clone()
                },
            ),
            (
                "cp-unsorted-extents",
                DiskDeltaRef {
                    extents: vec![delta.extents[1].clone(), delta.extents[0].clone()],
                    ..delta.clone()
                },
            ),
            (
                "cp-overlapping-extents",
                DiskDeltaRef {
                    extents: vec![
                        DiskDeltaExtent {
                            offset_bytes: 0,
                            length_bytes: (2 * BLOCK) as u64,
                            blob_offset_bytes: 0,
                        },
                        DiskDeltaExtent {
                            offset_bytes: BLOCK as u64,
                            length_bytes: BLOCK as u64,
                            blob_offset_bytes: (2 * BLOCK) as u64,
                        },
                    ],
                    ..delta.clone()
                },
            ),
            (
                "cp-oob-blob-offset",
                DiskDeltaRef {
                    extents: vec![DiskDeltaExtent {
                        offset_bytes: 0,
                        length_bytes: BLOCK as u64,
                        blob_offset_bytes: packed.bytes,
                    }],
                    ..delta.clone()
                },
            ),
        ];
        for (cp_id, bad_delta) in invalid_cases {
            let mut bad_manifest = manifest.clone();
            bad_manifest.checkpoint_id = cp_id.into();
            bad_manifest.writable_delta = Some(bad_delta);
            write_atomic(
                &store.manifest_path("sb-corrupt", cp_id),
                &serde_json::to_vec_pretty(&bad_manifest).expect("encode bad manifest"),
            )
            .expect("write bad manifest");
            assert!(
                matches!(
                    store.load_checkpoint("sb-corrupt", cp_id),
                    Err(StorageError::InvalidManifest(_))
                ),
                "malformed disk delta manifest {cp_id} must be rejected"
            );
        }

        // Flip 1 byte in the disk delta CAS blob on disk -> restore must fail closed with CorruptBlob.
        let packed_path = store.object_path(&packed.digest);
        let mut tampered = fs::read(&packed_path).expect("read disk delta blob");
        tampered[0] ^= 0x01;
        fs::write(&packed_path, &tampered).expect("write tampered disk delta blob");

        assert!(matches!(
            store.prepare_checkpoint_as("owner-corrupt-1", "sb-corrupt", "cp-1"),
            Err(StorageError::CorruptBlob { .. })
        ));
        assert!(matches!(
            store.restore_checkpoint_as("owner-corrupt-2", "sb-corrupt", "cp-1"),
            Err(StorageError::CorruptBlob { .. })
        ));
    }

    #[test]
    fn disk_delta_falls_back_to_full_when_over_half_dirty() {
        const DISK_BYTES: usize = 256 * 1024;
        const BLOCK: usize = DISK_DELTA_BLOCK_BYTES as usize;

        let directory = TestDirectory::new("disk-delta-fallback");
        let store = LayerStore::new(&directory.path);
        let base_disk = vec![0x10_u8; DISK_BYTES];
        let base = store.put_bytes(&base_disk).expect("put base");
        let writable = store
            .create_writable_layer("sb-fallback", &base.digest)
            .expect("create writable");
        let snap = directory.path.join("snap");
        let mem = directory.path.join("mem");
        fs::write(&snap, b"vm-state").expect("write snap");
        fs::write(&mem, b"guest-mem").expect("write mem");

        // Exactly 50% dirty (32 of 64 blocks = 128 KiB): still uses disk delta.
        let half_patch = vec![0xAA_u8; 32 * BLOCK];
        mutate_in_place(&writable.path, &[(0, &half_patch)]);
        let expected_half = fs::read(&writable.path).expect("read half-dirty");
        let cp_half = store
            .commit_checkpoint(
                "sb-fallback",
                "cp-half",
                &base.digest,
                &writable.path,
                &snap,
                &mem,
            )
            .expect("commit 50% dirty checkpoint");
        assert!(cp_half.writable_delta.is_some());
        assert_eq!(cp_half.writable_layer, base);
        assert_eq!(
            disk_delta_stats(&cp_half),
            ((32 * BLOCK) as u64, DISK_BYTES as u64)
        );
        let restored_half = store
            .restore_checkpoint_as("restore-half", "sb-fallback", "cp-half")
            .expect("restore 50% dirty checkpoint");
        assert_eq!(
            fs::read(&restored_half.writable_rootfs).expect("read restored half"),
            expected_half
        );

        // Over 50% dirty (33 of 64 blocks = 132 KiB): must fall back to full writable blob.
        let one_more_block = vec![0xBB_u8; BLOCK];
        mutate_in_place(&writable.path, &[((32 * BLOCK) as u64, &one_more_block)]);
        let expected_over = fs::read(&writable.path).expect("read over-half-dirty");
        let cp_over = store
            .commit_checkpoint(
                "sb-fallback",
                "cp-over-half",
                &base.digest,
                &writable.path,
                &snap,
                &mem,
            )
            .expect("commit >50% dirty checkpoint");
        assert!(cp_over.writable_delta.is_none());
        assert_ne!(cp_over.writable_layer.digest, base.digest);
        assert_eq!(cp_over.writable_layer.bytes, DISK_BYTES as u64);
        assert_eq!(
            disk_delta_stats(&cp_over),
            (DISK_BYTES as u64, DISK_BYTES as u64)
        );
        let restored_over = store
            .restore_checkpoint_as("restore-over", "sb-fallback", "cp-over-half")
            .expect("restore >50% dirty checkpoint");
        assert_eq!(
            fs::read(&restored_over.writable_rootfs).expect("read restored over"),
            expected_over
        );

        // Size mismatch: must also fall back to full writable blob.
        let mut extended = expected_over;
        extended.extend_from_slice(&vec![0xCC_u8; BLOCK]);
        fs::write(&writable.path, &extended).expect("write extended writable");
        let cp_resized = store
            .commit_checkpoint(
                "sb-fallback",
                "cp-resized",
                &base.digest,
                &writable.path,
                &snap,
                &mem,
            )
            .expect("commit resized checkpoint");
        assert!(cp_resized.writable_delta.is_none());
        assert_eq!(
            disk_delta_stats(&cp_resized),
            (extended.len() as u64, extended.len() as u64)
        );
        let restored_resized = store
            .restore_checkpoint_as("restore-resized", "sb-fallback", "cp-resized")
            .expect("restore resized checkpoint");
        assert_eq!(
            fs::read(&restored_resized.writable_rootfs).expect("read restored resized"),
            extended
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn memory_layer_auto_compaction_and_explicit_compact_preserve_exact_bytes() {
        const MEM_BYTES: usize = 1024 * 1024;
        const BLOCK: usize = 16 * 1024;
        const PAGE: usize = 4096;

        let directory = TestDirectory::new("memory-compaction");
        let remote = UploadTrackingObjectStore::new(directory.path.join("remote"));
        let backend: Arc<dyn ArtifactBackend> =
            Arc::new(ObjectArtifactBackend::new(remote.clone()).with_positive_existence_cache());
        let writer = LayerStore::with_backend(
            directory.path.join("writer"),
            LayerStoreConfig::default(),
            backend.clone(),
        )
        .with_max_memory_layers(Some(3));

        let base = writer
            .put_bytes(&vec![0x33_u8; 64 * 1024])
            .expect("put base rootfs");
        let writable = writer
            .create_writable_layer("sb-compact", &base.digest)
            .expect("create writable");

        let mut rng = Xorshift64::new(0xC000_0AC7_5EED);
        let mut expected = vec![0_u8; MEM_BYTES];
        rng.fill_bytes(&mut expected);
        expected[2 * BLOCK..3 * BLOCK].fill(0);
        expected[40 * BLOCK..42 * BLOCK].fill(0);

        let snap0 = directory.path.join("snap-0");
        let mem0 = directory.path.join("mem-0");
        fs::write(&snap0, b"vm-0").expect("write snap 0");
        fs::write(&mem0, &expected).expect("write base mem");
        let cp0 = writer
            .commit_checkpoint(
                "sb-compact",
                "cp-0",
                &base.digest,
                &writable.path,
                &snap0,
                &mem0,
            )
            .expect("commit base checkpoint");
        assert_eq!(cp0.memory_layers.len(), 0);

        let mut oracles: Vec<(String, CheckpointManifest, Vec<u8>)> =
            vec![("cp-0".into(), cp0.clone(), expected.clone())];

        let generation_plans: [Vec<(usize, usize, bool)>; 5] = [
            // Gen 1: 1 layer
            vec![
                (0, 2 * BLOCK, false),
                (10 * BLOCK, 4 * BLOCK, false),
                (30 * BLOCK, BLOCK, true),
            ],
            // Gen 2: 2 layers (interior split + zero overwrite)
            vec![
                (11 * BLOCK, 2 * BLOCK, true),
                (20 * BLOCK, 3 * BLOCK, false),
                (40 * BLOCK, BLOCK, false),
            ],
            // Gen 3: 3 layers (at max_memory_layers = 3, stays layered)
            vec![
                (0, BLOCK, true),
                (12 * BLOCK, BLOCK, false),
                (22 * BLOCK, 2 * BLOCK, false),
                (63 * BLOCK, BLOCK, false),
            ],
            // Gen 4: 4 > 3 -> triggers automatic compaction!
            vec![
                (19 * BLOCK, 4 * BLOCK, false),
                (30 * BLOCK, BLOCK, false),
                (50 * BLOCK, 2 * BLOCK, true),
                (63 * BLOCK, BLOCK, true),
            ],
            // Gen 5: 1 layer on top of the compacted base from Gen 4
            vec![
                (5 * BLOCK, 2 * BLOCK, false),
                (20 * BLOCK, BLOCK, true),
                (62 * BLOCK, 2 * BLOCK, false),
            ],
        ];

        let mut parent_id = String::from("cp-0");
        for (idx, plan) in generation_plans.iter().enumerate() {
            let gen_num = idx + 1;
            let cp_id = format!("cp-{gen_num}");
            let mut extents: Vec<(u64, Vec<u8>)> = Vec::with_capacity(plan.len());
            for &(offset, len, is_zero) in plan {
                let mut payload = vec![0_u8; len];
                if !is_zero {
                    rng.fill_bytes(&mut payload);
                    for page in payload.chunks_mut(PAGE) {
                        if page.iter().all(|&b| b == 0) {
                            page[0] = 0xA5;
                        }
                    }
                }
                expected[offset..offset + len].copy_from_slice(&payload);
                extents.push((offset as u64, payload));
            }
            let write_refs: Vec<(u64, &[u8])> = extents
                .iter()
                .map(|(off, data)| (*off, data.as_slice()))
                .collect();
            let diff_path = directory.path.join(format!("diff-{cp_id}.mem"));
            write_sparse_diff_file(&diff_path, MEM_BYTES as u64, &write_refs);
            let snap_path = directory.path.join(format!("snap-{cp_id}"));
            fs::write(&snap_path, format!("vm-{gen_num}")).expect("write gen snap");

            remote.reset_uploads();
            let manifest = writer
                .commit_incremental_checkpoint(
                    "sb-compact",
                    &cp_id,
                    "sb-compact",
                    &parent_id,
                    &base.digest,
                    &writable.path,
                    &snap_path,
                    &diff_path,
                )
                .expect("commit incremental generation");

            match gen_num {
                1..=3 => {
                    assert_eq!(
                        manifest.memory_layers.len(),
                        gen_num,
                        "gen {gen_num} must stay layered (<= max_memory_layers=3)"
                    );
                    assert_eq!(manifest.memory, cp0.memory);
                }
                4 => {
                    assert_eq!(
                        manifest.memory_layers.len(),
                        1,
                        "gen 4 must auto-compact 4 incremental layers into 1 delta layer"
                    );
                    assert_eq!(
                        manifest.memory, cp0.memory,
                        "delta auto-compaction must keep base memory pinned to parent/template"
                    );
                    let compacted_packed = manifest.memory_layers[0]
                        .packed_blob
                        .as_ref()
                        .expect("compacted delta layer must use a single packed blob");
                    assert!(
                        compacted_packed.bytes < MEM_BYTES as u64,
                        "compacted delta packed blob ({}) must be smaller than full guest memory ({MEM_BYTES})",
                        compacted_packed.bytes
                    );
                    // Remote publication uploads only vm_state + compacted delta blob, never a fresh full base.
                    let uploaded = remote.uploaded_keys.pin();
                    assert!(uploaded.contains_key(&blob_key(&compacted_packed.digest)));
                    assert!(!uploaded.contains_key(&blob_key(&cp0.memory.digest)));
                    assert_eq!(
                        remote.blob_puts.load(AtomicOrdering::SeqCst),
                        2,
                        "auto-compacted gen 4 should upload only vm_state + compacted delta blob"
                    );
                }
                5 => {
                    assert_eq!(
                        manifest.memory_layers.len(),
                        2,
                        "gen 5 must stack 1 new layer on top of the compacted gen 4 delta layer"
                    );
                    assert_eq!(
                        manifest.memory, cp0.memory,
                        "gen 5 must remain pinned to the original base memory"
                    );
                }
                _ => unreachable!(),
            }

            oracles.push((cp_id.clone(), manifest, expected.clone()));
            parent_id = cp_id;
        }

        // Verify every generation 0..=5 matches its exact byte-for-byte oracle via both
        // MemorySnapshotView (including MemoryReadKind per 4 KiB page) and restore_checkpoint.
        let reader = LayerStore::with_backend(
            directory.path.join("reader-all-gens"),
            LayerStoreConfig::default(),
            backend.clone(),
        );
        for (cp_id, manifest, oracle) in &oracles {
            let view = writer
                .open_memory_snapshot_view(manifest)
                .expect("open view for generation");
            assert_eq!(view.logical_bytes(), MEM_BYTES as u64);
            let mut page_buf = vec![0_u8; PAGE];
            for page_idx in 0..(MEM_BYTES / PAGE) {
                let offset = page_idx * PAGE;
                let kind = view
                    .read_at(offset as u64, &mut page_buf)
                    .expect("read page via view");
                let expected_page = &oracle[offset..offset + PAGE];
                assert_eq!(
                    page_buf.as_slice(),
                    expected_page,
                    "{cp_id} view page mismatch at offset {offset}"
                );
                let expected_kind = if expected_page.iter().all(|&b| b == 0) {
                    MemoryReadKind::Zero
                } else {
                    MemoryReadKind::Data
                };
                assert_eq!(
                    kind, expected_kind,
                    "{cp_id} read kind mismatch at {offset}"
                );
            }

            let restored = reader
                .restore_checkpoint_as(&format!("owner-{cp_id}"), "sb-compact", cp_id)
                .expect("restore generation on fresh reader");
            assert_eq!(
                fs::read(&restored.memory_path).expect("read restored memory"),
                *oracle,
                "{cp_id} restore_checkpoint mismatch"
            );
        }

        // Explicit compaction on cp-5 (2 layers -> 0 layers) and cp-3 (3 layers -> 0 layers).
        let compacted_cp5 = writer
            .compact_checkpoint("sb-compact", "cp-5")
            .expect("explicitly compact cp-5");
        assert_eq!(compacted_cp5.memory_layers.len(), 0);
        assert_ne!(compacted_cp5.memory.digest, cp0.memory.digest);
        // Calling compact_checkpoint again on an already-flat checkpoint is an immediate no-op.
        let compacted_cp5_again = writer
            .compact_checkpoint("sb-compact", "cp-5")
            .expect("no-op compact on already compacted cp-5");
        assert_eq!(compacted_cp5_again, compacted_cp5);

        // Fresh reader fetches the updated compacted manifest from remote and restores bit-for-bit.
        let fresh_reader = LayerStore::with_backend(
            directory.path.join("reader-after-compact"),
            LayerStoreConfig::default(),
            backend,
        );
        let fetched_cp5 = fresh_reader
            .load_checkpoint("sb-compact", "cp-5")
            .expect("fetch compacted cp-5 manifest from remote");
        assert_eq!(fetched_cp5.memory_layers.len(), 0);
        assert_eq!(fetched_cp5, compacted_cp5);
        let view_cp5 = fresh_reader
            .open_memory_snapshot_view(&fetched_cp5)
            .expect("open view on compacted cp-5");
        let mut buf_cp5 = vec![0_u8; MEM_BYTES];
        let _ = view_cp5
            .read_at(0, &mut buf_cp5)
            .expect("read compacted cp-5 via view");
        assert_eq!(buf_cp5, oracles[5].2);
        let restored_cp5 = fresh_reader
            .restore_checkpoint_as("owner-cp5-compacted", "sb-compact", "cp-5")
            .expect("restore compacted cp-5");
        assert_eq!(
            fs::read(&restored_cp5.memory_path).expect("read compacted cp-5 memory"),
            oracles[5].2
        );
        // Compacted cp-5 can now also resolve read-only full memory directly.
        let prepared_ro = fresh_reader
            .prepare_checkpoint_as("owner-cp5-ro", "sb-compact", "cp-5")
            .expect("prepare compacted cp-5 for readonly");
        let ro_restored = fresh_reader
            .resolve_prepared_full_memory_readonly(prepared_ro)
            .expect("resolve compacted cp-5 readonly");
        assert_eq!(
            fs::read(&ro_restored.memory_path).expect("read readonly compacted memory"),
            oracles[5].2
        );

        let compacted_cp3 = writer
            .compact_checkpoint("sb-compact", "cp-3")
            .expect("explicitly compact 3-layer cp-3");
        assert_eq!(compacted_cp3.memory_layers.len(), 0);
        let restored_cp3 = fresh_reader
            .restore_checkpoint_as("owner-cp3-compacted", "sb-compact", "cp-3")
            .expect("restore compacted cp-3");
        assert_eq!(
            fs::read(&restored_cp3.memory_path).expect("read compacted cp-3 memory"),
            oracles[3].2
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn delta_auto_compaction_pins_template_chunk_index_across_multi_wave_async_and_sync_commits() {
        const MEM_BYTES: usize = 1024 * 1024;
        const CHUNK: usize = 256 * 1024;
        const BLOCK: usize = 16 * 1024;
        const PAGE: usize = 4096;

        let directory = TestDirectory::new("delta-compact-multi-wave");
        let remote = UploadTrackingObjectStore::new(directory.path.join("remote"));
        let backend: Arc<dyn ArtifactBackend> =
            Arc::new(ObjectArtifactBackend::new(remote.clone()).with_positive_existence_cache());
        let writer = LayerStore::with_backend(
            directory.path.join("writer"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true)
        .with_memory_chunk_bytes(u32::try_from(CHUNK).expect("chunk u32"))
        .with_max_memory_layers(Some(3));

        let base = writer
            .put_bytes(&vec![0x44_u8; 64 * 1024])
            .expect("put base rootfs");
        let writable = writer
            .create_writable_layer("sb-wave", &base.digest)
            .expect("create writable");

        let mut rng = Xorshift64::new(0x5A17_F00D_CAFE_BEEF);
        let mut expected = vec![0_u8; MEM_BYTES];
        rng.fill_bytes(&mut expected);
        // Ensure non-zero template pages exist where later waves will overwrite with zeros.
        for page in expected.chunks_mut(PAGE) {
            if page.iter().all(|&b| b == 0) {
                page[0] = 0x5A;
            }
        }
        expected[4 * BLOCK..5 * BLOCK].fill(0);

        let snap0 = directory.path.join("snap-0");
        let mem0 = directory.path.join("mem-0");
        fs::write(&snap0, b"vm-template-0").expect("write snap 0");
        fs::write(&mem0, &expected).expect("write base mem");
        let cp0 = writer
            .commit_checkpoint(
                "sb-wave",
                "cp-0",
                &base.digest,
                &writable.path,
                &snap0,
                &mem0,
            )
            .expect("commit template base");
        assert!(cp0.memory_chunk_index.is_some());
        assert_eq!(cp0.memory_layers.len(), 0);
        let template_chunk_digest = cp0
            .memory_chunk_index
            .as_ref()
            .expect("template chunk index")
            .chunked_blob
            .digest
            .clone();

        let expected_layer_counts = [1_usize, 2, 3, 1, 2, 3, 1, 2, 3, 1];
        let mut oracles: Vec<(String, CheckpointManifest, Vec<u8>)> =
            vec![("cp-0".into(), cp0.clone(), expected.clone())];
        let mut parent_id = String::from("cp-0");

        for (idx, &expected_layers) in expected_layer_counts.iter().enumerate() {
            let gen_num = idx + 1;
            let cp_id = format!("cp-{gen_num}");
            // Touch overlapping + interior-split + zero-overwrite extents across all 10 waves.
            let plan = [
                ((gen_num % 6) * BLOCK, 2 * BLOCK, gen_num % 3 == 0),
                ((10 + (gen_num % 4)) * BLOCK, BLOCK, gen_num % 2 == 0),
                ((20 + gen_num) * BLOCK, BLOCK, false),
            ];
            let mut extents: Vec<(u64, Vec<u8>)> = Vec::with_capacity(plan.len());
            for (offset, len, is_zero) in plan {
                let mut payload = vec![0_u8; len];
                if !is_zero {
                    rng.fill_bytes(&mut payload);
                    for page in payload.chunks_mut(PAGE) {
                        if page.iter().all(|&b| b == 0) {
                            page[0] = 0xC3;
                        }
                    }
                }
                expected[offset..offset + len].copy_from_slice(&payload);
                extents.push((offset as u64, payload));
            }
            let write_refs: Vec<(u64, &[u8])> = extents
                .iter()
                .map(|(off, data)| (*off, data.as_slice()))
                .collect();
            let diff_path = directory.path.join(format!("diff-{cp_id}.mem"));
            write_sparse_diff_file(&diff_path, MEM_BYTES as u64, &write_refs);
            let snap_path = directory.path.join(format!("snap-{cp_id}"));
            fs::write(&snap_path, format!("vm-wave-{gen_num}")).expect("write gen snap");

            remote.reset_uploads();
            // Exercise BOTH async local+publish (odd gens and gen 4/10) and sync commits (even gens / gen 7).
            let use_async = matches!(gen_num, 1 | 3 | 4 | 6 | 9 | 10);
            let manifest = if use_async {
                let local = writer
                    .commit_incremental_checkpoint_local(
                        "sb-wave",
                        &cp_id,
                        "sb-wave",
                        &parent_id,
                        &base.digest,
                        &writable.path,
                        &snap_path,
                        &diff_path,
                    )
                    .expect("commit incremental local");
                let pending = local
                    .pending_upload
                    .as_ref()
                    .expect("pending upload enqueued");
                assert!(
                    !pending.needs_memory_chunk_index,
                    "gen {gen_num} must keep template chunk index without rebuilding"
                );
                assert!(
                    pending.estimated_bytes < MEM_BYTES as u64,
                    "gen {gen_num} estimated upload ({}) must reflect delta, not full base",
                    pending.estimated_bytes
                );
                writer
                    .publish_checkpoint_remote("sb-wave", &cp_id)
                    .expect("publish incremental remote")
            } else {
                writer
                    .commit_incremental_checkpoint(
                        "sb-wave",
                        &cp_id,
                        "sb-wave",
                        &parent_id,
                        &base.digest,
                        &writable.path,
                        &snap_path,
                        &diff_path,
                    )
                    .expect("commit incremental sync")
            };

            assert_eq!(
                manifest.memory, cp0.memory,
                "gen {gen_num} must stay pinned to template base memory"
            );
            assert_eq!(
                manifest.memory_chunk_index, cp0.memory_chunk_index,
                "gen {gen_num} must stay pinned to template memory_chunk_index"
            );
            assert_eq!(
                manifest.memory_layers.len(),
                expected_layers,
                "gen {gen_num} layer count mismatch"
            );
            let uploaded = remote.uploaded_keys.pin();
            assert!(
                !uploaded.contains_key(&blob_key(&template_chunk_digest)),
                "gen {gen_num} must never re-upload template chunked base"
            );
            assert!(
                !uploaded.contains_key(&blob_key(&cp0.memory.digest)),
                "gen {gen_num} must never upload monolithic base memory"
            );
            assert_eq!(
                remote.blob_puts.load(AtomicOrdering::SeqCst),
                2,
                "gen {gen_num} should upload only vm_state + single delta blob"
            );

            oracles.push((cp_id.clone(), manifest, expected.clone()));
            parent_id = cp_id;
        }

        // Cold reader verifies every compacted wave via BOTH lazy remote MemorySnapshotView
        // and full restore_checkpoint_as.
        let cold_reader = LayerStore::with_backend(
            directory.path.join("cold-reader"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        for (cp_id, _, oracle) in &oracles {
            let prep = cold_reader
                .prepare_checkpoint_for_lazy_uffd(&format!("lazy-{cp_id}"), "sb-wave", cp_id)
                .expect("prepare lazy UFFD");
            let view = cold_reader
                .open_memory_snapshot_view(&prep.manifest)
                .expect("open lazy view");
            assert!(
                view.is_lazy_remote(),
                "{cp_id} must serve untouched template pages lazily via shared chunk index"
            );
            let mut page_buf = vec![0_u8; PAGE];
            for page_idx in 0..(MEM_BYTES / PAGE) {
                let offset = page_idx * PAGE;
                let kind = view
                    .read_at(offset as u64, &mut page_buf)
                    .expect("read lazy page");
                let expected_page = &oracle[offset..offset + PAGE];
                assert_eq!(
                    page_buf.as_slice(),
                    expected_page,
                    "{cp_id} lazy page mismatch at offset {offset}"
                );
                let expected_kind = if expected_page.iter().all(|&b| b == 0) {
                    MemoryReadKind::Zero
                } else {
                    MemoryReadKind::Data
                };
                assert_eq!(kind, expected_kind, "{cp_id} kind mismatch at {offset}");
            }
            cold_reader
                .abort_prepared_checkpoint(&prep)
                .expect("abort lazy prep");
        }

        let final_reader = LayerStore::with_backend(
            directory.path.join("final-reader"),
            LayerStoreConfig::default(),
            backend,
        );
        let restored = final_reader
            .restore_checkpoint_as("owner-final", "sb-wave", "cp-10")
            .expect("restore final wave");
        assert_eq!(
            fs::read(&restored.memory_path).expect("read final restored memory"),
            oracles[10].2
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn delta_auto_compaction_handles_empty_streaming_and_zero_max_layers() {
        const BLOCK: usize = 16 * 1024;
        const STREAM_MEM_BYTES: usize = 6 * 1024 * 1024;
        let directory = TestDirectory::new("delta-compact-edges");
        let remote = CompressedObjectStore::with_defaults(FilesystemObjectStore::new(
            directory.path.join("remote"),
        ));
        let backend: Arc<dyn ArtifactBackend> =
            Arc::new(ObjectArtifactBackend::new(remote).with_positive_existence_cache());

        // Subcase A: all-empty diffs exceeding max_memory_layers = Some(2) collapse to 0 layers
        // while keeping base memory pinned to parent.
        let store_empty = LayerStore::with_backend(
            directory.path.join("store-empty"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_max_memory_layers(Some(2));
        let rootfs_base = store_empty
            .put_bytes(&vec![0x11_u8; 64 * 1024])
            .expect("put base rootfs");
        let empty_writable = store_empty
            .create_writable_layer("sb-empty", &rootfs_base.digest)
            .expect("writable empty");
        let empty_mem_bytes = vec![0x7E_u8; 256 * 1024];
        let shared_snap = directory.path.join("snap-shared");
        let empty_mem_path = directory.path.join("mem-empty");
        fs::write(&shared_snap, b"vm-empty").expect("write shared snap");
        fs::write(&empty_mem_path, &empty_mem_bytes).expect("write empty mem");
        let empty_base_cp = store_empty
            .commit_checkpoint(
                "sb-empty",
                "cp-0",
                &rootfs_base.digest,
                &empty_writable.path,
                &shared_snap,
                &empty_mem_path,
            )
            .expect("commit empty base");
        let empty_diff = directory.path.join("empty.diff");
        write_sparse_diff_file(&empty_diff, empty_mem_bytes.len() as u64, &[]);
        let mut parent = String::from("cp-0");
        for gen_num in 1..=3_usize {
            let cp_id = format!("cp-{gen_num}");
            let m = store_empty
                .commit_incremental_checkpoint(
                    "sb-empty",
                    &cp_id,
                    "sb-empty",
                    &parent,
                    &rootfs_base.digest,
                    &empty_writable.path,
                    &shared_snap,
                    &empty_diff,
                )
                .expect("commit empty incremental");
            assert_eq!(m.memory, empty_base_cp.memory);
            if gen_num < 3 {
                assert_eq!(m.memory_layers.len(), gen_num);
            } else {
                assert!(
                    m.memory_layers.is_empty(),
                    "compacting all-empty layers must drop empty layers instead of leaving a dummy layer"
                );
            }
            parent = cp_id;
        }

        // Subcase B: streaming delta compaction (> PACK_IN_MEMORY_MAX_BYTES = 4 MiB) with
        // max_memory_layers = Some(1) and zstd transport compression enabled.
        let store_stream = LayerStore::with_backend(
            directory.path.join("store-stream"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_max_memory_layers(Some(1));
        let stream_writable = store_stream
            .create_writable_layer("sb-stream", &rootfs_base.digest)
            .expect("writable stream");
        let mut stream_oracle = vec![0x22_u8; STREAM_MEM_BYTES];
        let stream_mem_path = directory.path.join("mem-stream");
        fs::write(&stream_mem_path, &stream_oracle).expect("write stream mem");
        let stream_cp0 = store_stream
            .commit_checkpoint(
                "sb-stream",
                "cp-0",
                &rootfs_base.digest,
                &stream_writable.path,
                &shared_snap,
                &stream_mem_path,
            )
            .expect("commit stream cp-0");

        // Gen 1 dirties [0..3 MiB), Gen 2 dirties [2.5 MiB..5 MiB) -> coalesced dirty span [0..5 MiB) > 4 MiB!
        let gen1_len = 3 * 1024 * 1024;
        let gen1_data = vec![0x31_u8; gen1_len];
        stream_oracle[0..gen1_len].copy_from_slice(&gen1_data);
        let stream_diff1 = directory.path.join("diff-stream-1.mem");
        write_sparse_diff_file(&stream_diff1, STREAM_MEM_BYTES as u64, &[(0, &gen1_data)]);
        let stream_cp1 = store_stream
            .commit_incremental_checkpoint(
                "sb-stream",
                "cp-1",
                "sb-stream",
                "cp-0",
                &rootfs_base.digest,
                &stream_writable.path,
                &shared_snap,
                &stream_diff1,
            )
            .expect("commit stream cp-1");
        assert_eq!(stream_cp1.memory_layers.len(), 1);
        assert_eq!(stream_cp1.memory, stream_cp0.memory);

        let gen2_offset = 5 * 512 * 1024; // 2.5 MiB
        let gen2_len = 5 * 512 * 1024; // 2.5 MiB -> end at 5 MiB
        let gen2_data = vec![0x42_u8; gen2_len];
        stream_oracle[gen2_offset..gen2_offset + gen2_len].copy_from_slice(&gen2_data);
        let stream_diff2 = directory.path.join("diff-stream-2.mem");
        write_sparse_diff_file(
            &stream_diff2,
            STREAM_MEM_BYTES as u64,
            &[(gen2_offset as u64, &gen2_data)],
        );
        let stream_cp2 = store_stream
            .commit_incremental_checkpoint(
                "sb-stream",
                "cp-2",
                "sb-stream",
                "cp-1",
                &rootfs_base.digest,
                &stream_writable.path,
                &shared_snap,
                &stream_diff2,
            )
            .expect("commit stream cp-2 triggering streaming compaction");
        assert_eq!(stream_cp2.memory, stream_cp0.memory);
        assert_eq!(stream_cp2.memory_layers.len(), 1);
        // Contiguous [0..2.5 MiB) + [2.5 MiB..5 MiB) coalesced into 1 single MemoryChunkRef!
        assert_eq!(stream_cp2.memory_layers[0].chunks.len(), 1);
        assert_eq!(stream_cp2.memory_layers[0].chunks[0].offset_bytes, 0);
        assert_eq!(
            stream_cp2.memory_layers[0].chunks[0].blob.bytes,
            (5 * 1024 * 1024) as u64
        );
        let stream_reader = LayerStore::with_backend(
            directory.path.join("reader-stream"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let stream_restored = stream_reader
            .restore_checkpoint_as("owner-stream", "sb-stream", "cp-2")
            .expect("restore streaming compacted delta");
        assert_eq!(
            fs::read(&stream_restored.memory_path).expect("read restored stream"),
            stream_oracle
        );

        // Subcase C: with_max_memory_layers(Some(0)) still flattens to 0 layers.
        let store_zero = LayerStore::with_backend(
            directory.path.join("store-zero"),
            LayerStoreConfig::default(),
            backend,
        )
        .with_max_memory_layers(Some(0));
        let zero_writable = store_zero
            .create_writable_layer("sb-zero", &rootfs_base.digest)
            .expect("writable zero");
        let mut zero_oracle = vec![0x66_u8; 256 * 1024];
        let zero_mem_path = directory.path.join("mem-zero");
        fs::write(&zero_mem_path, &zero_oracle).expect("write zero mem");
        let zero_base_cp = store_zero
            .commit_checkpoint(
                "sb-zero",
                "cp-0",
                &rootfs_base.digest,
                &zero_writable.path,
                &shared_snap,
                &zero_mem_path,
            )
            .expect("commit zero base cp");
        let zero_patch = vec![0x99_u8; BLOCK];
        zero_oracle[BLOCK..2 * BLOCK].copy_from_slice(&zero_patch);
        let zero_diff = directory.path.join("diff-zero-1.mem");
        write_sparse_diff_file(
            &zero_diff,
            zero_oracle.len() as u64,
            &[(BLOCK as u64, &zero_patch)],
        );
        let zero_child_cp = store_zero
            .commit_incremental_checkpoint(
                "sb-zero",
                "cp-1",
                "sb-zero",
                "cp-0",
                &rootfs_base.digest,
                &zero_writable.path,
                &shared_snap,
                &zero_diff,
            )
            .expect("commit zero child cp with max_memory_layers=Some(0)");
        assert_eq!(zero_child_cp.memory_layers.len(), 0);
        assert_ne!(zero_child_cp.memory.digest, zero_base_cp.memory.digest);
        let zero_restored = store_zero
            .restore_checkpoint_as("owner-zero", "sb-zero", "cp-1")
            .expect("restore zero-max compacted");
        assert_eq!(
            fs::read(&zero_restored.memory_path).expect("read restored zero"),
            zero_oracle
        );
    }

    #[test]
    fn plan_delta_auto_compaction_satisfies_adr019_pareto_bounds() {
        let make_layer = |ranges: &[(u64, u64)], shared: bool| MemoryLayerRef {
            logical_bytes: 1024 * 1024,
            chunks: ranges
                .iter()
                .map(|&(off, len)| MemoryChunkRef {
                    offset_bytes: off,
                    blob: BlobRef {
                        digest: Digest::from_bytes(&off.to_le_bytes()),
                        bytes: len,
                    },
                    blob_offset_bytes: 0,
                })
                .collect(),
            packed_blob: None,
            shared,
        };

        // Shared layer at 74% dead (< 75%) stays preserved; 75% dead is absorbed.
        let shared_keep = [
            make_layer(&[(0, 100)], true),
            make_layer(&[(0, 74)], false),
            make_layer(&[(200, 10)], false),
        ];
        assert_eq!(
            plan_delta_auto_compaction(&shared_keep, 2),
            DeltaCompactionPlan::CompactSuffix { suffix_start: 1 }
        );
        let shared_absorb = [
            make_layer(&[(0, 100)], true),
            make_layer(&[(0, 75)], false),
            make_layer(&[(200, 10)], false),
        ];
        assert_eq!(
            plan_delta_auto_compaction(&shared_absorb, 2),
            DeltaCompactionPlan::CompactSuffix { suffix_start: 0 }
        );

        // Right-to-left selective absorption: L0 (5% dead) kept, L1 (80% dead) absorbed!
        let selective_shared = [
            make_layer(&[(0, 1000)], true),
            make_layer(&[(2000, 100)], true),
            make_layer(&[(0, 50), (2000, 80)], false),
            make_layer(&[(4000, 10)], false),
        ];
        assert_eq!(
            plan_delta_auto_compaction(&selective_shared, 3),
            DeltaCompactionPlan::CompactSuffix { suffix_start: 1 }
        );

        // Unpinned geometric tiering (R = 4) + private dead ratio (50%):
        // L0 = 400, suffix = 100 (disjoint -> 400 >= 4*100 and 0% dead) => kept!
        let tiered_keep = [
            make_layer(&[(0, 400)], false),
            make_layer(&[(1000, 50)], false),
            make_layer(&[(1050, 50)], false),
        ];
        assert_eq!(
            plan_delta_auto_compaction(&tiered_keep, 2),
            DeltaCompactionPlan::CompactSuffix { suffix_start: 1 }
        );
        // L0 = 399 < 4*100 => absorbed to maintain geometric pyramid.
        let tiered_absorb_size = [
            make_layer(&[(0, 399)], false),
            make_layer(&[(1000, 50)], false),
            make_layer(&[(1050, 50)], false),
        ];
        assert_eq!(
            plan_delta_auto_compaction(&tiered_absorb_size, 2),
            DeltaCompactionPlan::CompactSuffix { suffix_start: 0 }
        );
        // L0 = 400 >= 4*100, but 50% shadowed (200 bytes dead) => absorbed!
        let tiered_absorb_dead = [
            make_layer(&[(0, 400)], false),
            make_layer(&[(0, 100)], false),
            make_layer(&[(100, 100)], false),
        ];
        assert_eq!(
            plan_delta_auto_compaction(&tiered_absorb_dead, 2),
            DeltaCompactionPlan::CompactSuffix { suffix_start: 0 }
        );

        // Deep shared prefix filling max_layers => deterministic shared-prefix compaction!
        let full_shared = [
            make_layer(&[(0, 100)], true),
            make_layer(&[(200, 100)], true),
            make_layer(&[(400, 100)], true),
            make_layer(&[(600, 10)], false),
        ];
        assert_eq!(
            plan_delta_auto_compaction(&full_shared, 3),
            DeltaCompactionPlan::CompactSharedPrefix {
                prefix_end: 3,
                compact_tail: false,
            }
        );
        // When max_layers == 1, only 1 total layer fits.
        assert_eq!(
            plan_delta_auto_compaction(&shared_keep, 1),
            DeltaCompactionPlan::CompactSuffix { suffix_start: 0 }
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn fork_shared_prefix_preserved_across_siblings_and_dead_page_escape_hatch() {
        const MEM_BYTES: usize = 1024 * 1024;
        const BLOCK: usize = 16 * 1024;

        let directory = TestDirectory::new("fork-shared-prefix");
        let remote = UploadTrackingObjectStore::new(directory.path.join("remote"));
        let backend: Arc<dyn ArtifactBackend> =
            Arc::new(ObjectArtifactBackend::new(remote.clone()).with_positive_existence_cache());
        let writer = LayerStore::with_backend(
            directory.path.join("writer"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_max_memory_layers(Some(4));

        let rootfs = writer
            .put_bytes(&vec![0x21_u8; 64 * 1024])
            .expect("put rootfs");
        let parent_writable = writer
            .create_writable_layer("sb-parent", &rootfs.digest)
            .expect("parent writable");
        let mut parent_oracle = vec![0x10_u8; MEM_BYTES];
        let snap = directory.path.join("vm.snap");
        let mem0 = directory.path.join("mem0.bin");
        fs::write(&snap, b"vm-state-0").expect("write snap");
        fs::write(&mem0, &parent_oracle).expect("write mem0");

        let template_cp = writer
            .commit_checkpoint(
                "sb-parent",
                "cp-0",
                &rootfs.digest,
                &parent_writable.path,
                &snap,
                &mem0,
            )
            .expect("commit template cp");

        // Parent adds L0 ([0..10*BLOCK) = 160 KiB shared dependency cache) and
        // L1 ([20*BLOCK..24*BLOCK) = 64 KiB scratch heap).
        let l0_data = vec![0xA1_u8; 10 * BLOCK];
        parent_oracle[0..10 * BLOCK].copy_from_slice(&l0_data);
        let diff_p1 = directory.path.join("diff-p1.mem");
        write_sparse_diff_file(&diff_p1, MEM_BYTES as u64, &[(0, &l0_data)]);
        let parent_cp1 = writer
            .commit_incremental_checkpoint(
                "sb-parent",
                "cp-1",
                "sb-parent",
                "cp-0",
                &rootfs.digest,
                &parent_writable.path,
                &snap,
                &diff_p1,
            )
            .expect("commit parent cp-1");
        assert!(!parent_cp1.memory_layers[0].shared);

        let l1_data = vec![0xB2_u8; 4 * BLOCK];
        parent_oracle[20 * BLOCK..24 * BLOCK].copy_from_slice(&l1_data);
        let diff_p2 = directory.path.join("diff-p2.mem");
        write_sparse_diff_file(&diff_p2, MEM_BYTES as u64, &[(20 * BLOCK as u64, &l1_data)]);
        let parent_cp2 = writer
            .commit_incremental_checkpoint(
                "sb-parent",
                "cp-2",
                "sb-parent",
                "cp-1",
                &rootfs.digest,
                &parent_writable.path,
                &snap,
                &diff_p2,
            )
            .expect("commit parent cp-2");
        assert_eq!(parent_cp2.memory_layers.len(), 2);
        let parent_l0_digest = parent_cp2.memory_layers[0]
            .packed_blob
            .as_ref()
            .expect("L0 packed")
            .digest
            .clone();
        let parent_l1_digest = parent_cp2.memory_layers[1]
            .packed_blob
            .as_ref()
            .expect("L1 packed")
            .digest
            .clone();

        // Sibling 1 forks from sb-parent/cp-2 and pauses 3 times on disjoint pages (30..36 BLOCK),
        // triggering compaction at 2 shared + 3 private = 5 > max(4).
        // Both L0 and L1 MUST stay shared and untouched!
        let sib1_writable = writer
            .create_writable_layer("sb-fork-keep", &rootfs.digest)
            .expect("sib1 writable");
        let mut sib1_oracle = parent_oracle.clone();
        let mut sib1_parent_sb = "sb-parent";
        let mut sib1_parent_cp = String::from("cp-2");
        let mut sib1_final = parent_cp2.clone();
        for step in 1..=3_usize {
            let off = (30 + step * 2) * BLOCK;
            let payload = vec![0xC0_u8 + u8::try_from(step).expect("u8"); BLOCK];
            sib1_oracle[off..off + BLOCK].copy_from_slice(&payload);
            let diff_path = directory.path.join(format!("sib1-{step}.mem"));
            write_sparse_diff_file(&diff_path, MEM_BYTES as u64, &[(off as u64, &payload)]);
            let snap_step = directory.path.join(format!("sib1-snap-{step}"));
            fs::write(&snap_step, format!("sib1-vm-{step}")).expect("write sib1 snap");
            let cp_id = format!("cp-{step}");
            remote.reset_uploads();
            let m = writer
                .commit_incremental_checkpoint(
                    "sb-fork-keep",
                    &cp_id,
                    sib1_parent_sb,
                    &sib1_parent_cp,
                    &rootfs.digest,
                    &sib1_writable.path,
                    &snap_step,
                    &diff_path,
                )
                .expect("commit sib1 step");
            assert_eq!(m.memory, template_cp.memory);
            assert!(m.memory_layers[0].shared);
            assert!(m.memory_layers[1].shared);
            assert_eq!(
                m.memory_layers[0].packed_blob.as_ref().expect("L0").digest,
                parent_l0_digest
            );
            assert_eq!(
                m.memory_layers[1].packed_blob.as_ref().expect("L1").digest,
                parent_l1_digest
            );
            if step == 3 {
                assert_eq!(
                    m.memory_layers.len(),
                    3,
                    "sib1 must preserve [L0(shared), L1(shared)] and merge 3 private layers into 1"
                );
                assert!(!m.memory_layers[2].shared);
                let uploaded = remote.uploaded_keys.pin();
                assert!(!uploaded.contains_key(&blob_key(&parent_l0_digest)));
                assert!(!uploaded.contains_key(&blob_key(&parent_l1_digest)));
                assert_eq!(remote.blob_puts.load(AtomicOrdering::SeqCst), 2);
            }
            sib1_parent_sb = "sb-fork-keep";
            sib1_parent_cp = cp_id;
            sib1_final = m;
        }

        // Sibling 2 forks from sb-parent/cp-2 and overwrites 3 of 4 blocks of L1 (75% dead ->
        // triggers dead-page escape hatch on L1!) while leaving L0 100% live (0% dead -> stops at L0!).
        let sib2_writable = writer
            .create_writable_layer("sb-fork-escape", &rootfs.digest)
            .expect("sib2 writable");
        let mut sib2_oracle = parent_oracle;
        let mut sib2_parent_sb = "sb-parent";
        let mut sib2_parent_cp = String::from("cp-2");
        let mut sib2_final = parent_cp2;
        for step in 1..=3_usize {
            let off = (20 + (step - 1)) * BLOCK;
            // Include an explicit zero overwrite on step 2 over non-zero L1 bytes!
            let payload = if step == 2 {
                vec![0_u8; BLOCK]
            } else {
                vec![0xD0_u8 + u8::try_from(step).expect("u8"); BLOCK]
            };
            sib2_oracle[off..off + BLOCK].copy_from_slice(&payload);
            let diff_path = directory.path.join(format!("sib2-{step}.mem"));
            write_sparse_diff_file(&diff_path, MEM_BYTES as u64, &[(off as u64, &payload)]);
            let snap_step = directory.path.join(format!("sib2-snap-{step}"));
            fs::write(&snap_step, format!("sib2-vm-{step}")).expect("write sib2 snap");
            let cp_id = format!("cp-{step}");
            let m = writer
                .commit_incremental_checkpoint(
                    "sb-fork-escape",
                    &cp_id,
                    sib2_parent_sb,
                    &sib2_parent_cp,
                    &rootfs.digest,
                    &sib2_writable.path,
                    &snap_step,
                    &diff_path,
                )
                .expect("commit sib2 step");
            sib2_parent_sb = "sb-fork-escape";
            sib2_parent_cp = cp_id;
            sib2_final = m;
        }
        assert_eq!(sib2_final.memory, template_cp.memory);
        assert_eq!(
            sib2_final.memory_layers.len(),
            2,
            "sib2 must absorb 75%-dead L1 into private tail while keeping live L0 shared"
        );
        assert!(sib2_final.memory_layers[0].shared);
        assert_eq!(
            sib2_final.memory_layers[0]
                .packed_blob
                .as_ref()
                .expect("L0")
                .digest,
            parent_l0_digest
        );
        assert!(!sib2_final.memory_layers[1].shared);
        // L1's surviving 1 block + 3 overwritten blocks = 4 blocks (no dead-byte duplication!).
        assert_eq!(
            sib2_final.memory_layers[1]
                .packed_blob
                .as_ref()
                .expect("sib2 merged")
                .bytes,
            (4 * BLOCK) as u64
        );

        let reader = LayerStore::with_backend(
            directory.path.join("reader"),
            LayerStoreConfig::default(),
            backend,
        );
        let restored_sib1 = reader
            .restore_checkpoint_as("owner-sib1", "sb-fork-keep", &sib1_final.checkpoint_id)
            .expect("restore sib1");
        assert_eq!(
            fs::read(&restored_sib1.memory_path).expect("read sib1 mem"),
            sib1_oracle
        );
        let restored_sib2 = reader
            .restore_checkpoint_as("owner-sib2", "sb-fork-escape", &sib2_final.checkpoint_id)
            .expect("restore sib2");
        assert_eq!(
            fs::read(&restored_sib2.memory_path).expect("read sib2 mem"),
            sib2_oracle
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn deep_fork_shared_prefix_compacts_deterministically_across_siblings_for_cas_dedup() {
        const MEM_BYTES: usize = 512 * 1024;
        const BLOCK: usize = 16 * 1024;

        let directory = TestDirectory::new("deep-fork-cas-dedup");
        let remote = UploadTrackingObjectStore::new(directory.path.join("remote"));
        let backend: Arc<dyn ArtifactBackend> =
            Arc::new(ObjectArtifactBackend::new(remote.clone()).with_positive_existence_cache());
        let writer = LayerStore::with_backend(
            directory.path.join("writer"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_max_memory_layers(Some(3));

        let rootfs = writer
            .put_bytes(&vec![0x31_u8; 64 * 1024])
            .expect("put rootfs");
        let parent_writable = writer
            .create_writable_layer("sb-parent", &rootfs.digest)
            .expect("parent writable");
        let mut parent_oracle = vec![0x05_u8; MEM_BYTES];
        let snap = directory.path.join("snap");
        let mem0 = directory.path.join("mem0");
        fs::write(&snap, b"vm-0").expect("write snap");
        fs::write(&mem0, &parent_oracle).expect("write mem0");

        let base_cp = writer
            .commit_checkpoint(
                "sb-parent",
                "cp-0",
                &rootfs.digest,
                &parent_writable.path,
                &snap,
                &mem0,
            )
            .expect("commit base");

        // Parent fills all 3 slots (at max_memory_layers = 3) with live disjoint deltas.
        let mut parent_cp = String::from("cp-0");
        for gen_idx in 1..=3_usize {
            let off = gen_idx * 4 * BLOCK;
            let payload = vec![0x40_u8 + u8::try_from(gen_idx).expect("u8"); 2 * BLOCK];
            parent_oracle[off..off + 2 * BLOCK].copy_from_slice(&payload);
            let diff = directory.path.join(format!("p-{gen_idx}.mem"));
            write_sparse_diff_file(&diff, MEM_BYTES as u64, &[(off as u64, &payload)]);
            let cp_id = format!("cp-{gen_idx}");
            let m = writer
                .commit_incremental_checkpoint(
                    "sb-parent",
                    &cp_id,
                    "sb-parent",
                    &parent_cp,
                    &rootfs.digest,
                    &parent_writable.path,
                    &snap,
                    &diff,
                )
                .expect("commit parent gen");
            assert_eq!(m.memory_layers.len(), gen_idx);
            parent_cp = cp_id;
        }

        // Two siblings fork from sb-parent/cp-3 (3 layers == max).
        // Each commits a distinct private diff -> triggers deterministic shared-prefix compaction!
        let mut sibling_prefix_digests = Vec::new();
        let mut sibling_oracles = Vec::new();
        for (sib_idx, sib_id) in ["sb-sib-alpha", "sb-sib-beta"].iter().enumerate() {
            let writable = writer
                .create_writable_layer(sib_id, &rootfs.digest)
                .expect("sib writable");
            let mut oracle = parent_oracle.clone();
            let off = (20 + sib_idx * 3) * BLOCK;
            let payload = vec![0xE0_u8 + u8::try_from(sib_idx).expect("u8"); BLOCK];
            oracle[off..off + BLOCK].copy_from_slice(&payload);
            let diff = directory.path.join(format!("{sib_id}.mem"));
            write_sparse_diff_file(&diff, MEM_BYTES as u64, &[(off as u64, &payload)]);
            let sib_snap = directory.path.join(format!("{sib_id}.snap"));
            fs::write(&sib_snap, format!("vm-{sib_id}")).expect("write sib snap");

            remote.reset_uploads();
            let m = writer
                .commit_incremental_checkpoint(
                    sib_id,
                    "cp-1",
                    "sb-parent",
                    "cp-3",
                    &rootfs.digest,
                    &writable.path,
                    &sib_snap,
                    &diff,
                )
                .expect("commit sibling fork");
            assert_eq!(m.memory, base_cp.memory);
            assert_eq!(
                m.memory_layers.len(),
                2,
                "{sib_id} must compact 3 shared ancestor layers into 1 + keep 1 private layer"
            );
            assert!(m.memory_layers[0].shared);
            assert!(!m.memory_layers[1].shared);
            let prefix_digest = m.memory_layers[0]
                .packed_blob
                .as_ref()
                .expect("prefix packed")
                .digest
                .clone();
            if sib_idx == 0 {
                // First sibling uploads vm_state + compacted prefix + its own private delta = 3 puts.
                assert_eq!(remote.blob_puts.load(AtomicOrdering::SeqCst), 3);
            } else {
                // Second sibling computes IDENTICAL prefix digest -> CAS dedup skips re-uploading it!
                let uploaded = remote.uploaded_keys.pin();
                assert!(!uploaded.contains_key(&blob_key(&prefix_digest)));
                assert_eq!(remote.blob_puts.load(AtomicOrdering::SeqCst), 2);
            }
            sibling_prefix_digests.push(prefix_digest);
            sibling_oracles.push(((*sib_id).to_owned(), oracle));
        }
        assert_eq!(
            sibling_prefix_digests[0], sibling_prefix_digests[1],
            "deterministic prefix compaction must produce the identical CAS digest across siblings"
        );

        let reader = LayerStore::with_backend(
            directory.path.join("reader"),
            LayerStoreConfig::default(),
            backend,
        );
        for (sib_id, oracle) in sibling_oracles {
            let restored = reader
                .restore_checkpoint_as(&format!("owner-{sib_id}"), &sib_id, "cp-1")
                .expect("restore sibling");
            assert_eq!(
                fs::read(&restored.memory_path).expect("read sibling mem"),
                oracle
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn snapshot_pin_and_segment_range_compaction_maximize_reuse_without_touching_base() {
        const MEM_BYTES: usize = 512 * 1024;
        const BLOCK: usize = 16 * 1024;

        let directory = TestDirectory::new("snapshot-segment-compact");
        let remote = UploadTrackingObjectStore::new(directory.path.join("remote"));
        let backend: Arc<dyn ArtifactBackend> =
            Arc::new(ObjectArtifactBackend::new(remote.clone()).with_positive_existence_cache());
        let writer = LayerStore::with_backend(
            directory.path.join("writer"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_max_memory_layers(Some(3));

        let rootfs = writer
            .put_bytes(&vec![0x51_u8; 64 * 1024])
            .expect("put rootfs");
        let writable = writer
            .create_writable_layer("sb-seg", &rootfs.digest)
            .expect("writable");
        let mut oracle = vec![0x12_u8; MEM_BYTES];
        let snap = directory.path.join("snap");
        let mem0 = directory.path.join("mem0");
        fs::write(&snap, b"vm-seg-0").expect("write snap");
        fs::write(&mem0, &oracle).expect("write mem0");

        let base_cp = writer
            .commit_checkpoint(
                "sb-seg",
                "cp-0",
                &rootfs.digest,
                &writable.path,
                &snap,
                &mem0,
            )
            .expect("commit base");

        // Commit 3 incremental layers (cp-1, cp-2, cp-3).
        let mut prev_cp = String::from("cp-0");
        for gen_idx in 1..=3_usize {
            let off = gen_idx * 4 * BLOCK;
            let payload = vec![0x60_u8 + u8::try_from(gen_idx).expect("u8"); 2 * BLOCK];
            oracle[off..off + 2 * BLOCK].copy_from_slice(&payload);
            let diff = directory.path.join(format!("seg-{gen_idx}.mem"));
            write_sparse_diff_file(&diff, MEM_BYTES as u64, &[(off as u64, &payload)]);
            let cp_id = format!("cp-{gen_idx}");
            let _ = writer
                .commit_incremental_checkpoint(
                    "sb-seg",
                    &cp_id,
                    "sb-seg",
                    &prev_cp,
                    &rootfs.digest,
                    &writable.path,
                    &snap,
                    &diff,
                )
                .expect("commit seg gen");
            prev_cp = cp_id;
        }
        let cp3_before = writer.load_checkpoint("sb-seg", "cp-3").expect("load cp3");
        let untouched_layer2_digest = cp3_before.memory_layers[2]
            .packed_blob
            .as_ref()
            .expect("layer 2")
            .digest
            .clone();

        // Out-of-bounds range must fail closed.
        assert!(
            writer
                .compact_memory_layer_range("sb-seg", "cp-3", 1..5, true)
                .is_err()
        );

        // Compact time-segment 0..2 into 1 shared layer without touching base or layer 2!
        remote.reset_uploads();
        let seg_compacted = writer
            .compact_memory_layer_range("sb-seg", "cp-3", 0..2, true)
            .expect("compact segment 0..2");
        assert_eq!(seg_compacted.memory, base_cp.memory);
        assert_eq!(seg_compacted.memory_layers.len(), 2);
        assert!(seg_compacted.memory_layers[0].shared);
        assert!(!seg_compacted.memory_layers[1].shared);
        assert_eq!(
            seg_compacted.memory_layers[1]
                .packed_blob
                .as_ref()
                .expect("layer 2")
                .digest,
            untouched_layer2_digest
        );
        assert_eq!(
            remote.blob_puts.load(AtomicOrdering::SeqCst),
            1,
            "segment compaction should upload only the 1 new compacted segment blob"
        );
        let segment01_digest = seg_compacted.memory_layers[0]
            .packed_blob
            .as_ref()
            .expect("seg 0..2")
            .digest
            .clone();

        // Pin all layers on milestone cp-3 (0 blob uploads, metadata-only!).
        remote.reset_uploads();
        let pinned_cp3 = writer
            .pin_checkpoint_memory_layers("sb-seg", "cp-3")
            .expect("pin cp-3");
        assert!(pinned_cp3.memory_layers.iter().all(|layer| layer.shared));
        assert_eq!(remote.blob_puts.load(AtomicOrdering::SeqCst), 0);

        // Same sandbox continues past pinned milestone cp-3 -> cp-4, cp-5 (4 > max=3):
        // auto-compaction preserves BOTH pinned milestone layers and compacts only [cp-4, cp-5]!
        let mut next_parent = String::from("cp-3");
        let mut final_cp = pinned_cp3;
        for step in 4..=5_usize {
            let off = (18 + step) * BLOCK;
            let payload = vec![0x90_u8 + u8::try_from(step).expect("u8"); BLOCK];
            oracle[off..off + BLOCK].copy_from_slice(&payload);
            let diff = directory.path.join(format!("seg-{step}.mem"));
            write_sparse_diff_file(&diff, MEM_BYTES as u64, &[(off as u64, &payload)]);
            let cp_id = format!("cp-{step}");
            final_cp = writer
                .commit_incremental_checkpoint(
                    "sb-seg",
                    &cp_id,
                    "sb-seg",
                    &next_parent,
                    &rootfs.digest,
                    &writable.path,
                    &snap,
                    &diff,
                )
                .expect("commit post-milestone gen");
            next_parent = cp_id;
        }
        assert_eq!(final_cp.memory, base_cp.memory);
        assert_eq!(final_cp.memory_layers.len(), 3);
        assert_eq!(
            final_cp.memory_layers[0]
                .packed_blob
                .as_ref()
                .expect("seg01")
                .digest,
            segment01_digest
        );
        assert_eq!(
            final_cp.memory_layers[1]
                .packed_blob
                .as_ref()
                .expect("layer2")
                .digest,
            untouched_layer2_digest
        );
        assert!(!final_cp.memory_layers[2].shared);

        let reader = LayerStore::with_backend(
            directory.path.join("reader"),
            LayerStoreConfig::default(),
            backend,
        );
        let restored = reader
            .restore_checkpoint_as("owner-seg", "sb-seg", "cp-5")
            .expect("restore post-milestone");
        assert_eq!(
            fs::read(&restored.memory_path).expect("read restored seg"),
            oracle
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn size_tiered_geometric_suffix_compaction_preserves_cold_large_layer_and_merges_hot_overwrites()
     {
        const MEM_BYTES: usize = 1024 * 1024;
        const BLOCK: usize = 16 * 1024;

        let directory = TestDirectory::new("size-tiered-suffix");
        let remote = UploadTrackingObjectStore::new(directory.path.join("remote"));
        let backend: Arc<dyn ArtifactBackend> =
            Arc::new(ObjectArtifactBackend::new(remote.clone()).with_positive_existence_cache());
        let writer = LayerStore::with_backend(
            directory.path.join("writer"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_max_memory_layers(Some(3));

        let rootfs = writer
            .put_bytes(&vec![0x71_u8; 64 * 1024])
            .expect("put rootfs");
        let writable = writer
            .create_writable_layer("sb-tier", &rootfs.digest)
            .expect("writable");
        let mut oracle = vec![0x01_u8; MEM_BYTES];
        let snap = directory.path.join("snap");
        let mem0 = directory.path.join("mem0");
        fs::write(&snap, b"vm-tier").expect("write snap");
        fs::write(&mem0, &oracle).expect("write mem0");

        let base_cp = writer
            .commit_checkpoint(
                "sb-tier",
                "cp-0",
                &rootfs.digest,
                &writable.path,
                &snap,
                &mem0,
            )
            .expect("commit base");

        // Gen 1: large cold warmup layer L0 = 16 * BLOCK (256 KiB) at [0..256 KiB).
        let warmup = vec![0xAA_u8; 16 * BLOCK];
        oracle[0..16 * BLOCK].copy_from_slice(&warmup);
        let diff_warmup = directory.path.join("diff-warmup.mem");
        write_sparse_diff_file(&diff_warmup, MEM_BYTES as u64, &[(0, &warmup)]);
        let cp1 = writer
            .commit_incremental_checkpoint(
                "sb-tier",
                "cp-1",
                "sb-tier",
                "cp-0",
                &rootfs.digest,
                &writable.path,
                &snap,
                &diff_warmup,
            )
            .expect("commit warmup");
        let warmup_digest = cp1.memory_layers[0]
            .packed_blob
            .as_ref()
            .expect("warmup packed")
            .digest
            .clone();

        // Gens 2..=4: three tiny disjoint 1-block (16 KiB) hot pauses (total suffix = 48 KiB;
        // 256 KiB >= 4 * 48 KiB = 192 KiB and 0% dead => L0 MUST stay untouched!).
        let mut prev = String::from("cp-1");
        let mut cp4 = cp1;
        for step in 2..=4_usize {
            let off = (30 + step) * BLOCK;
            let payload = vec![0xB0_u8 + u8::try_from(step).expect("u8"); BLOCK];
            oracle[off..off + BLOCK].copy_from_slice(&payload);
            let diff = directory.path.join(format!("hot-{step}.mem"));
            write_sparse_diff_file(&diff, MEM_BYTES as u64, &[(off as u64, &payload)]);
            let cp_id = format!("cp-{step}");
            remote.reset_uploads();
            cp4 = writer
                .commit_incremental_checkpoint(
                    "sb-tier",
                    &cp_id,
                    "sb-tier",
                    &prev,
                    &rootfs.digest,
                    &writable.path,
                    &snap,
                    &diff,
                )
                .expect("commit hot step");
            prev = cp_id;
        }
        assert_eq!(cp4.memory, base_cp.memory);
        assert_eq!(
            cp4.memory_layers.len(),
            2,
            "size-tiered compaction must preserve 256 KiB L0 and compact tiny 48 KiB suffix into 1 layer"
        );
        assert_eq!(
            cp4.memory_layers[0]
                .packed_blob
                .as_ref()
                .expect("L0")
                .digest,
            warmup_digest
        );
        assert_eq!(
            cp4.memory_layers[1]
                .packed_blob
                .as_ref()
                .expect("merged tail")
                .bytes,
            (3 * BLOCK) as u64
        );
        assert!(
            !remote
                .uploaded_keys
                .pin()
                .contains_key(&blob_key(&warmup_digest)),
            "cold warmup L0 must never be rewritten or re-uploaded"
        );

        // Gens 5..=6: two more disjoint 1-block deltas bring suffix to 5*BLOCK = 80 KiB
        // (256 KiB < 4 * 80 KiB = 320 KiB -> geometric ratio crossed, L0 is now absorbed!).
        let mut cp6 = cp4;
        for step in 5..=6_usize {
            let off = (40 + step) * BLOCK;
            let payload = vec![0xC0_u8 + u8::try_from(step).expect("u8"); BLOCK];
            oracle[off..off + BLOCK].copy_from_slice(&payload);
            let diff = directory.path.join(format!("grow-{step}.mem"));
            write_sparse_diff_file(&diff, MEM_BYTES as u64, &[(off as u64, &payload)]);
            let cp_id = format!("cp-{step}");
            cp6 = writer
                .commit_incremental_checkpoint(
                    "sb-tier",
                    &cp_id,
                    "sb-tier",
                    &prev,
                    &rootfs.digest,
                    &writable.path,
                    &snap,
                    &diff,
                )
                .expect("commit grow step");
            prev = cp_id;
        }
        assert_eq!(cp6.memory, base_cp.memory);
        assert_eq!(
            cp6.memory_layers.len(),
            1,
            "once suffix exceeds L0 / 4, geometric tiering absorbs L0 to bound read amp <= 1.33x"
        );

        let reader = LayerStore::with_backend(
            directory.path.join("reader"),
            LayerStoreConfig::default(),
            backend,
        );
        let restored = reader
            .restore_checkpoint_as("owner-tier", "sb-tier", "cp-6")
            .expect("restore tiered final");
        assert_eq!(
            fs::read(&restored.memory_path).expect("read restored tier"),
            oracle
        );
    }

    #[derive(Debug)]
    struct RecordingCloneBackend {
        calls: AtomicU64,
        sync_true_calls: AtomicU64,
        sync_false_calls: AtomicU64,
        mode: DiskCloneMode,
    }

    impl RecordingCloneBackend {
        fn new(mode: DiskCloneMode) -> Self {
            Self {
                calls: AtomicU64::new(0),
                sync_true_calls: AtomicU64::new(0),
                sync_false_calls: AtomicU64::new(0),
                mode,
            }
        }
    }

    impl WritableCloneBackend for RecordingCloneBackend {
        fn clone_writable(
            &self,
            base_source: &Path,
            destination: &Path,
            sync: bool,
        ) -> Result<DiskCloneOutcome, StorageError> {
            self.calls.fetch_add(1, AtomicOrdering::Relaxed);
            if sync {
                self.sync_true_calls.fetch_add(1, AtomicOrdering::Relaxed);
            } else {
                self.sync_false_calls.fetch_add(1, AtomicOrdering::Relaxed);
            }
            let outcome = ReflinkWritableCloneBackend::default().clone_writable(
                base_source,
                destination,
                sync,
            )?;
            Ok(DiskCloneOutcome {
                mode: self.mode,
                bytes: outcome.bytes,
            })
        }
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn reflink_writable_clone_backend_isolation_stats_and_custom_backend() {
        let directory = TestDirectory::new("cow-clone-backend");
        let store = LayerStore::new(directory.path.join("default-store"));
        let mut base_bytes = vec![0x11_u8; 64 * 1024];
        for (i, byte) in base_bytes.iter_mut().enumerate() {
            *byte = u8::try_from((i * 13 + 7) % 251).expect("byte");
        }
        let base = store.put_bytes(&base_bytes).expect("put base rootfs");

        let writable = store
            .create_writable_layer("sb-reflink", &base.digest)
            .expect("create writable layer via default ReflinkWritableCloneBackend");
        assert_eq!(
            fs::read(&writable.path).expect("read cloned writable"),
            base_bytes
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&writable.path)
                .expect("writable metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "writable clone must be 0o600 on unix");
        }
        // Mutating the writable clone must never alter the immutable CAS blob.
        mutate_in_place(&writable.path, &[(0, b"MODIFIED-WRITABLE-HEADER")]);
        assert_cas_blob_intact(&store, &base, &base_bytes);

        let stats = store.disk_clone_stats();
        assert_eq!(stats.reflink_hits + stats.copy_fallbacks, 1);
        assert_eq!(stats.reflink_bytes + stats.copy_bytes, base.bytes);

        // Commit a delta checkpoint and a >50% dirty non-delta checkpoint, then
        // verify custom WritableCloneBackend injection receives sync=false for
        // create_writable_layer, delta restore, and non-delta restore.
        let snapshot_path = directory.path.join("vm.state");
        let memory_path = directory.path.join("vm.mem");
        fs::write(&snapshot_path, b"vmstate").expect("write vmstate");
        fs::write(&memory_path, vec![0x22_u8; 16 * 1024]).expect("write mem");

        let cp_delta = store
            .commit_checkpoint(
                "sb-reflink",
                "cp-delta",
                &base.digest,
                &writable.path,
                &snapshot_path,
                &memory_path,
            )
            .expect("commit delta checkpoint");
        assert!(cp_delta.writable_delta.is_some());

        let dirty_full = directory.path.join("dirty-full.ext4");
        fs::write(&dirty_full, vec![0x99_u8; base_bytes.len()]).expect("write full dirty");
        let cp_full = store
            .commit_checkpoint(
                "sb-reflink",
                "cp-full",
                &base.digest,
                &dirty_full,
                &snapshot_path,
                &memory_path,
            )
            .expect("commit full checkpoint");
        assert!(cp_full.writable_delta.is_none());

        let custom_backend = Arc::new(RecordingCloneBackend::new(DiskCloneMode::Copy));
        let custom_store = LayerStore::new(directory.path.join("default-store"))
            .with_writable_clone_backend(
                Arc::clone(&custom_backend) as Arc<dyn WritableCloneBackend>
            );

        let _ = custom_store
            .create_writable_layer("sb-custom-1", &base.digest)
            .expect("create writable via custom backend");
        let prepared_delta = custom_store
            .prepare_checkpoint_as("sb-custom-delta", "sb-reflink", "cp-delta")
            .expect("prepare delta via custom backend");
        assert_eq!(
            fs::read(&prepared_delta.writable_rootfs).expect("read restored delta rootfs"),
            fs::read(&writable.path).expect("read original delta rootfs")
        );
        let prepared_full = custom_store
            .prepare_checkpoint_as("sb-custom-full", "sb-reflink", "cp-full")
            .expect("prepare full via custom backend");
        assert_eq!(
            fs::read(&prepared_full.writable_rootfs).expect("read restored full rootfs"),
            vec![0x99_u8; base_bytes.len()]
        );

        assert_eq!(custom_backend.calls.load(AtomicOrdering::Relaxed), 3);
        assert_eq!(
            custom_backend
                .sync_false_calls
                .load(AtomicOrdering::Relaxed),
            3,
            "ephemeral runtime writable disks must skip fsync"
        );
        assert_eq!(
            custom_backend.sync_true_calls.load(AtomicOrdering::Relaxed),
            0
        );
        let custom_stats = custom_store.disk_clone_stats();
        assert_eq!(custom_stats.reflink_hits, 0);
        assert_eq!(custom_stats.copy_fallbacks, 3);
        assert_eq!(custom_stats.copy_bytes, base.bytes * 3);

        // Durable public materialize() remains unaffected and produces exact bytes.
        let durable_dest = directory.path.join("durable.ext4");
        custom_store
            .materialize(&base.digest, &durable_dest)
            .expect("durable materialize");
        assert_eq!(fs::read(&durable_dest).expect("read durable"), base_bytes);
        assert_eq!(custom_backend.calls.load(AtomicOrdering::Relaxed), 3);
    }

    #[test]
    fn object_store_range_get_and_compressed_raw_transport_bypass() {
        let directory = TestDirectory::new("range-get-and-raw-bypass");
        let inner = FilesystemObjectStore::new(directory.path.join("objects"));
        assert!(inner.supports_range_get());

        let payload: Vec<u8> = (0_u32..32 * 1024)
            .map(|i| u8::try_from((i * 7 + 3) % 251).expect("byte"))
            .collect();
        let src = directory.path.join("payload.bin");
        fs::write(&src, &payload).expect("write payload");
        inner
            .put("blobs/sha256/aa/raw-test", &src)
            .expect("put raw payload");

        assert_eq!(
            inner
                .get_range("blobs/sha256/aa/raw-test", 0, 0)
                .expect("zero-length range"),
            Vec::<u8>::new()
        );
        assert_eq!(
            inner
                .get_range("blobs/sha256/aa/raw-test", 100, 256)
                .expect("middle range"),
            payload[100..356]
        );
        assert_eq!(
            inner
                .get_range("blobs/sha256/aa/raw-test", (payload.len() - 64) as u64, 64)
                .expect("tail range"),
            payload[payload.len() - 64..]
        );
        assert!(matches!(
            inner.get_range("blobs/sha256/aa/raw-test", payload.len() as u64, 1),
            Err(StorageError::Backend(_))
        ));
        assert!(matches!(
            inner.get_range("blobs/sha256/aa/missing", 0, 16),
            Err(StorageError::ObjectNotFound(_))
        ));

        // CompressedObjectStore bypasses outer zstd on put_raw_if_absent and
        // serves exact byte slices via get_range.
        let compressed = CompressedObjectStore::with_defaults(inner.clone());
        assert!(compressed.supports_range_get());

        let compressible = vec![b'A'; 32 * 1024];
        let comp_src = directory.path.join("compressible.bin");
        fs::write(&comp_src, &compressible).expect("write compressible");

        let inserted = compressed
            .put_raw_if_absent("blobs/sha256/bb/chunked", &comp_src)
            .expect("put_raw_if_absent first");
        assert!(inserted);
        let inserted_again = compressed
            .put_raw_if_absent("blobs/sha256/bb/chunked", &comp_src)
            .expect("put_raw_if_absent second");
        assert!(!inserted_again);
        assert!(
            inner
                .contains("blobs/sha256/bb/chunked")
                .expect("raw exists"),
            "put_raw_if_absent must store under the raw key"
        );
        assert!(
            !inner
                .contains("__mabox_zstd_v1/blobs/sha256/bb/chunked")
                .expect("no zstd key"),
            "put_raw_if_absent must bypass outer monolithic zstd"
        );
        assert_eq!(
            compressed
                .get_range("blobs/sha256/bb/chunked", 4096, 128)
                .expect("range get through CompressedObjectStore"),
            compressible[4096..4224]
        );
        let fetched = directory.path.join("fetched-raw.bin");
        compressed
            .get("blobs/sha256/bb/chunked", &fetched)
            .expect("full get fallback on raw-published key");
        assert_eq!(fs::read(&fetched).expect("read fetched"), compressible);

        // Normal put still compresses under __mabox_zstd_v1/.
        compressed
            .put("blobs/sha256/cc/monolithic", &comp_src)
            .expect("normal compressed put");
        assert!(
            inner
                .contains("__mabox_zstd_v1/blobs/sha256/cc/monolithic")
                .expect("compressed key exists")
        );

        // LayerStore as ArtifactBackend also supports range fetches directly from local CAS.
        let local_store = LayerStore::new(directory.path.join("local-cas"));
        let blob = local_store.put_bytes(&payload).expect("put local cas blob");
        assert!(ArtifactBackend::supports_range_fetch(&local_store));
        assert_eq!(
            ArtifactBackend::fetch_blob_range(&local_store, &blob.digest, 512, 1024)
                .expect("LayerStore fetch_blob_range"),
            payload[512..1536]
        );
        assert!(matches!(
            ArtifactBackend::fetch_blob_range(&local_store, &blob.digest, blob.bytes, 1),
            Err(StorageError::Backend(_))
        ));
    }

    #[derive(Debug)]
    struct RangeCountingObjectStore {
        inner: FilesystemObjectStore,
        full_gets: AtomicU64,
        range_gets: AtomicU64,
        range_bytes: AtomicU64,
    }

    impl RangeCountingObjectStore {
        fn new(root: impl Into<PathBuf>) -> Self {
            Self {
                inner: FilesystemObjectStore::new(root),
                full_gets: AtomicU64::new(0),
                range_gets: AtomicU64::new(0),
                range_bytes: AtomicU64::new(0),
            }
        }

        fn reset_counts(&self) {
            self.full_gets.store(0, AtomicOrdering::Relaxed);
            self.range_gets.store(0, AtomicOrdering::Relaxed);
            self.range_bytes.store(0, AtomicOrdering::Relaxed);
        }
    }

    impl ObjectStore for RangeCountingObjectStore {
        fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
            self.inner.put(key, source)
        }

        fn contains(&self, key: &str) -> Result<bool, StorageError> {
            self.inner.contains(key)
        }

        fn put_if_absent(&self, key: &str, source: &Path) -> Result<bool, StorageError> {
            self.inner.put_if_absent(key, source)
        }

        fn supports_range_get(&self) -> bool {
            true
        }

        fn get_range(&self, key: &str, offset: u64, length: u64) -> Result<Vec<u8>, StorageError> {
            let bytes = self.inner.get_range(key, offset, length)?;
            self.range_gets.fetch_add(1, AtomicOrdering::Relaxed);
            self.range_bytes
                .fetch_add(bytes.len() as u64, AtomicOrdering::Relaxed);
            Ok(bytes)
        }

        fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
            let size = self.inner.get(key, destination)?;
            self.full_gets.fetch_add(1, AtomicOrdering::Relaxed);
            Ok(size)
        }

        fn delete(&self, key: &str) -> Result<(), StorageError> {
            self.inner.delete(key)
        }

        fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
            self.inner.list(prefix)
        }
    }

    #[derive(Debug)]
    struct SharedRangeCountingStore(Arc<RangeCountingObjectStore>);

    impl ObjectStore for SharedRangeCountingStore {
        fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
            self.0.put(key, source)
        }
        fn contains(&self, key: &str) -> Result<bool, StorageError> {
            self.0.contains(key)
        }
        fn put_if_absent(&self, key: &str, source: &Path) -> Result<bool, StorageError> {
            self.0.put_if_absent(key, source)
        }
        fn supports_range_get(&self) -> bool {
            self.0.supports_range_get()
        }
        fn get_range(&self, key: &str, offset: u64, length: u64) -> Result<Vec<u8>, StorageError> {
            self.0.get_range(key, offset, length)
        }
        fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
            self.0.get(key, destination)
        }
        fn delete(&self, key: &str) -> Result<(), StorageError> {
            self.0.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
            self.0.list(prefix)
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn chunked_lazy_uffd_end_to_end_range_fetch_cache_concurrency_and_fail_closed() {
        const CHUNK: usize = DEFAULT_MEMORY_CHUNK_BYTES as usize;
        const CHUNK_COUNT: usize = 16;
        const MEM_BYTES: usize = CHUNK * CHUNK_COUNT;
        const PAGE: usize = 4096;

        let directory = TestDirectory::new("chunked-lazy-uffd-e2e");
        let remote_root = directory.path.join("remote-objects");
        let counting_inner = Arc::new(RangeCountingObjectStore::new(&remote_root));

        // Wrap inside CompressedObjectStore to verify raw_transport bypasses
        // outer monolithic zstd while keeping other blobs compressed.
        let compressed = CompressedObjectStore::with_defaults(SharedRangeCountingStore(
            Arc::clone(&counting_inner),
        ));
        let backend: Arc<dyn ArtifactBackend> =
            Arc::new(ObjectArtifactBackend::new(compressed).with_positive_existence_cache());
        assert!(backend.supports_range_fetch());

        let node_a = LayerStore::with_backend(
            directory.path.join("node-a"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true);

        let base = node_a
            .put_bytes(&vec![0x55_u8; 32 * 1024])
            .expect("put base");
        let writable = node_a
            .create_writable_layer("sb-lazy", &base.digest)
            .expect("create writable");
        let snapshot_path = directory.path.join("vm.state");
        fs::write(&snapshot_path, b"firecracker-vmstate-v1").expect("write vmstate");

        // Build 4 MiB guest memory with compressible chunks, 6 all-zero chunks,
        // and 2 incompressible pseudorandom chunks.
        let mut memory_oracle = vec![0_u8; MEM_BYTES];
        let mut rng = Xorshift64::new(0xC0DE_5EED_CAFE_0001);
        for chunk_idx in 0..CHUNK_COUNT {
            let start = chunk_idx * CHUNK;
            match chunk_idx {
                3..=8 => {
                    // Leave all zero.
                }
                9 | 10 => {
                    // Incompressible pseudorandom data.
                    rng.fill_bytes(&mut memory_oracle[start..start + CHUNK]);
                }
                _ => {
                    // Highly compressible patterned data unique per chunk.
                    let tag = u8::try_from(chunk_idx + 1).expect("tag");
                    for page in 0..(CHUNK / PAGE) {
                        let p_start = start + page * PAGE;
                        memory_oracle[p_start..p_start + PAGE].fill(tag);
                        memory_oracle[p_start] = u8::try_from(page % 251).expect("page");
                        memory_oracle[p_start + 1] = tag;
                    }
                }
            }
        }
        let memory_path = directory.path.join("base.mem");
        fs::write(&memory_path, &memory_oracle).expect("write base memory");

        let manifest = node_a
            .commit_checkpoint(
                "sb-lazy",
                "cp-0",
                &base.digest,
                &writable.path,
                &snapshot_path,
                &memory_path,
            )
            .expect("commit chunked lazy checkpoint");

        let chunk_index = manifest
            .memory_chunk_index
            .as_ref()
            .expect("memory_chunk_index should be populated");
        assert_eq!(chunk_index.chunk_bytes, DEFAULT_MEMORY_CHUNK_BYTES);
        assert_eq!(chunk_index.chunks.len(), CHUNK_COUNT);
        for chunk in &chunk_index.chunks[3..=8] {
            assert_eq!(chunk.blob_len, 0);
            assert!(chunk.raw_sha256.is_none());
            assert!(!chunk.compressed);
        }
        assert!(chunk_index.chunks[0].compressed);
        assert!(chunk_index.chunks[0].blob_len < DEFAULT_MEMORY_CHUNK_BYTES);
        assert!(!chunk_index.chunks[9].compressed);
        assert_eq!(chunk_index.chunks[9].blob_len, DEFAULT_MEMORY_CHUNK_BYTES);

        // Remote must contain chunked_blob (raw) and NOT monolithic manifest.memory!
        let remote_blobs: BTreeSet<Digest> = backend
            .list_blobs()
            .expect("list remote blobs")
            .into_iter()
            .map(|b| b.digest)
            .collect();
        assert!(remote_blobs.contains(&chunk_index.chunked_blob.digest));
        assert!(
            !remote_blobs.contains(&manifest.memory.digest),
            "monolithic base memory must not be uploaded when memory_chunk_index is published"
        );

        // Cold Node B restores lazily via prepare_checkpoint_for_lazy_uffd.
        let node_b = LayerStore::with_backend(
            directory.path.join("node-b"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_remote_prefetch_chunks(1);

        counting_inner.reset_counts();
        let prepared = node_b
            .prepare_checkpoint_for_lazy_uffd("sb-cold-b", "sb-lazy", "cp-0")
            .expect("prepare checkpoint for lazy UFFD on cold node");
        assert!(
            !node_b.object_path(&manifest.memory.digest).is_file(),
            "cold node must not download monolithic memory up front"
        );
        assert!(
            !node_b
                .object_path(&chunk_index.chunked_blob.digest)
                .is_file(),
            "cold node must not download full chunked_blob up front"
        );
        assert_eq!(counting_inner.range_gets.load(AtomicOrdering::Relaxed), 0);

        let view = node_b
            .open_memory_snapshot_view(&prepared.manifest)
            .expect("open lazy remote MemorySnapshotView");
        assert!(view.is_lazy_remote());
        assert_eq!(view.logical_bytes(), MEM_BYTES as u64);

        // 1) Zero chunks perform 0 remote fetches and return MemoryReadKind::Zero.
        let mut page_buf = vec![0xFF_u8; PAGE];
        for zero_chunk in [3_usize, 5, 8] {
            let offset = (zero_chunk * CHUNK + PAGE) as u64;
            let kind = view
                .read_at(offset, &mut page_buf)
                .expect("read zero chunk");
            assert_eq!(kind, MemoryReadKind::Zero);
            assert!(page_buf.iter().all(|&b| b == 0));
        }
        let stats_after_zeros = view.lazy_stats();
        assert_eq!(stats_after_zeros.remote_range_fetches, 0);
        assert_eq!(stats_after_zeros.remote_bytes_fetched, 0);
        assert_eq!(stats_after_zeros.zero_chunk_hits, 3);
        assert_eq!(counting_inner.range_gets.load(AtomicOrdering::Relaxed), 0);

        // 2) Touch chunk 0 (coalesces chunk 0 + prefetch chunk 1 in ONE Range-GET),
        // then touch chunk 1 and re-read chunk 0 -> both hit local sparse cache!
        let mut buf_c0 = vec![0_u8; PAGE];
        let kind0 = view.read_at(0, &mut buf_c0).expect("read chunk 0");
        assert_eq!(kind0, MemoryReadKind::Data);
        assert_eq!(buf_c0, memory_oracle[0..PAGE]);

        let mut buf_c1 = vec![0_u8; PAGE];
        let kind1 = view
            .read_at((CHUNK + PAGE) as u64, &mut buf_c1)
            .expect("read prefetched chunk 1");
        assert_eq!(kind1, MemoryReadKind::Data);
        assert_eq!(buf_c1, memory_oracle[CHUNK + PAGE..CHUNK + 2 * PAGE]);

        let mut buf_c0_again = vec![0_u8; PAGE];
        let _ = view
            .read_at(2 * PAGE as u64, &mut buf_c0_again)
            .expect("re-read cached chunk 0");
        assert_eq!(buf_c0_again, memory_oracle[2 * PAGE..3 * PAGE]);

        let stats_two_chunks = view.lazy_stats();
        assert_eq!(stats_two_chunks.remote_range_fetches, 1);
        assert_eq!(stats_two_chunks.prefetch_chunks_loaded, 1);
        assert_eq!(stats_two_chunks.cache_hits, 2);
        assert!(
            stats_two_chunks.remote_bytes_fetched * 5 < chunk_index.chunked_blob.bytes,
            "touching 2 chunks fetched {} bytes out of {} (>= 20%)",
            stats_two_chunks.remote_bytes_fetched,
            chunk_index.chunked_blob.bytes
        );

        // 3) Concurrent lock-free reads from 8 threads on unfetched incompressible chunk 9
        // coalesce into a single remote Range-GET.
        let fetches_before_race = view.lazy_stats().remote_range_fetches;
        let view_for_threads = view.clone();
        let oracle_ref = &memory_oracle;
        std::thread::scope(|scope| {
            for t in 0..8_usize {
                let v = view_for_threads.clone();
                scope.spawn(move || {
                    let mut out = vec![0_u8; PAGE];
                    let off = 9 * CHUNK + t * PAGE;
                    let kind = v
                        .read_at(off as u64, &mut out)
                        .expect("concurrent read chunk 9");
                    assert_eq!(kind, MemoryReadKind::Data);
                    assert_eq!(out, oracle_ref[off..off + PAGE]);
                });
            }
        });
        assert_eq!(
            view.lazy_stats().remote_range_fetches,
            fetches_before_race + 1,
            "8 concurrent threads reading the same chunk must issue exactly 1 remote Range-GET"
        );

        // 4) Incremental layer on top of chunked lazy base memory overlays cleanly on a cold node.
        let diff_path = directory.path.join("inc.diff");
        let dirty_overlay_zero = vec![0xAB_u8; PAGE];
        let dirty_overlay_c0 = vec![0xCD_u8; PAGE];
        write_sparse_diff_file(
            &diff_path,
            MEM_BYTES as u64,
            &[
                ((5 * CHUNK) as u64, &dirty_overlay_zero),
                (0, &dirty_overlay_c0),
            ],
        );
        let inc_manifest = node_a
            .commit_incremental_checkpoint(
                "sb-lazy",
                "cp-1",
                "sb-lazy",
                "cp-0",
                &base.digest,
                &writable.path,
                &snapshot_path,
                &diff_path,
            )
            .expect("commit incremental on top of chunked lazy base");
        assert_eq!(inc_manifest.memory_chunk_index, manifest.memory_chunk_index);

        let node_c = LayerStore::with_backend(
            directory.path.join("node-c"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let prepared_inc = node_c
            .prepare_checkpoint_for_lazy_uffd("sb-cold-c", "sb-lazy", "cp-1")
            .expect("prepare incremental lazy checkpoint");
        let view_inc = node_c
            .open_memory_snapshot_view(&prepared_inc.manifest)
            .expect("open lazy view with incremental layer");
        assert!(view_inc.is_lazy_remote());
        let mut out = vec![0_u8; PAGE];
        assert_eq!(
            view_inc
                .read_at((5 * CHUNK) as u64, &mut out)
                .expect("read dirty in zero chunk"),
            MemoryReadKind::Data
        );
        assert_eq!(out, dirty_overlay_zero);
        assert_eq!(
            view_inc.lazy_stats().remote_range_fetches,
            0,
            "layer extent read must not trigger base remote fetch"
        );
        assert_eq!(
            view_inc
                .read_at((5 * CHUNK + PAGE) as u64, &mut out)
                .expect("read untouched zero page"),
            MemoryReadKind::Zero
        );
        assert_eq!(view_inc.lazy_stats().remote_range_fetches, 0);

        // 5) Remote GC retains chunked_blob while manifests exist.
        let gc_live = node_a.gc_remote().expect("gc_remote while live");
        assert_eq!(gc_live.deleted_blobs, 0);

        // 6) Fail-closed SHA-256 verification: corrupt 1 byte inside remote chunked_blob
        // for BOTH a compressed chunk (chunk 12) and an uncompressed chunk (chunk 9).
        let remote_chunked_path = remote_root.join(blob_key(&chunk_index.chunked_blob.digest));
        let mut raw_chunked = fs::read(&remote_chunked_path).expect("read remote chunked blob");
        let c12_offset = usize::try_from(chunk_index.chunks[12].blob_offset).expect("offset");
        raw_chunked[c12_offset + 16] ^= 0x01;
        let c9_offset = usize::try_from(chunk_index.chunks[9].blob_offset).expect("offset");
        raw_chunked[c9_offset + 32] ^= 0x80;
        fs::write(&remote_chunked_path, &raw_chunked).expect("write corrupted remote chunked blob");

        let corrupt_view = node_b
            .open_memory_snapshot_view(&prepared.manifest)
            .expect("open shared lazy view on node_b over corrupted remote blob");
        assert!(corrupt_view.is_lazy_remote());

        // Chunk 9 was already verified & cached locally on node_b by Step 3, so
        // node-level sharing serves it locally with 0 additional remote Range-GETs.
        let fetches_before_cached_c9 = corrupt_view.lazy_stats().remote_range_fetches;
        let mut cached_c9 = vec![0_u8; PAGE];
        assert_eq!(
            corrupt_view
                .read_at((9 * CHUNK) as u64, &mut cached_c9)
                .expect("already-verified chunk 9 served from shared node cache"),
            MemoryReadKind::Data
        );
        assert_eq!(cached_c9, memory_oracle[9 * CHUNK..9 * CHUNK + PAGE]);
        assert_eq!(
            corrupt_view.lazy_stats().remote_range_fetches,
            fetches_before_cached_c9
        );

        // Unfetched compressed chunk 12 MUST fetch from remote and fail closed with CorruptBlob.
        let mut corrupt_buf = vec![0_u8; PAGE];
        let err_compressed = corrupt_view.read_at((12 * CHUNK) as u64, &mut corrupt_buf);
        assert!(
            matches!(err_compressed, Err(StorageError::CorruptBlob { .. })),
            "corrupted compressed chunk must fail closed with CorruptBlob, got {err_compressed:?}"
        );
        // Repeat read must also fail closed (never cached, never deadlocked in IN_FLIGHT).
        let err_compressed_again = corrupt_view.read_at((12 * CHUNK) as u64, &mut corrupt_buf);
        assert!(matches!(
            err_compressed_again,
            Err(StorageError::CorruptBlob { .. })
        ));

        // Fresh cold node_d (or invalidated cache) fails closed on BOTH compressed chunk 12
        // and uncompressed chunk 9.
        let node_d = LayerStore::with_backend(
            directory.path.join("node-d"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let prepared_d = node_d
            .prepare_checkpoint_for_lazy_uffd("sb-cold-d", "sb-lazy", "cp-0")
            .expect("prepare checkpoint on cold node_d");
        let cold_corrupt_view = node_d
            .open_memory_snapshot_view(&prepared_d.manifest)
            .expect("open cold lazy view over corrupted remote blob");
        let err_raw = cold_corrupt_view.read_at((9 * CHUNK) as u64, &mut corrupt_buf);
        assert!(
            matches!(err_raw, Err(StorageError::CorruptBlob { .. })),
            "corrupted uncompressed chunk must fail closed with CorruptBlob, got {err_raw:?}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn shared_lazy_memory_cache_coalesces_across_sandboxes_survives_drop_and_gcs_cleanly() {
        const PAGE: usize = 4096;
        const CHUNK: usize = DEFAULT_MEMORY_CHUNK_BYTES as usize;
        const CHUNK_COUNT: usize = 6;
        const MEM_BYTES: usize = CHUNK * CHUNK_COUNT;

        let directory = TestDirectory::new("shared-lazy-cache");
        let remote_root = directory.path.join("remote");
        let counting_inner = Arc::new(RangeCountingObjectStore::new(&remote_root));
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            SharedRangeCountingStore(Arc::clone(&counting_inner)),
        ));

        let node_a = LayerStore::with_backend(
            directory.path.join("node-a"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true);

        let rootfs_src = directory.path.join("base.ext4");
        fs::write(&rootfs_src, vec![0x42_u8; 32 * 1024]).expect("write rootfs");
        let base = node_a.put_file(&rootfs_src).expect("import base");
        let writable = node_a
            .create_writable_layer("sb-golden", &base.digest)
            .expect("writable");
        let snapshot_path = directory.path.join("vm.state");
        fs::write(&snapshot_path, b"golden-vm-state").expect("vm state");

        let mut memory_oracle = vec![0_u8; MEM_BYTES];
        for chunk_idx in 0..CHUNK_COUNT {
            let start = chunk_idx * CHUNK;
            memory_oracle[start..start + CHUNK].fill(u8::try_from(chunk_idx + 0x11).expect("tag"));
        }
        let memory_path = directory.path.join("golden.mem");
        fs::write(&memory_path, &memory_oracle).expect("write golden mem");

        let manifest = node_a
            .commit_checkpoint(
                "sb-golden",
                "v1",
                &base.digest,
                &writable.path,
                &snapshot_path,
                &memory_path,
            )
            .expect("commit golden checkpoint");
        let chunked_digest = manifest
            .memory_chunk_index
            .as_ref()
            .expect("chunk index")
            .chunked_blob
            .digest
            .clone();

        let node_b = LayerStore::with_backend(
            directory.path.join("node-b"),
            LayerStoreConfig {
                gc_grace: Duration::from_secs(0),
                ..LayerStoreConfig::default()
            },
            Arc::clone(&backend),
        )
        .with_remote_prefetch_chunks(0);
        counting_inner.reset_counts();

        // 1) 12 concurrent sandboxes restoring the same Golden Snapshot on node_b coalesce into
        // ONE shared LazyChunkedMemory and issue exactly 1 remote Range-GET for chunk 2!
        let prepared_list: Vec<_> = (0..12_usize)
            .map(|i| {
                node_b
                    .prepare_checkpoint_for_lazy_uffd(&format!("sb-clone-{i}"), "sb-golden", "v1")
                    .expect("prepare clone")
            })
            .collect();
        std::thread::scope(|scope| {
            for prepared in &prepared_list {
                let store = &node_b;
                let expected = &memory_oracle[2 * CHUNK..2 * CHUNK + PAGE];
                scope.spawn(move || {
                    let view = store
                        .open_memory_snapshot_view(&prepared.manifest)
                        .expect("open shared view");
                    let mut buf = vec![0_u8; PAGE];
                    let kind = view.read_at((2 * CHUNK) as u64, &mut buf).expect("read");
                    assert_eq!(kind, MemoryReadKind::Data);
                    assert_eq!(buf, expected);
                });
            }
        });
        assert_eq!(
            counting_inner.range_gets.load(AtomicOrdering::Relaxed),
            1,
            "12 concurrent sandboxes must share one node-level chunk cache and issue only 1 Range-GET"
        );
        assert_eq!(node_b.lazy_memory_cache_len(), 1);

        // 2) All 12 views have been dropped above; a 13th sandbox STILL hits the warm local cache
        // with ZERO remote Range-GETs!
        let prepared_13 = node_b
            .prepare_checkpoint_for_lazy_uffd("sb-clone-13", "sb-golden", "v1")
            .expect("prepare clone 13");
        let view_13 = node_b
            .open_memory_snapshot_view(&prepared_13.manifest)
            .expect("open view 13");
        let mut buf_13 = vec![0_u8; PAGE];
        assert_eq!(
            view_13
                .read_at((2 * CHUNK) as u64, &mut buf_13)
                .expect("warm hit"),
            MemoryReadKind::Data
        );
        assert_eq!(buf_13, memory_oracle[2 * CHUNK..2 * CHUNK + PAGE]);
        assert_eq!(
            counting_inner.range_gets.load(AtomicOrdering::Relaxed),
            1,
            "cache must survive individual sandbox drops"
        );
        drop(view_13);

        // 3) GC retains the cached entry while manifests/pins reference chunked_digest,
        // then evicts it once all references are removed.
        let future = SystemTime::now() + Duration::from_secs(60);
        let _ = node_b.gc(future).expect("gc while referenced");
        assert_eq!(node_b.lazy_memory_cache_len(), 1);

        for i in 0..12_usize {
            let _ = node_b.unpin_owner(&format!("sb-clone-{i}"));
        }
        let _ = node_b.unpin_owner("sb-clone-13");
        let _ = fs::remove_file(node_b.manifest_path("sb-golden", "v1"));
        let _ = node_b.gc(future).expect("gc after unreferenced");
        assert_eq!(
            node_b.lazy_memory_cache_len(),
            0,
            "unreferenced lazy cache entry must be evicted by GC"
        );
        assert!(
            !node_b.has_local_blob(&chunked_digest),
            "chunked_blob was never downloaded monolithically"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn chunked_lazy_memory_non_uffd_fallback_reconstructs_and_fails_closed() {
        const CHUNK: usize = 64 * 1024;
        const MEM_BYTES: usize = CHUNK * 8 + 4096; // Non-chunk-aligned tail tests partial last chunk!
        const PAGE: usize = 4096;

        let directory = TestDirectory::new("chunked-lazy-fallback");
        let remote_root = directory.path.join("remote");
        let remote_store =
            CompressedObjectStore::with_defaults(FilesystemObjectStore::new(&remote_root));
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(remote_store));

        let writer = LayerStore::with_backend(
            directory.path.join("writer"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true)
        .with_memory_chunk_bytes(u32::try_from(CHUNK).expect("chunk u32"));

        let base = writer
            .put_bytes(&vec![0x33_u8; 16 * 1024])
            .expect("put base");
        let writable = writer
            .create_writable_layer("sb-fb", &base.digest)
            .expect("create writable");
        let snapshot_path = directory.path.join("vm.state");
        fs::write(&snapshot_path, b"vmstate-fallback").expect("write vmstate");

        let mut base_oracle = vec![0_u8; MEM_BYTES];
        let mut rng = Xorshift64::new(0x1234_5678_9ABC_DEF0);
        base_oracle[0..CHUNK].fill(0x42);
        // Chunks 1..3 remain all-zero.
        rng.fill_bytes(&mut base_oracle[3 * CHUNK..4 * CHUNK]);
        for (i, b) in base_oracle[5 * CHUNK..6 * CHUNK].iter_mut().enumerate() {
            *b = u8::try_from(i % 199).expect("byte");
        }
        // Populate partial final tail chunk (4096 bytes).
        base_oracle[8 * CHUNK..MEM_BYTES].fill(0xEE);

        let memory_path = directory.path.join("full.mem");
        fs::write(&memory_path, &base_oracle).expect("write base memory");

        let cp_full = writer
            .commit_checkpoint(
                "sb-fb",
                "cp-full",
                &base.digest,
                &writable.path,
                &snapshot_path,
                &memory_path,
            )
            .expect("commit chunked full checkpoint");
        let chunk_index = cp_full
            .memory_chunk_index
            .as_ref()
            .expect("chunk index present");
        assert_eq!(chunk_index.chunks.len(), 9);
        assert_eq!(chunk_index.chunks[8].raw_len, 4096);

        // Confirm monolithic manifest.memory is absent from remote.
        let remote_digests: BTreeSet<Digest> = backend
            .list_blobs()
            .expect("list blobs")
            .into_iter()
            .map(|b| b.digest)
            .collect();
        assert!(remote_digests.contains(&chunk_index.chunked_blob.digest));
        assert!(!remote_digests.contains(&cp_full.memory.digest));

        // Commit an incremental layer on top.
        let diff_path = directory.path.join("inc.diff");
        let mut inc_oracle = base_oracle.clone();
        let dirty_slice = vec![0x77_u8; PAGE];
        inc_oracle[CHUNK..CHUNK + PAGE].copy_from_slice(&dirty_slice);
        write_sparse_diff_file(
            &diff_path,
            MEM_BYTES as u64,
            &[(CHUNK as u64, &dirty_slice)],
        );
        let cp_inc = writer
            .commit_incremental_checkpoint(
                "sb-fb",
                "cp-inc",
                "sb-fb",
                "cp-full",
                &base.digest,
                &writable.path,
                &snapshot_path,
                &diff_path,
            )
            .expect("commit incremental checkpoint");
        assert_eq!(cp_inc.memory_chunk_index, cp_full.memory_chunk_index);

        // Fallback 1: Cold node prepare_checkpoint_as -> finish_prepared_checkpoint.
        let cold_1 = LayerStore::with_backend(
            directory.path.join("cold-1"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let prep_1 = cold_1
            .prepare_checkpoint_as("owner-1", "sb-fb", "cp-full")
            .expect("prepare_checkpoint_as reconstructs from chunked_blob");
        let restored_1 = cold_1
            .finish_prepared_checkpoint(prep_1)
            .expect("finish_prepared_checkpoint");
        assert_eq!(
            fs::read(&restored_1.memory_path).expect("read restored 1"),
            base_oracle
        );

        // Fallback 2: Cold node prepare_checkpoint_for_lazy_uffd -> finish_prepared_checkpoint.
        let cold_2 = LayerStore::with_backend(
            directory.path.join("cold-2"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let prep_2 = cold_2
            .prepare_checkpoint_for_lazy_uffd("owner-2", "sb-fb", "cp-full")
            .expect("prepare lazy UFFD");
        let restored_2 = cold_2
            .finish_prepared_checkpoint(prep_2)
            .expect("finish_prepared_checkpoint fallback after lazy prepare");
        assert_eq!(
            fs::read(&restored_2.memory_path).expect("read restored 2"),
            base_oracle
        );

        // Fallback 3: Cold node prepare_checkpoint_for_lazy_uffd -> resolve_prepared_full_memory_readonly.
        let cold_3 = LayerStore::with_backend(
            directory.path.join("cold-3"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let prep_3 = cold_3
            .prepare_checkpoint_for_lazy_uffd("owner-3", "sb-fb", "cp-full")
            .expect("prepare lazy UFFD for ro");
        let restored_3 = cold_3
            .resolve_prepared_full_memory_readonly(prep_3)
            .expect("resolve_prepared_full_memory_readonly fallback");
        assert_eq!(
            fs::read(&restored_3.memory_path).expect("read restored 3"),
            base_oracle
        );

        // Fallback 4: Cold node prepare_checkpoint_for_lazy_uffd -> finish_prepared_checkpoint_ephemeral_to on incremental checkpoint.
        let cold_4 = LayerStore::with_backend(
            directory.path.join("cold-4"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let prep_4 = cold_4
            .prepare_checkpoint_for_lazy_uffd("owner-4", "sb-fb", "cp-inc")
            .expect("prepare lazy UFFD for inc");
        let ephem_mem = directory.path.join("ephem-inc.mem");
        let restored_4 = cold_4
            .finish_prepared_checkpoint_ephemeral_to(prep_4, &ephem_mem)
            .expect("ephemeral fallback on incremental chunked checkpoint");
        assert_eq!(
            fs::read(&restored_4.memory_path).expect("read restored 4"),
            inc_oracle
        );

        // Compaction on cold node with chunked_lazy_memory enabled produces a fresh chunked_blob.
        let cold_compact = LayerStore::with_backend(
            directory.path.join("cold-compact"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true)
        .with_memory_chunk_bytes(u32::try_from(CHUNK).expect("chunk u32"));
        let compacted = cold_compact
            .compact_checkpoint("sb-fb", "cp-inc")
            .expect("compact chunked checkpoint on cold node");
        assert_eq!(compacted.memory_layers.len(), 0);
        assert!(compacted.memory_chunk_index.is_some());
        assert_ne!(
            compacted
                .memory_chunk_index
                .as_ref()
                .expect("idx")
                .chunked_blob
                .digest,
            chunk_index.chunked_blob.digest
        );
        let cold_verify = LayerStore::with_backend(
            directory.path.join("cold-verify"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let prep_comp = cold_verify
            .prepare_checkpoint_for_lazy_uffd("owner-comp", "sb-fb", "cp-inc")
            .expect("prepare compacted lazy checkpoint");
        let view_comp = cold_verify
            .open_memory_snapshot_view(&prep_comp.manifest)
            .expect("open compacted lazy view");
        assert!(view_comp.is_lazy_remote());
        let mut full_comp_buf = vec![0_u8; MEM_BYTES];
        let _ = view_comp
            .read_at(0, &mut full_comp_buf)
            .expect("read entire compacted lazy view");
        assert_eq!(full_comp_buf, inc_oracle);

        // Corrupt remote chunked_blob for cp-full and confirm fallback fails closed and unpins.
        let remote_chunked_path = remote_root.join(blob_key(&chunk_index.chunked_blob.digest));
        let mut corrupted = fs::read(&remote_chunked_path).expect("read remote chunked blob");
        corrupted[0] ^= 0xFF;
        fs::write(&remote_chunked_path, &corrupted).expect("write corrupted chunked blob");

        let cold_corrupt = LayerStore::with_backend(
            directory.path.join("cold-corrupt"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let prep_corrupt = cold_corrupt
            .prepare_checkpoint_for_lazy_uffd("owner-corrupt", "sb-fb", "cp-full")
            .expect("lazy prepare succeeds before base memory is touched");
        let err = cold_corrupt.finish_prepared_checkpoint(prep_corrupt);
        assert!(
            matches!(err, Err(StorageError::CorruptBlob { .. })),
            "corrupted chunked_blob fallback must fail closed with CorruptBlob, got {err:?}"
        );
        assert!(
            !cold_corrupt.pin_path("owner-corrupt").is_file(),
            "failed fallback must release preparation pin"
        );

        // Removing manifests allows remote GC to reclaim chunked blobs.
        writer
            .remove_checkpoint("sb-fb", "cp-full")
            .expect("remove cp-full");
        writer
            .remove_checkpoint("sb-fb", "cp-inc")
            .expect("remove cp-inc");
        writer.unpin_owner("sb-fb").expect("unpin sb-fb");
        let gc = writer.gc_remote().expect("gc remote after removal");
        assert!(gc.deleted_blobs > 0);
        let remaining_remote: BTreeSet<Digest> = backend
            .list_blobs()
            .expect("list remaining blobs")
            .into_iter()
            .map(|b| b.digest)
            .collect();
        assert!(!remaining_remote.contains(&chunk_index.chunked_blob.digest));
    }

    #[test]
    fn memory_chunk_index_validation_rejects_malformed_entries() {
        let blob = BlobRef {
            digest: Digest::from_bytes(b"chunked"),
            bytes: 100,
        };
        let valid_sha = Some(Digest::from_bytes(b"chunk-data"));
        let mk_index = |chunk_bytes: u32, chunks: Vec<SeekableMemoryChunk>| MemoryChunkIndex {
            chunked_blob: blob.clone(),
            chunk_bytes,
            chunks,
            working_set: None,
        };
        let mk_chunk = |blob_offset: u64,
                        blob_len: u32,
                        raw_len: u32,
                        compressed: bool,
                        raw_sha256: Option<Digest>| SeekableMemoryChunk {
            blob_offset,
            blob_len,
            raw_len,
            compressed,
            raw_sha256,
        };

        // Zero chunk_bytes rejected.
        assert!(validate_memory_chunk_index(&mk_index(0, Vec::new()), 0).is_err());

        // Non-final chunk shorter than chunk_bytes rejected.
        assert!(
            validate_memory_chunk_index(
                &mk_index(
                    4096,
                    vec![
                        mk_chunk(0, 0, 2048, false, None),
                        mk_chunk(0, 0, 4096, false, None),
                    ]
                ),
                6144
            )
            .is_err()
        );

        // Zero chunk marked compressed or carrying raw_sha256 rejected.
        assert!(
            validate_memory_chunk_index(
                &mk_index(4096, vec![mk_chunk(0, 0, 4096, true, None)]),
                4096
            )
            .is_err()
        );
        assert!(
            validate_memory_chunk_index(
                &mk_index(4096, vec![mk_chunk(0, 0, 4096, false, valid_sha.clone())]),
                4096
            )
            .is_err()
        );

        // Non-zero chunk missing raw_sha256 rejected.
        assert!(
            validate_memory_chunk_index(
                &mk_index(4096, vec![mk_chunk(0, 50, 4096, true, None)]),
                4096
            )
            .is_err()
        );

        // Out-of-bounds blob slice rejected.
        assert!(
            validate_memory_chunk_index(
                &mk_index(4096, vec![mk_chunk(80, 21, 4096, true, valid_sha.clone())]),
                4096
            )
            .is_err()
        );

        // Total raw length mismatch rejected.
        assert!(
            validate_memory_chunk_index(
                &mk_index(4096, vec![mk_chunk(0, 50, 4096, true, valid_sha)]),
                8192
            )
            .is_err()
        );
    }

    #[test]
    fn local_fs_layer_store_and_cow_clone_round_trip() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root = std::env::temp_dir().join(format!(
            "mabox-local-fs-fast-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create root");
        let store = LayerStore::open_local_fs(root.join("store"));
        let source = root.join("rootfs.img");
        let payload = vec![0x5Au8; 64 * 1024];
        fs::write(&source, &payload).expect("write rootfs");

        let cloned = root.join("cloned.img");
        let outcome = clone_file_cow(&source, &cloned).expect("cow clone");
        assert_eq!(outcome.bytes, payload.len() as u64);
        assert_eq!(fs::read(&cloned).expect("read clone"), payload);

        let blob = store.put_file(&source).expect("put base layer");
        let writable = store
            .create_writable_layer("sb-local-1", &blob.digest)
            .expect("create writable layer");
        assert_eq!(fs::read(&writable.path).expect("read writable"), payload);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn prepared_snapshot_path_survives_large_memory_view_exceeding_hot_cache() {
        let dir = TestDirectory::new("snapshot-path-survives-hot-eviction");
        let store = LayerStore::with_config(
            &dir.path,
            LayerStoreConfig {
                hot_cache_capacity_bytes: 4 * 1024,
                warm_cache_capacity_bytes: 256 * 1024,
                gc_grace: Duration::from_secs(1),
            },
        );
        let base = store.put_bytes(b"base-rootfs-bytes").expect("put base");
        let writable = store
            .create_writable_layer("sb-big", &base.digest)
            .expect("writable");
        let snap = dir.path.join("vm.snap");
        let mem = dir.path.join("vm.mem");
        fs::write(&snap, b"firecracker-vmstate-header").expect("write snap");
        // Base memory (64 KiB) exceeds the 4 KiB hot-cache limit.
        fs::write(&mem, vec![0xAB_u8; 64 * 1024]).expect("write mem");

        store
            .commit_checkpoint("sb-big", "cp-1", &base.digest, &writable.path, &snap, &mem)
            .expect("commit");

        let prepared = store
            .prepare_checkpoint_as("sb-clone", "sb-big", "cp-1")
            .expect("prepare");
        assert!(
            prepared.snapshot_path.is_file(),
            "snapshot_path must exist right after prepare"
        );
        // Opening a UFFD snapshot view over a base memory blob larger than hot_capacity
        // must never evict or invalidate `prepared.snapshot_path`.
        let view = store
            .open_memory_snapshot_view(&prepared.manifest)
            .expect("open view");
        let mut page = vec![0_u8; 4096];
        let kind = view.read_at(0, &mut page).expect("read page");
        assert_eq!(kind, MemoryReadKind::Data);
        assert!(page.iter().all(|&b| b == 0xAB));
        assert!(
            prepared.snapshot_path.is_file(),
            "snapshot_path must remain readable on immutable CAS after opening large memory view"
        );
        store.unpin_owner("sb-clone").expect("unpin");
    }

    #[test]
    fn local_gc_does_not_delete_remote_blobs_and_clone_shares_lazy_cache() {
        let dir = TestDirectory::new("local-gc-remote-safe");
        let local_root = dir.path.join("local");
        let remote_root = dir.path.join("remote");
        let remote_reader = FilesystemObjectStore::new(&remote_root);
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(&remote_root),
        ));
        let store = LayerStore::with_backend(
            &local_root,
            LayerStoreConfig {
                hot_cache_capacity_bytes: 16 * 1024 * 1024,
                warm_cache_capacity_bytes: 64 * 1024 * 1024,
                gc_grace: Duration::from_secs(0),
            },
            Arc::clone(&backend),
        );

        // Publish a blob into remote store with no local manifest.
        let foreign_blob = store.put_bytes(b"other-node-checkpoint-data").expect("put");
        // Verify blob exists in remote store.
        let remote_keys_before = remote_reader.list("blobs/").expect("list remote before");
        assert!(
            !remote_keys_before.is_empty(),
            "blob must be published to remote store"
        );

        // Local `gc()` must NEVER delete remote objects (remote GC requires explicit `gc_remote()`).
        let _report = store
            .gc(SystemTime::now() + Duration::from_secs(60))
            .expect("local gc");
        let remote_keys_after = remote_reader.list("blobs/").expect("list remote after");
        assert_eq!(
            remote_keys_after, remote_keys_before,
            "local worker gc() must never sweep shared multi-node remote blobs"
        );

        // Cloning `LayerStore` (used across 64 worker shards) shares `verified_cache`,
        // `lazy_memory_cache`, and the remote `ArtifactBackend`.
        let cloned = store.clone();
        assert!(Arc::ptr_eq(&store.verified_cache, &cloned.verified_cache));
        assert!(Arc::ptr_eq(
            &store.lazy_memory_cache,
            &cloned.lazy_memory_cache
        ));
        assert!(Arc::ptr_eq(
            store.remote.as_ref().expect("remote"),
            cloned.remote.as_ref().expect("remote"),
        ));
        let _ = foreign_blob;
    }

    #[test]
    fn scan_cached_affinity_keys_reports_ready_checkpoints_and_cas_blobs() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root = std::env::temp_dir().join(format!(
            "mabox-affinity-scan-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create root");
        let store = LayerStore::new(root.join("store"));

        let base_path = root.join("base.ext4");
        let vmstate_path = root.join("vmstate.bin");
        let mem_path = root.join("mem.bin");
        fs::write(&base_path, vec![0x11u8; 64 * 1024]).expect("write base");
        fs::write(&vmstate_path, b"vmstate-bytes").expect("write vmstate");
        fs::write(&mem_path, vec![0x22u8; 32 * 1024]).expect("write mem");

        let base = store.put_file(&base_path).expect("put base");
        let manifest = store
            .commit_checkpoint(
                "tmpl-py-v1",
                "golden-v1",
                &base.digest,
                &base_path,
                &vmstate_path,
                &mem_path,
            )
            .expect("commit checkpoint");

        let keys = store.cached_affinity_keys(DEFAULT_CACHED_ARTIFACT_LIMIT);
        let expected_cp = "cp:tmpl-py-v1/golden-v1".to_owned();
        let expected_cas = format!("cas:{}", base.digest.as_str());
        assert!(keys.contains(&expected_cp), "keys={keys:?}");
        assert!(keys.contains(&expected_cas), "keys={keys:?}");
        let mut sorted = keys.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(keys, sorted, "affinity keys must be sorted and unique");

        // Removing the local vm_state blob disqualifies the checkpoint key from ready affinity.
        let vm_obj = store.object_path(&manifest.vm_state.digest);
        fs::remove_file(&vm_obj).expect("remove vm_state");
        let after = scan_cached_affinity_keys(store.root(), DEFAULT_CACHED_ARTIFACT_LIMIT);
        assert!(
            !after.contains(&expected_cp),
            "checkpoint missing eager vm_state must not advertise cp affinity: {after:?}"
        );
        assert!(
            after.contains(&expected_cas),
            "base rootfs blob still local must keep cas affinity: {after:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn prepare_checkpoint_for_lazy_uffd_survives_hot_cache_eviction_of_vm_state() {
        let dir = TestDirectory::new("uffd-vmstate-hot-evict");
        let cfg = LayerStoreConfig {
            hot_cache_capacity_bytes: 64 * 1024,
            warm_cache_capacity_bytes: 4 * 1024 * 1024,
            gc_grace: Duration::from_secs(60),
        };
        let store = LayerStore::with_config(dir.path.join("store"), cfg);

        let base_path = dir.path.join("base.ext4");
        let vmstate_path = dir.path.join("vm.state");
        let mem_path = dir.path.join("mem.bin");
        fs::write(&base_path, vec![0x11_u8; 32 * 1024]).expect("write base");
        fs::write(&vmstate_path, vec![0x22_u8; 16 * 1024]).expect("write vmstate");
        // Larger than hot_cache_capacity_bytes so opening memory evicts cache/hot.
        fs::write(&mem_path, vec![0x33_u8; 256 * 1024]).expect("write mem");

        let base = store.put_file(&base_path).expect("put base");
        let writable = store
            .create_writable_layer("sb-evict", &base.digest)
            .expect("writable");
        let manifest = store
            .commit_checkpoint(
                "sb-evict",
                "cp-0",
                &base.digest,
                &writable.path,
                &vmstate_path,
                &mem_path,
            )
            .expect("commit checkpoint");
        assert!(store.has_local_object(&manifest.memory.digest));

        let prepared = store
            .prepare_checkpoint_for_lazy_uffd("sb-evict", "sb-evict", "cp-0")
            .expect("prepare checkpoint");
        // Opening the 256 KiB memory view promotes it through the 64 KiB hot cache,
        // evicting vm_state from cache/hot. The pinned CAS snapshot_path must stay readable.
        let _view = store
            .open_memory_snapshot_view(&prepared.manifest)
            .expect("open memory view");
        assert!(
            prepared.snapshot_path.is_file(),
            "prepared snapshot_path must point to pinned immutable CAS object, not volatile cache/hot: {}",
            prepared.snapshot_path.display()
        );
        assert_eq!(
            fs::read(&prepared.snapshot_path).expect("read snapshot"),
            vec![0x22_u8; 16 * 1024]
        );
    }

    #[test]
    fn diff_files_by_block_skips_sparse_holes_and_captures_all_mutations() {
        let dir = TestDirectory::new("sparse-diff-blocks");
        let base_path = dir.path.join("base.img");
        let writable_path = dir.path.join("writable.img");
        let total_bytes: u64 = 16 * 1024 * 1024;
        let block = u64::from(DISK_DELTA_BLOCK_BYTES);

        let mut base = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&base_path)
            .expect("create base");
        base.set_len(total_bytes).expect("set base len");
        // Write 2 blocks in base: block 0 (unchanged) and block 1024 (will be zeroed in writable).
        base.seek(SeekFrom::Start(0)).expect("seek 0");
        base.write_all(&vec![0xAA_u8; DISK_DELTA_BLOCK_BYTES as usize])
            .expect("write base blk 0");
        base.seek(SeekFrom::Start(1024 * block)).expect("seek 1024");
        base.write_all(&vec![0xBB_u8; DISK_DELTA_BLOCK_BYTES as usize])
            .expect("write base blk 1024");
        base.flush().expect("flush base");

        let mut writable = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&writable_path)
            .expect("create writable");
        writable.set_len(total_bytes).expect("set writable len");
        // Keep block 0 identical, leave block 1024 as a sparse zero hole, and write new data at block 3072.
        writable.seek(SeekFrom::Start(0)).expect("seek w 0");
        writable
            .write_all(&vec![0xAA_u8; DISK_DELTA_BLOCK_BYTES as usize])
            .expect("write w blk 0");
        writable
            .seek(SeekFrom::Start(3072 * block))
            .expect("seek w 3072");
        writable
            .write_all(&vec![0xCC_u8; DISK_DELTA_BLOCK_BYTES as usize])
            .expect("write w blk 3072");
        writable.flush().expect("flush writable");

        let diff = diff_files_by_block(
            &mut base,
            &mut writable,
            total_bytes,
            DISK_DELTA_BLOCK_BYTES,
            total_bytes / 2,
        )
        .expect("diff")
        .expect("within max_delta");
        assert_eq!(diff.dirty_bytes, 2 * block);
        assert_eq!(
            diff.ranges,
            vec![(1024 * block, block), (3072 * block, block)]
        );
    }

    #[test]
    fn verified_cache_and_source_imports_persist_across_reopen_and_invalidate_on_change() {
        let dir = TestDirectory::new("persist-verified-cache");
        let store_root = dir.path.join("store");
        let img_path = dir.path.join("template.ext4");
        let payload_v1 = vec![0x42_u8; 128 * 1024];
        fs::write(&img_path, &payload_v1).expect("write v1");

        let store1 = LayerStore::new(&store_root);
        let blob1 = store1.put_file(&img_path).expect("put v1");
        assert!(store_root.join("verified-cache.json").is_file());

        // Reopen a fresh LayerStore (simulating daemon/node-agent restart).
        let store2 = LayerStore::new(&store_root);
        assert!(
            store2.verified_cache.pin().contains_key(&blob1.digest),
            "verified_cache must be restored from verified-cache.json on reopen"
        );
        let blob1_again = store2.put_file(&img_path).expect("cached put v1");
        assert_eq!(blob1_again, blob1);

        // Mutating the source image must invalidate the source import cache and yield the new digest.
        let payload_v2 = vec![0x99_u8; 128 * 1024 + 4096];
        fs::write(&img_path, &payload_v2).expect("write v2");
        let blob2 = store2.put_file(&img_path).expect("put v2");
        assert_ne!(blob2.digest, blob1.digest);
        assert_eq!(blob2.bytes, payload_v2.len() as u64);
    }

    #[test]
    fn lazy_chunked_memory_coalesces_across_zero_holes_within_prefetch_window() {
        const CHUNK: usize = DEFAULT_MEMORY_CHUNK_BYTES as usize;
        const CHUNK_COUNT: usize = 6;
        const MEM_BYTES: usize = CHUNK * CHUNK_COUNT;
        const PAGE: usize = 4096;

        let dir = TestDirectory::new("lazy-coalesce-zero-holes");
        let counting_inner = Arc::new(RangeCountingObjectStore::new(dir.path.join("remote")));
        let compressed = CompressedObjectStore::with_defaults(SharedRangeCountingStore(
            Arc::clone(&counting_inner),
        ));
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(compressed));

        let node_a = LayerStore::with_backend(
            dir.path.join("node-a"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true);

        let base = node_a
            .put_bytes(&vec![0x55_u8; 16 * 1024])
            .expect("put base");
        let writable = node_a
            .create_writable_layer("sb-holes", &base.digest)
            .expect("create writable");
        let snapshot_path = dir.path.join("vm.state");
        fs::write(&snapshot_path, b"vmstate-holes").expect("write vmstate");

        // Non-zero chunks at indices [0, 2, 4] separated by all-zero holes at [1, 3, 5].
        let mut oracle = vec![0_u8; MEM_BYTES];
        for idx in [0_usize, 2, 4] {
            let start = idx * CHUNK;
            let fill = u8::try_from(0xA0 + idx).expect("fill");
            oracle[start..start + CHUNK].fill(fill);
            oracle[start] = u8::try_from(idx + 1).expect("marker");
        }
        let mem_path = dir.path.join("base.mem");
        fs::write(&mem_path, &oracle).expect("write base.mem");

        let manifest = node_a
            .commit_checkpoint(
                "sb-holes",
                "cp-0",
                &base.digest,
                &writable.path,
                &snapshot_path,
                &mem_path,
            )
            .expect("commit checkpoint");

        // Cold node with prefetch_chunks=4 (spans slots 1..=4) and eager prefetch disabled.
        let node_b = LayerStore::with_backend(
            dir.path.join("node-b"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_remote_prefetch_chunks(4)
        .with_remote_eager_prefetch_mib(0);

        counting_inner.reset_counts();
        let prepared = node_b
            .prepare_checkpoint_for_lazy_uffd("sb-cold", "sb-holes", "cp-0")
            .expect("prepare lazy checkpoint");
        let view = node_b
            .open_memory_snapshot_view(&prepared.manifest)
            .expect("open lazy view");
        assert!(view.is_lazy_remote());
        assert_eq!(counting_inner.range_gets.load(AtomicOrdering::Relaxed), 0);

        // Reading chunk 0 must skip zero holes 1 and 3 and coalesce chunks [0, 2, 4]
        // into ONE single remote Range-GET.
        let mut buf = vec![0_u8; PAGE];
        let kind = view.read_at(0, &mut buf).expect("read chunk 0");
        assert_eq!(kind, MemoryReadKind::Data);
        assert_eq!(&buf[..], &oracle[..PAGE]);

        let stats_after_first = view.lazy_stats();
        assert_eq!(
            stats_after_first.remote_range_fetches, 1,
            "chunks 0, 2, 4 separated by zero holes must coalesce into 1 Range-GET"
        );
        assert_eq!(stats_after_first.prefetch_chunks_loaded, 2);

        // Subsequent reads of chunks 2 and 4 must be pure local cache hits with 0 new Range-GETs.
        for idx in [2_usize, 4] {
            let offset = (idx * CHUNK) as u64;
            let k = view.read_at(offset, &mut buf).expect("read prefetched");
            assert_eq!(k, MemoryReadKind::Data);
            assert_eq!(&buf[..], &oracle[idx * CHUNK..idx * CHUNK + PAGE]);
        }
        assert_eq!(view.lazy_stats().remote_range_fetches, 1);
        assert_eq!(counting_inner.range_gets.load(AtomicOrdering::Relaxed), 1);
        assert_eq!(manifest.memory.bytes, MEM_BYTES as u64);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lazy_chunked_memory_eager_parallel_prefetch_warms_chunks_without_duplicates() {
        const CHUNK: usize = DEFAULT_MEMORY_CHUNK_BYTES as usize;
        const CHUNK_COUNT: usize = 20;
        const MEM_BYTES: usize = CHUNK * CHUNK_COUNT;

        let dir = TestDirectory::new("lazy-eager-parallel");
        let counting_inner = Arc::new(RangeCountingObjectStore::new(dir.path.join("remote")));
        let compressed = CompressedObjectStore::with_defaults(SharedRangeCountingStore(
            Arc::clone(&counting_inner),
        ));
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(compressed));

        let node_a = LayerStore::with_backend(
            dir.path.join("node-a"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true);

        let base = node_a
            .put_bytes(&vec![0x33_u8; 16 * 1024])
            .expect("put base");
        let writable = node_a
            .create_writable_layer("sb-eager", &base.digest)
            .expect("create writable");
        let snapshot_path = dir.path.join("vm.state");
        fs::write(&snapshot_path, b"vmstate-eager").expect("write vmstate");

        // Mix of incompressible chunks (so chunked_blob spans >3 MiB = multiple 1 MiB stripes),
        // compressible chunks, and zero holes.
        let mut oracle = vec![0_u8; MEM_BYTES];
        let mut rng = Xorshift64::new(0x1234_5678_9ABC_DEF0);
        for chunk_idx in 0..CHUNK_COUNT {
            let start = chunk_idx * CHUNK;
            if chunk_idx % 5 == 2 {
                // Zero hole.
            } else if chunk_idx % 2 == 0 {
                rng.fill_bytes(&mut oracle[start..start + CHUNK]);
            } else {
                oracle[start..start + CHUNK].fill(u8::try_from(chunk_idx + 11).expect("fill"));
                oracle[start + 7] = u8::try_from(chunk_idx).expect("marker");
            }
        }
        let mem_path = dir.path.join("base.mem");
        fs::write(&mem_path, &oracle).expect("write base.mem");

        let manifest = node_a
            .commit_checkpoint(
                "sb-eager",
                "cp-0",
                &base.digest,
                &writable.path,
                &snapshot_path,
                &mem_path,
            )
            .expect("commit eager checkpoint");
        let chunk_index = manifest
            .memory_chunk_index
            .as_ref()
            .expect("chunk index present");
        assert!(
            chunk_index.chunked_blob.bytes > EAGER_PREFETCH_STRIPE_BYTES,
            "test fixture should span multiple parallel prefetch stripes"
        );

        let node_b = LayerStore::with_backend(
            dir.path.join("node-b"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_remote_prefetch_chunks(DEFAULT_REMOTE_PREFETCH_CHUNKS)
        .with_remote_eager_prefetch_mib(DEFAULT_REMOTE_EAGER_PREFETCH_MIB);

        counting_inner.reset_counts();
        let prepared = node_b
            .prepare_checkpoint_for_lazy_uffd("sb-cold-eager", "sb-eager", "cp-0")
            .expect("prepare lazy checkpoint with eager prefetch");
        let view = Arc::new(
            node_b
                .open_memory_snapshot_view(&prepared.manifest)
                .expect("open eager lazy view"),
        );
        assert!(view.is_lazy_remote());

        // Concurrently read every chunk from 4 threads while background workers stream stripes.
        let oracle = Arc::new(oracle);
        std::thread::scope(|scope| {
            for worker in 0..4_usize {
                let view = Arc::clone(&view);
                let oracle = Arc::clone(&oracle);
                scope.spawn(move || {
                    let mut buf = vec![0_u8; CHUNK];
                    for step in 0..CHUNK_COUNT {
                        let idx = (step * 7 + worker * 3) % CHUNK_COUNT;
                        let offset = (idx * CHUNK) as u64;
                        let kind = view
                            .read_at(offset, &mut buf)
                            .expect("concurrent chunk read");
                        if idx % 5 == 2 {
                            assert_eq!(kind, MemoryReadKind::Zero);
                            assert!(buf.iter().all(|&b| b == 0));
                        } else {
                            assert_eq!(kind, MemoryReadKind::Data);
                            assert_eq!(&buf[..], &oracle[idx * CHUNK..(idx + 1) * CHUNK]);
                        }
                    }
                });
            }
        });

        let stats = view.lazy_stats();
        assert_eq!(
            stats.remote_bytes_fetched, chunk_index.chunked_blob.bytes,
            "foreground UFFD + parallel eager workers must fetch every compressed byte at most once (zero duplicate Range-GETs)"
        );
        node_b.invalidate_lazy_memory_cache(&chunk_index.chunked_blob.digest);
    }

    #[test]
    fn shared_physical_spans_and_subtract_skip_cow_extents_and_preserve_partial_blocks() {
        let block = 4096_u32;
        let total = 100 * 4096_u64;
        // Base has one 100-block physical extent starting at physical offset 1_000_000.
        let base = vec![PhysicalExtent {
            logical: 0,
            physical: 1_000_000,
            length: total,
        }];
        // Writable shares blocks [0..20) and [25..100), except a CoW split mutated [20..25)
        // to a different physical offset, plus an unaligned split inside block 25 (starts at +1024).
        let writable = vec![
            PhysicalExtent {
                logical: 0,
                physical: 1_000_000,
                length: 20 * 4096,
            },
            PhysicalExtent {
                logical: 20 * 4096,
                physical: 9_000_000,
                length: 5 * 4096 + 1024,
            },
            PhysicalExtent {
                logical: 25 * 4096 + 1024,
                physical: 1_000_000 + 25 * 4096 + 1024,
                length: total - (25 * 4096 + 1024),
            },
        ];

        let shared = shared_physical_spans(&base, &writable, total, block);
        // [0..20*4096) is fully shared; [25*4096+1024..total) shrinks inward to [26*4096..total)
        // so partially-mutated block 25 is conservatively retained for byte comparison!
        assert_eq!(shared, vec![(0, 20 * 4096), (26 * 4096, total)]);

        let remaining = subtract_spans(&[(0, total)], &shared);
        assert_eq!(remaining, vec![(20 * 4096, 26 * 4096)]);
    }

    #[test]
    fn copy_sparse_preserves_exact_bytes_and_trailing_holes() {
        let dir = TestDirectory::new("copy-sparse");
        // Use a >16 MiB interior zero run so macOS APFS (which only enables sparse
        // extents past its 16 MiB threshold) and Linux ext4/xfs both retain holes.
        let logical_len = 24 * 1024 * 1024_usize;
        let mut payload = vec![0_u8; logical_len];
        payload[0..4096].fill(0xAB);
        payload[20 * 1024 * 1024..20 * 1024 * 1024 + 8192].fill(0xCD);
        // Leave last ~4 MiB as trailing zeroes to exercise set_len(offset).

        let dest = dir.path.join("sparse-out.bin");
        let mut out = File::create(&dest).expect("create sparse dest");
        let mut cursor = io::Cursor::new(&payload);
        let written = copy_sparse(&mut cursor, &mut out).expect("copy_sparse");
        out.sync_all().expect("sync sparse dest");
        drop(out);

        assert_eq!(written, logical_len as u64);
        let read_back = fs::read(&dest).expect("read back sparse file");
        assert_eq!(read_back, payload);

        let meta = fs::metadata(&dest).expect("metadata");
        assert_eq!(meta.len(), logical_len as u64);
        let phys = physical_file_bytes(&meta);
        assert!(
            phys < (logical_len as u64) / 4,
            "expected physical blocks ({phys}) << logical size ({logical_len})"
        );
    }

    #[test]
    fn physical_cache_accounting_retains_large_sparse_blob_within_budget() {
        let dir = TestDirectory::new("physical-cache");
        let remote_root = dir.path.join("remote");
        let compressed =
            CompressedObjectStore::with_defaults(FilesystemObjectStore::new(&remote_root));
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(compressed));

        // Create an 8 MiB sparse file with only 64 KiB of non-zero data.
        let src_path = dir.path.join("rootfs-sparse.ext4");
        write_sparse_diff_file(
            &src_path,
            8 * 1024 * 1024,
            &[(0, &vec![0x5A_u8; 64 * 1024])],
        );

        // Configure a 2 MiB warm cache budget: smaller than 8 MiB logical size,
        // larger than ~64 KiB physical footprint.
        let store = LayerStore::with_backend(
            dir.path.join("node"),
            LayerStoreConfig {
                hot_cache_capacity_bytes: 2 * 1024 * 1024,
                warm_cache_capacity_bytes: 2 * 1024 * 1024,
                ..LayerStoreConfig::default()
            },
            Arc::clone(&backend),
        );

        let blob = store
            .put_file(&src_path)
            .expect("put sparse blob into remote-backed store");
        assert_eq!(blob.bytes, 8 * 1024 * 1024);

        // Enforce warm cache eviction; with physical block accounting the sparse blob stays cached!
        store
            .enforce_cache_capacity(CacheTier::Warm, 2 * 1024 * 1024, false, &[])
            .expect("enforce warm cache");
        assert!(
            store.cache_path(CacheTier::Warm, &blob.digest).is_file()
                || store.cache_path(CacheTier::Hot, &blob.digest).is_file(),
            "8 MiB sparse blob with ~64 KiB physical footprint should not be evicted from 2 MiB cache"
        );
    }

    #[test]
    fn ring_sha256_matches_fips_vectors_and_compat_override_stamps_vm_shape() {
        assert_eq!(
            Digest::from_bytes(b"").as_str(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            Digest::from_bytes(b"abc").as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let dir = TestDirectory::new("compat-stamp");
        let store = LayerStore::new(dir.path.join("node"));
        let base_path = dir.path.join("base.ext4");
        fs::write(&base_path, vec![0x11_u8; 8192]).expect("write base");
        let base = store.put_file(&base_path).expect("put base");

        let writable = store
            .create_writable_layer("sb-shape", &base.digest)
            .expect("writable");
        let snap = dir.path.join("vm.snap");
        let mem = dir.path.join("vm.mem");
        fs::write(&snap, b"vm-state-v1").expect("write snap");
        fs::write(&mem, vec![0x22_u8; 4096]).expect("write mem");

        let compat = RuntimeCompatFingerprint::new(
            "x86_64",
            "firecracker",
            "1.18.0",
            "1",
            "host",
            "kern1",
            1,
        )
        .with_vm_shape(Some(2), Some(2048), Some(true));
        let local = store
            .commit_checkpoint_local_with_compat(
                "sb-shape",
                "cp-1",
                &base.digest,
                &writable.path,
                &snap,
                &mem,
                Some(compat.clone()),
            )
            .expect("commit local with compat");
        assert_eq!(local.manifest.runtime_compat, Some(compat));

        // Incremental child passing only `tap_enabled` inherits parent's `vcpu_count` and `memory_mib`.
        let diff_mem = dir.path.join("vm.diff");
        fs::write(&diff_mem, vec![0x33_u8; 4096]).expect("write diff");
        let partial_child_compat = RuntimeCompatFingerprint::new(
            "x86_64",
            "firecracker",
            "1.18.0",
            "1",
            "host",
            "kern1",
            1,
        )
        .with_vm_shape(None, None, Some(true));
        let child = store
            .commit_incremental_checkpoint_local_with_compat(
                "sb-shape",
                "cp-2",
                "sb-shape",
                "cp-1",
                &base.digest,
                &writable.path,
                &snap,
                &diff_mem,
                Some(partial_child_compat),
            )
            .expect("commit incremental local with compat");
        let child_compat = child
            .manifest
            .runtime_compat
            .expect("child compat should be populated");
        assert_eq!(child_compat.vcpu_count, Some(2));
        assert_eq!(child_compat.memory_mib, Some(2048));
        assert_eq!(child_compat.tap_enabled, Some(true));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn prewarm_template_artifacts_reconstructs_chunked_memory_and_persists_template_protection() {
        let dir = TestDirectory::new("prewarm-template");
        let remote_root = dir.path.join("remote");
        let compressed =
            CompressedObjectStore::with_defaults(FilesystemObjectStore::new(&remote_root));
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(compressed));

        // Node 1 builds & publishes a chunked Golden Snapshot to remote CAS.
        let node1 = LayerStore::with_backend(
            dir.path.join("node-1"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true);
        let rootfs_src = dir.path.join("dev-rootfs.ext4");
        fs::write(&rootfs_src, vec![0x55_u8; 64 * 1024]).expect("write rootfs");
        let base = node1.put_file(&rootfs_src).expect("put rootfs");
        let writable = node1
            .create_writable_layer("tmpl-dev-v1", &base.digest)
            .expect("writable");
        let snap = dir.path.join("golden.snap");
        let mem = dir.path.join("golden.mem");
        fs::write(&snap, b"golden-vm-state-v1").expect("write snap");
        let mut mem_payload = vec![0_u8; 512 * 1024];
        mem_payload[0..4096].fill(0xAA);
        mem_payload[262_144..266_240].fill(0xBB);
        fs::write(&mem, &mem_payload).expect("write mem");
        let manifest = node1
            .commit_checkpoint(
                "tmpl-dev-v1",
                "golden-v1",
                &base.digest,
                &writable.path,
                &snap,
                &mem,
            )
            .expect("commit golden");
        assert!(manifest.memory_chunk_index.is_some());

        // Cold Node 2 (empty local cache, tight 1 MiB hot / 2 MiB warm budget) pre-warms template.
        let node2_root = dir.path.join("node-2");
        let node2_cfg = LayerStoreConfig {
            hot_cache_capacity_bytes: 1024 * 1024,
            warm_cache_capacity_bytes: 2 * 1024 * 1024,
            ..LayerStoreConfig::default()
        };
        let node2 = LayerStore::with_backend(&node2_root, node2_cfg.clone(), Arc::clone(&backend));
        let first = node2
            .prewarm_template_artifacts(
                Some(&base.digest),
                Some(("tmpl-dev-v1", "golden-v1")),
                true,
            )
            .expect("first prewarm");
        assert!(!first.already_warm);
        assert!(first.memory_warmed);
        assert!(first.blobs_fetched >= 3);
        assert!(
            first
                .warmed_affinity_keys
                .contains(&"cp:tmpl-dev-v1/golden-v1".to_owned())
        );
        assert!(
            first
                .warmed_affinity_keys
                .contains(&format!("cas:{}", base.digest.as_str()))
        );
        assert!(node2.has_local_blob(&manifest.memory.digest));
        assert!(node2.is_template_protected(&base.digest));
        assert!(node2.is_template_protected(&manifest.memory.digest));

        // Heartbeat affinity scanner immediately advertises both cp: and cas:.
        let affinity = scan_cached_affinity_keys(&node2_root, 32);
        assert!(affinity.contains(&"cp:tmpl-dev-v1/golden-v1".to_owned()));
        assert!(affinity.contains(&format!("cas:{}", base.digest.as_str())));

        // Second pre-warm is a pure idempotent no-op.
        let second = node2
            .prewarm_template_artifacts(
                Some(&base.digest),
                Some(("tmpl-dev-v1", "golden-v1")),
                true,
            )
            .expect("second prewarm");
        assert!(second.already_warm);
        assert_eq!(second.blobs_fetched, 0);
        assert!(second.memory_warmed);

        // Simulate worker restart (fresh cold FrequencySketch) and flood cache with one-shot blobs:
        // persistent template-protected blobs MUST survive eviction ahead of one-shot blobs!
        drop(node2);
        let node2_restarted =
            LayerStore::with_backend(&node2_root, node2_cfg, Arc::clone(&backend));
        assert!(node2_restarted.is_template_protected(&base.digest));
        assert!(node2_restarted.is_template_protected(&manifest.memory.digest));

        let mut oneshot_digests = Vec::new();
        for idx in 0..4_u8 {
            let p = dir.path.join(format!("oneshot-{idx}.bin"));
            fs::write(&p, vec![idx.wrapping_add(1); 300 * 1024]).expect("write oneshot");
            let blob = node2_restarted.put_file(&p).expect("put oneshot");
            oneshot_digests.push(blob.digest);
        }
        // Template base + memory MUST still be retained in hot/warm cache while one-shot blobs took the eviction hit.
        assert!(
            node2_restarted
                .cache_path(CacheTier::Hot, &base.digest)
                .is_file()
                || node2_restarted
                    .cache_path(CacheTier::Warm, &base.digest)
                    .is_file(),
            "template base rootfs must survive one-shot cache pressure after restart"
        );
        assert!(
            node2_restarted
                .cache_path(CacheTier::Hot, &manifest.memory.digest)
                .is_file()
                || node2_restarted
                    .cache_path(CacheTier::Warm, &manifest.memory.digest)
                    .is_file(),
            "template golden memory must survive one-shot cache pressure after restart"
        );
        let evicted_oneshots = oneshot_digests
            .iter()
            .filter(|d| !node2_restarted.cache_path(CacheTier::Hot, d).is_file())
            .count();
        assert!(
            evicted_oneshots > 0,
            "one-shot blobs should be evicted from hot tier before template-protected blobs"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn chunked_lazy_rootfs_index_range_read_cow_commit_and_remote_gc() {
        let dir = TestDirectory::new("lazy-rootfs");
        let remote_root = dir.path.join("remote");
        let compressed =
            CompressedObjectStore::with_defaults(FilesystemObjectStore::new(&remote_root));
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(compressed));

        // Node 1 builds a 1 MiB sparse-ish ext4 rootfs + Golden Snapshot with chunked lazy memory & rootfs.
        let node1 = LayerStore::with_backend(
            dir.path.join("node-1"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true)
        .with_chunked_lazy_rootfs(true)
        .with_rootfs_chunk_min_bytes(64 * 1024);

        let rootfs_src = dir.path.join("dev-rootfs.ext4");
        let mut rootfs_bytes = vec![0_u8; 1024 * 1024]; // 4 x 256 KiB chunks (chunk 1 & 2 all zeros!)
        rootfs_bytes[0..4096].fill(0x11);
        rootfs_bytes[786_432..790_528].fill(0x99); // chunk 3 start
        fs::write(&rootfs_src, &rootfs_bytes).expect("write rootfs");
        let base = node1.put_file(&rootfs_src).expect("put rootfs");
        let writable = node1
            .create_writable_layer("sb-src", &base.digest)
            .expect("writable");
        let snap = dir.path.join("vm.state");
        let mem = dir.path.join("vm.mem");
        fs::write(&snap, b"vmstate-lazy-rootfs").expect("write snap");
        let mut mem_bytes = vec![0_u8; 256 * 1024];
        mem_bytes[0..4096].fill(0xAB);
        fs::write(&mem, &mem_bytes).expect("write mem");

        let manifest = node1
            .commit_checkpoint("sb-src", "cp-1", &base.digest, &writable.path, &snap, &mem)
            .expect("commit checkpoint");
        assert!(manifest.memory_chunk_index.is_some());

        // Remote GC MUST retain the rootfs chunked blob while `sb-src/cp-1` is live!
        let gc = node1.gc_remote().expect("gc remote");
        assert_eq!(gc.deleted_blobs, 0);

        // Cold Node 2 (empty local cache) prepares restore with BOTH lazy memory + lazy rootfs!
        let node2 = LayerStore::with_backend(
            dir.path.join("node-2"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true)
        .with_chunked_lazy_rootfs(true);

        let prepared = node2
            .prepare_checkpoint_for_lazy_restore("sb-cold", "sb-src", "cp-1", true, true)
            .expect("prepare lazy restore");
        assert!(
            !node2.has_local_blob(&base.digest),
            "cold node-2 must NOT download monolithic base rootfs when lazy_rootfs is active"
        );
        assert!(
            !node2.has_local_blob(&manifest.memory.digest),
            "cold node-2 must NOT download monolithic base memory when lazy memory is active"
        );
        let lazy_rootfs = prepared.lazy_rootfs.expect("lazy_rootfs present");
        assert_eq!(lazy_rootfs.logical_bytes(), 1024 * 1024);

        // Verify byte-exact lazy reads across non-zero & zero-hole chunks!
        let mut head = vec![0_u8; 4096];
        lazy_rootfs.read_exact_at(0, &mut head).expect("read head");
        assert_eq!(head, vec![0x11_u8; 4096]);

        let mut hole = vec![0xFF_u8; 8192];
        lazy_rootfs
            .read_exact_at(262_144, &mut hole)
            .expect("read zero hole");
        assert!(hole.iter().all(|&b| b == 0));

        let mut tail = vec![0_u8; 4096];
        lazy_rootfs
            .read_exact_at(786_432, &mut tail)
            .expect("read tail");
        assert_eq!(tail, vec![0x99_u8; 4096]);
        let stats = lazy_rootfs.stats();
        assert!(stats.remote_range_fetches >= 1);
        assert!(stats.zero_chunk_hits >= 1);

        // Commit a brand-new checkpoint from a CoW overlay on Cold Node 2 WITHOUT ever
        // downloading the base rootfs blob, then publish it remotely and restore on Cold Node 3!
        let cow_overlay = dir.path.join("cow.overlay");
        let mut overlay_bytes = vec![0_u8; 1024 * 1024];
        overlay_bytes[4096..8192].fill(0xCD);
        fs::write(&cow_overlay, &overlay_bytes).expect("write cow overlay");

        let commit2 = node2
            .commit_checkpoint_from_cow_extents_local_with_compat(
                "sb-cold",
                "cp-2",
                &base,
                &cow_overlay,
                &[(4096, 4096)],
                &snap,
                &mem,
                None,
            )
            .expect("commit cow extents local");
        assert!(commit2.manifest.writable_delta.is_some());
        let published2 = node2
            .publish_checkpoint_remote("sb-cold", "cp-2")
            .expect("publish cow checkpoint remote without local base blob");
        assert!(!node2.has_local_blob(&base.digest));

        // Node 3 replays the published DiskDelta and verifies exact dirty bytes!
        let node3 = LayerStore::with_backend(
            dir.path.join("node-3"),
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let prep3 = node3
            .prepare_checkpoint_for_lazy_restore("sb-node3", "sb-cold", "cp-2", true, true)
            .expect("prepare node3 lazy restore");
        assert!(prep3.lazy_rootfs.is_some());
        let delta = published2.writable_delta.expect("writable_delta");
        let mut replayed = Vec::new();
        node3
            .replay_disk_delta(&delta, |offset, bytes| {
                replayed.push((offset, bytes.to_vec()));
                Ok(())
            })
            .expect("replay disk delta");
        assert_eq!(replayed, vec![(4096, vec![0xCD_u8; 4096])]);
    }

    #[test]
    fn put_file_local_only_skips_remote_publish_and_remote_checkpoint_still_uploads_base_layer() {
        #[derive(Debug)]
        struct ReadOnlyRejectingStore {
            inner: FilesystemObjectStore,
            put_attempts: Arc<AtomicU64>,
            allow_writes: Arc<AtomicBool>,
        }

        impl ObjectStore for ReadOnlyRejectingStore {
            fn contains(&self, key: &str) -> Result<bool, StorageError> {
                self.inner.contains(key)
            }

            fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
                self.put_attempts.fetch_add(1, Ordering::Relaxed);
                if !self.allow_writes.load(Ordering::Relaxed) {
                    return Err(StorageError::Backend(
                        "read-only remote store rejected put".into(),
                    ));
                }
                self.inner.put(key, source)
            }

            fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
                self.inner.get(key, destination)
            }

            fn delete(&self, key: &str) -> Result<(), StorageError> {
                self.inner.delete(key)
            }

            fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
                self.inner.list(prefix)
            }
        }

        let dir = TestDirectory::new("put-file-local-only");
        let remote_root = dir.path.join("remote");
        let node1_root = dir.path.join("node1");
        let node2_root = dir.path.join("node2");
        let put_attempts = Arc::new(AtomicU64::new(0));
        let allow_writes = Arc::new(AtomicBool::new(false));
        let store_impl = ReadOnlyRejectingStore {
            inner: FilesystemObjectStore::new(&remote_root),
            put_attempts: Arc::clone(&put_attempts),
            allow_writes: Arc::clone(&allow_writes),
        };
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(store_impl));
        let remote_probe = FilesystemObjectStore::new(&remote_root);

        let node1 = LayerStore::with_backend(
            &node1_root,
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let rootfs_src = dir.path.join("rootfs.ext4");
        let vmstate_src = dir.path.join("vmstate.bin");
        let mem_src = dir.path.join("mem.bin");
        fs::write(&rootfs_src, vec![0x42_u8; 64 * 1024]).expect("write rootfs");
        fs::write(&vmstate_src, b"vmstate-v1").expect("write vmstate");
        fs::write(&mem_src, vec![0x11_u8; 16 * 1024]).expect("write mem");

        // 1. Read-only launch path: `put_file_local_only` + `create_writable_layer` must perform ZERO remote PUTs.
        let base = node1
            .put_file_local_only(&rootfs_src)
            .expect("local-only import must succeed with read-only remote backend");
        assert_eq!(put_attempts.load(Ordering::Relaxed), 0);
        assert!(
            !remote_probe
                .contains(&blob_key(&base.digest))
                .expect("contains"),
            "base rootfs must NOT be uploaded remotely on local-only import"
        );
        let writable = node1
            .create_writable_layer("sb-ro", &base.digest)
            .expect("create writable layer");
        assert_eq!(put_attempts.load(Ordering::Relaxed), 0);

        // 2. When a real remote checkpoint IS committed, `commit_checkpoint` uploads `base_layer` on demand.
        allow_writes.store(true, Ordering::Relaxed);
        node1
            .commit_checkpoint(
                "sb-ro",
                "cp-1",
                &base.digest,
                &writable.path,
                &vmstate_src,
                &mem_src,
            )
            .expect("remote checkpoint commit must upload base_layer on demand");
        assert!(put_attempts.load(Ordering::Relaxed) > 0);
        assert!(
            remote_probe
                .contains(&blob_key(&base.digest))
                .expect("contains"),
            "base_layer must be present in remote store after remote checkpoint commit"
        );

        // 3. A second cold node can restore the committed checkpoint cleanly from remote.
        let node2 = LayerStore::with_backend(
            &node2_root,
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let restored = node2
            .restore_checkpoint("sb-ro", "cp-1")
            .expect("cold node restore from remote checkpoint");
        assert_eq!(restored.manifest.base_layer.digest, base.digest);
    }

    #[test]
    fn shared_posix_file_fast_backend_supports_template_and_chunked_uffd_range_restore() {
        let dir = TestDirectory::new("shared-posix-fast");
        let shared_posix_root = dir.path.join("shared-posix-mount");
        let node1_root = dir.path.join("node-1-nvme");
        let node2_root = dir.path.join("node-2-nvme");

        // Shared POSIX backend (`file://` path using `new_local_fast`) shared by 2 separate worker nodes.
        let backend: Arc<dyn ArtifactBackend> = Arc::new(
            ObjectArtifactBackend::new(FilesystemObjectStore::new_local_fast(&shared_posix_root))
                .with_positive_existence_cache(),
        );
        let node1 = LayerStore::with_backend(
            &node1_root,
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true)
        .with_memory_chunk_bytes(64 * 1024);

        let rootfs_src = dir.path.join("template.ext4");
        let vmstate_src = dir.path.join("vmstate.bin");
        let mem_src = dir.path.join("mem.bin");
        fs::write(&rootfs_src, vec![0x33_u8; 128 * 1024]).expect("write rootfs");
        fs::write(&vmstate_src, b"vmstate-shared-posix").expect("write vmstate");
        let mut mem_bytes = vec![0_u8; 256 * 1024];
        for (idx, chunk) in mem_bytes.chunks_mut(4096).enumerate() {
            if idx % 2 == 0 {
                chunk.fill(u8::try_from((idx % 251) + 1).unwrap_or(1));
            }
        }
        fs::write(&mem_src, &mem_bytes).expect("write mem");

        let base = node1
            .put_file(&rootfs_src)
            .expect("publish template rootfs");
        let manifest = node1
            .commit_checkpoint(
                "tmpl-shared",
                "golden-v1",
                &base.digest,
                &rootfs_src,
                &vmstate_src,
                &mem_src,
            )
            .expect("commit chunked golden snapshot to shared POSIX store");
        assert!(
            manifest.memory_chunk_index.is_some(),
            "chunked memory index must be created for shared POSIX fast backend"
        );

        // Cold Node 2 hydrates template rootfs and opens a lazy UFFD MemorySnapshotView
        // backed by native `pread` (`get_range`) on the shared POSIX store.
        let node2 = LayerStore::with_backend(
            &node2_root,
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        )
        .with_chunked_lazy_memory(true)
        .with_remote_eager_prefetch_mib(0);
        let (hydrated_base, local_rootfs) = node2
            .ensure_blob_local(&base.digest)
            .expect("hydrate template rootfs from shared POSIX");
        assert_eq!(hydrated_base.digest, base.digest);
        assert!(local_rootfs.is_file());

        let prepared = node2
            .prepare_checkpoint_for_lazy_uffd("sb-node2", "tmpl-shared", "golden-v1")
            .expect("prepare lazy checkpoint over shared POSIX");
        assert_eq!(prepared.manifest.base_layer.digest, base.digest);
        let view = node2
            .open_memory_snapshot_view(&prepared.manifest)
            .expect("open lazy memory view over shared POSIX");
        assert!(
            view.is_lazy_remote(),
            "cold node restore over shared POSIX must serve via lazy get_range (pread)"
        );

        let mut read_back = vec![0_u8; 4096];
        for page_idx in [0_usize, 1, 16, 32, 62, 63] {
            let offset = (page_idx * 4096) as u64;
            let _ = view
                .read_at(offset, &mut read_back)
                .expect("read page via shared POSIX get_range");
            assert_eq!(
                &read_back[..],
                &mem_bytes[page_idx * 4096..(page_idx + 1) * 4096],
                "page {page_idx} bytes must match exact memory snapshot"
            );
        }
        assert!(
            view.lazy_stats().remote_range_fetches > 0,
            "lazy restore must perform at least one pread range fetch against shared POSIX"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn local_only_checkpoint_and_incremental_commits_zero_remote_puts_and_local_fork() {
        #[derive(Debug)]
        struct ReadOnlyTemplateRemote {
            inner: FilesystemObjectStore,
            put_attempts: Arc<AtomicU64>,
            allow_writes: Arc<AtomicBool>,
        }

        impl ObjectStore for ReadOnlyTemplateRemote {
            fn contains(&self, key: &str) -> Result<bool, StorageError> {
                self.inner.contains(key)
            }

            fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
                self.put_attempts.fetch_add(1, Ordering::Relaxed);
                if !self.allow_writes.load(Ordering::Relaxed) {
                    return Err(StorageError::Backend(
                        "read-only remote store rejected checkpoint PUT".into(),
                    ));
                }
                self.inner.put(key, source)
            }

            fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
                self.inner.get(key, destination)
            }

            fn delete(&self, key: &str) -> Result<(), StorageError> {
                self.inner.delete(key)
            }

            fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
                self.inner.list(prefix)
            }
        }

        let dir = TestDirectory::new("local-only-checkpoint-zero-puts");
        let remote_root = dir.path.join("remote");
        let builder_root = dir.path.join("builder");
        let worker_root = dir.path.join("worker");
        let put_attempts = Arc::new(AtomicU64::new(0));
        let allow_writes = Arc::new(AtomicBool::new(true));
        let remote_impl = ReadOnlyTemplateRemote {
            inner: FilesystemObjectStore::new(&remote_root),
            put_attempts: Arc::clone(&put_attempts),
            allow_writes: Arc::clone(&allow_writes),
        };
        let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(remote_impl));

        // 1. Seed a shared remote template base rootfs, then flip remote to strictly read-only.
        let builder = LayerStore::with_backend(
            &builder_root,
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let rootfs_src = dir.path.join("template-rootfs.ext4");
        fs::write(&rootfs_src, vec![0xAA_u8; 64 * 1024]).expect("write template rootfs");
        let base_ref = builder
            .put_file(&rootfs_src)
            .expect("publish template rootfs");
        allow_writes.store(false, Ordering::Relaxed);
        put_attempts.store(0, Ordering::Relaxed);

        // 2. Worker reads template base from remote (0 PUTs), modifies writable rootfs,
        //    and commits both full and incremental LocalOnly checkpoints with ZERO remote PUTs.
        let worker = LayerStore::with_backend(
            &worker_root,
            LayerStoreConfig::default(),
            Arc::clone(&backend),
        );
        let (hydrated, _) = worker
            .ensure_blob_local(&base_ref.digest)
            .expect("fetch template from read-only remote");
        assert_eq!(hydrated.digest, base_ref.digest);
        assert_eq!(put_attempts.load(Ordering::Relaxed), 0);

        let writable = worker
            .create_writable_layer("rl-parent", &base_ref.digest)
            .expect("create writable layer");
        let mut modified = vec![0xAA_u8; 64 * 1024];
        modified[4096..4112].copy_from_slice(b"rl-branch-state!");
        fs::write(&writable.path, &modified).expect("modify writable rootfs");

        let vmstate_1 = dir.path.join("vmstate-1.bin");
        let mem_1 = dir.path.join("mem-1.bin");
        fs::write(&vmstate_1, b"vmstate-cp1").expect("write vmstate1");
        let mut mem_bytes = vec![0_u8; 512 * 1024];
        mem_bytes[0..16].copy_from_slice(b"memory-page-zero");
        fs::write(&mem_1, &mem_bytes).expect("write mem1");

        let commit1 = worker
            .commit_checkpoint_local_only_with_compat(
                "rl-parent",
                "cp-local-1",
                &base_ref.digest,
                &writable.path,
                &vmstate_1,
                &mem_1,
                None,
            )
            .expect("local-only full checkpoint must succeed with read-only remote");
        assert!(commit1.pending_upload.is_none());
        assert_eq!(put_attempts.load(Ordering::Relaxed), 0);
        assert!(
            worker
                .list_pending_remote_uploads()
                .expect("wal scan")
                .is_empty(),
            "local-only checkpoint must not write any pending remote upload WAL entry"
        );

        // Also verify incremental local-only commit performs ZERO remote PUTs.
        let vmstate_2 = dir.path.join("vmstate-2.bin");
        let mem_diff = dir.path.join("mem-diff-2.bin");
        fs::write(&vmstate_2, b"vmstate-cp2").expect("write vmstate2");
        write_sparse_diff_file(&mem_diff, 512 * 1024, &[(256 * 1024, b"memory-diff-pg-2")]);
        let commit2 = worker
            .commit_incremental_checkpoint_local_only_with_compat(
                "rl-parent",
                "cp-local-2",
                "rl-parent",
                "cp-local-1",
                &base_ref.digest,
                &writable.path,
                &vmstate_2,
                &mem_diff,
                None,
            )
            .expect("local-only incremental checkpoint must succeed with read-only remote");
        assert!(commit2.pending_upload.is_none());
        assert_eq!(put_attempts.load(Ordering::Relaxed), 0);
        assert_eq!(
            worker
                .list_pending_remote_uploads()
                .expect("wal scan")
                .len(),
            0
        );

        // Also verify synchronous `commit_checkpoint_with_options(..., publish_remote = false)`.
        let sync_local = worker
            .commit_checkpoint_with_options(
                "rl-parent",
                "cp-sync-local",
                &base_ref.digest,
                &writable.path,
                &vmstate_1,
                &mem_1,
                None,
                false,
            )
            .expect("sync commit with publish_remote=false must succeed with 0 PUTs");
        assert_eq!(sync_local.checkpoint_id, "cp-sync-local");
        assert_eq!(put_attempts.load(Ordering::Relaxed), 0);

        // 3. Same-node fork/restore from LocalOnly checkpoint works strictly from local NVMe CAS.
        let forked = worker
            .prepare_checkpoint_as("rl-child", "rl-parent", "cp-local-2")
            .expect("same-node fork restore from local-only checkpoint");
        assert_eq!(put_attempts.load(Ordering::Relaxed), 0);
        let child_rootfs = fs::read(&forked.writable_rootfs).expect("read child rootfs");
        assert_eq!(&child_rootfs[4096..4112], b"rl-branch-state!");
        let view = worker
            .open_memory_snapshot_view(&forked.manifest)
            .expect("open local memory view");
        let mut pg0 = [0_u8; 16];
        let mut pg2 = [0_u8; 16];
        view.read_at(0, &mut pg0).expect("read pg0");
        view.read_at(256 * 1024, &mut pg2).expect("read pg2");
        assert_eq!(&pg0, b"memory-page-zero");
        assert_eq!(&pg2, b"memory-diff-pg-2");
    }

    #[test]
    fn migration_pin_lease_local_remove_and_remote_promotion() {
        let dir = TestDirectory::new("migration-pin-lease");
        let remote_root = dir.path.join("remote");
        let remote = Arc::new(ObjectArtifactBackend::new(FilesystemObjectStore::new(
            &remote_root,
        )));
        let store = LayerStore::with_backend(
            dir.path.join("node-a"),
            LayerStoreConfig {
                gc_grace: Duration::from_secs(0),
                ..LayerStoreConfig::default()
            },
            remote.clone() as Arc<dyn ArtifactBackend>,
        );

        let base = dir.path.join("base.ext4");
        fs::write(&base, b"base-disk-content").expect("base");
        let base_ref = store.put_file_local_only(&base).expect("put base");

        let rootfs = dir.path.join("rw.ext4");
        fs::write(&rootfs, b"rw-disk-content").expect("rw");
        let vmstate = dir.path.join("vmstate");
        fs::write(&vmstate, b"vmstate-v1").expect("vmstate");
        let mem = dir.path.join("mem");
        fs::write(&mem, vec![0x33_u8; 64 * 1024]).expect("mem");

        let commit = store
            .commit_checkpoint_local_only_with_compat(
                "sb-mig",
                "cp-mig-1",
                &base_ref.digest,
                &rootfs,
                &vmstate,
                &mem,
                None,
            )
            .expect("local-only commit");
        let digests: Vec<Digest> = manifest_digests(&commit.manifest).into_iter().collect();

        // Pin with active TTL: GC retains all blobs.
        store
            .pin_migration_checkpoint("sb-mig", "cp-mig-1", &digests, Duration::from_secs(300))
            .expect("pin");
        assert_eq!(store.active_migration_pin_count(SystemTime::now()), 1);
        let gc_active = store
            .gc(SystemTime::now() + Duration::from_secs(10))
            .expect("gc active");
        assert_eq!(gc_active.deleted_blobs, 0);

        // Promote to remote (fallback path when drain_strategy=peer times out on OSS cluster).
        assert!(
            store
                .publish_local_checkpoint_to_remote("sb-mig", "cp-mig-1")
                .expect("promote")
        );
        assert!(remote.fetch_manifest("sb-mig", "cp-mig-1").is_ok());

        // Local-only removal releases migration pin & local manifest WITHOUT deleting remote manifest!
        store
            .remove_checkpoint_local_only("sb-mig", "cp-mig-1")
            .expect("local remove");
        assert_eq!(store.active_migration_pin_count(SystemTime::now()), 0);
        assert!(
            store
                .load_local_manifest_bytes("sb-mig", "cp-mig-1")
                .expect("check local")
                .is_none()
        );
        assert!(
            remote.fetch_manifest("sb-mig", "cp-mig-1").is_ok(),
            "remove_checkpoint_local_only must never delete remote manifests"
        );

        // Expired migration pin is swept automatically during GC (no orphaned pins).
        let commit2 = store
            .commit_checkpoint_local_only_with_compat(
                "sb-mig",
                "cp-mig-expired",
                &base_ref.digest,
                &rootfs,
                &vmstate,
                &mem,
                None,
            )
            .expect("commit2");
        let digests2: Vec<Digest> = manifest_digests(&commit2.manifest).into_iter().collect();
        store
            .pin_migration_checkpoint(
                "sb-mig",
                "cp-mig-expired",
                &digests2,
                Duration::from_secs(5),
            )
            .expect("pin2");
        let future = SystemTime::now() + Duration::from_secs(60);
        let gc_after_expiry = store.gc(future).expect("gc expired");
        assert_eq!(store.active_migration_pin_count(future), 0);
        assert!(
            store
                .load_local_manifest_bytes("sb-mig", "cp-mig-expired")
                .expect("manifest swept")
                .is_none()
        );
        assert!(gc_after_expiry.deleted_blobs >= 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn disk_only_checkpoint_prepare_skips_vm_state_and_memory_fetches() {
        use std::sync::Mutex as StdMutex;

        #[derive(Debug)]
        struct RecordingBackend {
            inner: Arc<dyn ArtifactBackend>,
            fetched_blobs: Arc<StdMutex<Vec<Digest>>>,
        }

        impl ArtifactBackend for RecordingBackend {
            fn publish_blob(
                &self,
                digest: &Digest,
                source: &Path,
            ) -> Result<BlobRef, StorageError> {
                self.inner.publish_blob(digest, source)
            }
            fn publish_manifest(&self, manifest: &CheckpointManifest) -> Result<(), StorageError> {
                self.inner.publish_manifest(manifest)
            }
            fn publish_checkpoint(
                &self,
                manifest: &CheckpointManifest,
                blobs: &[BlobUpload],
            ) -> Result<(), StorageError> {
                self.inner.publish_checkpoint(manifest, blobs)
            }
            fn fetch_blob(
                &self,
                digest: &Digest,
                destination: &Path,
            ) -> Result<BlobRef, StorageError> {
                self.fetched_blobs.lock().unwrap().push(digest.clone());
                self.inner.fetch_blob(digest, destination)
            }
            fn fetch_manifest(
                &self,
                sandbox_id: &str,
                checkpoint_id: &str,
            ) -> Result<CheckpointManifest, StorageError> {
                self.inner.fetch_manifest(sandbox_id, checkpoint_id)
            }
            fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
                self.inner.list_manifests()
            }
            fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
                self.inner.list_blobs()
            }
            fn remove_manifest(
                &self,
                sandbox_id: &str,
                checkpoint_id: &str,
            ) -> Result<(), StorageError> {
                self.inner.remove_manifest(sandbox_id, checkpoint_id)
            }
            fn remove_blob(&self, digest: &Digest) -> Result<(), StorageError> {
                self.inner.remove_blob(digest)
            }
            fn supports_range_fetch(&self) -> bool {
                self.inner.supports_range_fetch()
            }
            fn fetch_blob_range(
                &self,
                digest: &Digest,
                offset: u64,
                length: u64,
            ) -> Result<Vec<u8>, StorageError> {
                self.inner.fetch_blob_range(digest, offset, length)
            }
            fn publish_raw_blob(
                &self,
                digest: &Digest,
                source: &Path,
                expected_bytes: u64,
            ) -> Result<BlobRef, StorageError> {
                self.inner.publish_raw_blob(digest, source, expected_bytes)
            }
            fn publish_rootfs_chunk_index(
                &self,
                index: &RootfsChunkIndex,
            ) -> Result<(), StorageError> {
                self.inner.publish_rootfs_chunk_index(index)
            }
            fn fetch_rootfs_chunk_index(
                &self,
                rootfs_digest: &Digest,
            ) -> Result<Option<RootfsChunkIndex>, StorageError> {
                self.inner.fetch_rootfs_chunk_index(rootfs_digest)
            }
            fn list_rootfs_chunk_indices(&self) -> Result<Vec<RootfsChunkIndex>, StorageError> {
                self.inner.list_rootfs_chunk_indices()
            }
        }

        let dir = TestDirectory::new("disk-only-restore");
        let remote_root = dir.path.join("remote");
        let node1_root = dir.path.join("node1");
        let node2_root = dir.path.join("node2");
        let raw_obj = FilesystemObjectStore::new(&remote_root);
        let inner_remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(raw_obj));
        let fetched = Arc::new(StdMutex::new(Vec::new()));
        let remote: Arc<dyn ArtifactBackend> = Arc::new(RecordingBackend {
            inner: inner_remote,
            fetched_blobs: Arc::clone(&fetched),
        });

        let store1 = LayerStore::with_backend(
            &node1_root,
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_chunked_lazy_rootfs(true)
        .with_rootfs_chunk_min_bytes(4096);

        let base_file = dir.path.join("base.ext4");
        let base_bytes = vec![0x33_u8; 512 * 1024];
        fs::write(&base_file, &base_bytes).expect("write base");
        let base_ref = store1.put_file(&base_file).expect("put base");

        let mut writable_bytes = base_bytes.clone();
        writable_bytes[8192..8208].copy_from_slice(b"DISK-ONLY-DELTA!");
        let writable_file = dir.path.join("writable.ext4");
        fs::write(&writable_file, &writable_bytes).expect("write writable");
        let vmstate_file = dir.path.join("vmstate.bin");
        fs::write(&vmstate_file, vec![0xAA_u8; 32 * 1024]).expect("write vmstate");
        let mem_file = dir.path.join("mem.bin");
        fs::write(&mem_file, vec![0xBB_u8; 256 * 1024]).expect("write mem");

        let manifest = store1
            .commit_checkpoint(
                "sb-src",
                "cp-disk-1",
                &base_ref.digest,
                &writable_file,
                &vmstate_file,
                &mem_file,
            )
            .expect("commit");
        assert!(manifest.writable_delta.is_some());

        // Cold node 2: disk-only restore with `allow_lazy_rootfs = false` (materialized)
        // must fetch ONLY rootfs + delta, NEVER vm_state or memory!
        fetched.lock().unwrap().clear();
        let store2 = LayerStore::with_backend(
            &node2_root,
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_chunked_lazy_rootfs(true)
        .with_rootfs_chunk_min_bytes(4096);

        let prepared = store2
            .prepare_checkpoint_disk_only("sb-dst", "sb-src", "cp-disk-1", false)
            .expect("prepare disk only");
        let fetched_digests = fetched.lock().unwrap().clone();
        assert!(
            !fetched_digests.contains(&manifest.vm_state.digest),
            "disk-only restore must NEVER fetch vm_state"
        );
        assert!(
            !fetched_digests.contains(&manifest.memory.digest),
            "disk-only restore must NEVER fetch memory"
        );
        if let Some(chunk_idx) = &manifest.memory_chunk_index {
            assert!(
                !fetched_digests.contains(&chunk_idx.chunked_blob.digest),
                "disk-only restore must NEVER fetch chunked memory"
            );
        }
        let restored_bytes = fs::read(&prepared.writable_rootfs).expect("read restored");
        assert_eq!(restored_bytes, writable_bytes);
        store2
            .abort_prepared_disk_restore(&prepared)
            .expect("abort");

        // Cold node 3 with `allow_lazy_rootfs = true`: defers downloading the
        // entire base rootfs too (opens LazyChunkedRootfs + fetches only delta).
        let node3_root = dir.path.join("node3");
        fetched.lock().unwrap().clear();
        let store3 = LayerStore::with_backend(
            &node3_root,
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_chunked_lazy_rootfs(true)
        .with_rootfs_chunk_min_bytes(4096);
        let prepared_lazy = store3
            .prepare_checkpoint_disk_only("sb-dst-lazy", "sb-src", "cp-disk-1", true)
            .expect("prepare lazy disk only");
        assert!(prepared_lazy.lazy_rootfs.is_some());
        let fetched_lazy = fetched.lock().unwrap().clone();
        assert!(!fetched_lazy.contains(&manifest.base_layer.digest));
        assert!(!fetched_lazy.contains(&manifest.vm_state.digest));
        assert!(!fetched_lazy.contains(&manifest.memory.digest));
        store3
            .abort_prepared_disk_restore(&prepared_lazy)
            .expect("abort lazy");
    }

    #[test]
    fn commit_object_refreshes_mtime_and_gc_retains_template_protected_digests() {
        let dir = TestDirectory::new("gc-mtime-template");
        let store = LayerStore::with_config(
            &dir.path,
            LayerStoreConfig {
                hot_cache_capacity_bytes: 1024 * 1024,
                warm_cache_capacity_bytes: 1024 * 1024,
                gc_grace: Duration::from_secs(60),
            },
        );
        let blob1 = store.put_bytes(b"resurrected-blob").expect("put blob1");
        let blob2 = store.put_bytes(b"template-blob").expect("put blob2");
        store.mark_template_protected(std::slice::from_ref(&blob2.digest));

        let old_time = SystemTime::now() - Duration::from_secs(3600);
        for digest in [&blob1.digest, &blob2.digest] {
            let f = OpenOptions::new()
                .write(true)
                .open(store.object_path(digest))
                .expect("open cas object");
            f.set_modified(old_time).expect("backdate mtime");
        }

        // Deduplicating an existing CAS object via `commit_object` refreshes its mtime.
        let temp = dir.path.join("dup.tmp");
        fs::write(&temp, b"resurrected-blob").expect("write temp");
        LayerStore::commit_object(&temp, &store.object_path(&blob1.digest))
            .expect("commit_object dedup");
        assert!(!temp.exists());

        let report = store.gc(SystemTime::now()).expect("gc");
        assert_eq!(report.deleted_blobs, 0);
        assert!(store.has_local_blob(&blob1.digest));
        assert!(store.has_local_blob(&blob2.digest));
    }

    #[test]
    fn enforce_cache_capacity_protects_readonly_peer_store_and_local_only_manifests() {
        let dir = TestDirectory::new("cache-cap-protection");
        let tiny_cfg = LayerStoreConfig {
            hot_cache_capacity_bytes: 4096,
            warm_cache_capacity_bytes: 4096,
            gc_grace: Duration::from_secs(60),
        };
        let old_time = SystemTime::now() - Duration::from_secs(60);

        // 1) Read-only PeerFallbackBackend (`remote = None`, `has_remote() == false`):
        // warm cache eviction must NEVER delete canonical `objects/sha256/*`.
        let peer_only: Arc<dyn ArtifactBackend> = Arc::new(PeerFallbackBackend::new(
            None,
            PeerHintDirectory::new(8),
            PeerClientConfig::default(),
        ));
        let peer_store =
            LayerStore::with_backend(dir.path.join("peer-node"), tiny_cfg.clone(), peer_only);
        assert!(!peer_store.has_remote());
        let first = peer_store
            .put_bytes(&vec![0x11_u8; 3072])
            .expect("put first");
        let second = peer_store
            .put_bytes(&vec![0x22_u8; 3072])
            .expect("put second");
        let warm_first = peer_store.cache_path(CacheTier::Warm, &first.digest);
        if let Ok(f) = OpenOptions::new().write(true).open(&warm_first) {
            let _ = f.set_modified(old_time);
        }
        let _third = peer_store
            .put_bytes(&vec![0x33_u8; 3072])
            .expect("put third");
        assert!(
            peer_store.has_local_blob(&first.digest),
            "read-only peer backend must never delete canonical local CAS blobs"
        );
        assert!(peer_store.has_local_blob(&second.digest));

        // 2) Writable remote backend with a `publish_remote = false` local-only checkpoint:
        // cache eviction must never delete blobs owned by local-only manifests.
        let remote_obj = FilesystemObjectStore::new(dir.path.join("remote-obj"));
        let remote_backend: Arc<dyn ArtifactBackend> =
            Arc::new(ObjectArtifactBackend::new(remote_obj));
        let local_store =
            LayerStore::with_backend(dir.path.join("local-only-node"), tiny_cfg, remote_backend);
        let base_file = dir.path.join("base.ext4");
        let rw_file = dir.path.join("rw.ext4");
        let vm_file = dir.path.join("vm.snap");
        let mem_file = dir.path.join("mem.bin");
        fs::write(&base_file, vec![0x41_u8; 4096]).expect("base");
        fs::write(&rw_file, vec![0x42_u8; 4096]).expect("rw");
        fs::write(&vm_file, vec![0x43_u8; 4096]).expect("vm");
        fs::write(&mem_file, vec![0x44_u8; 4096]).expect("mem");
        let base = local_store
            .put_file_local_only(&base_file)
            .expect("put base");
        let local_commit = local_store
            .commit_checkpoint_local_only_with_compat(
                "sb-local-only",
                "cp-1",
                &base.digest,
                &rw_file,
                &vm_file,
                &mem_file,
                None,
            )
            .expect("commit local only");

        // Age warm cache entries past `in_flight_cutoff` and flood cache with remote blobs.
        let warm_dir = dir.path.join("local-only-node/cache/warm/sha256");
        for idx in 0..4_u8 {
            let _ = local_store
                .put_bytes(&vec![0x80 + idx; 4096])
                .expect("put flood");
            if let Ok(entries) = fs::read_dir(&warm_dir) {
                for entry in entries.flatten() {
                    if let Ok(f) = OpenOptions::new().write(true).open(entry.path()) {
                        let _ = f.set_modified(old_time);
                    }
                }
            }
        }
        for digest in manifest_digests(&local_commit.manifest) {
            assert!(
                local_store.has_local_blob(&digest),
                "local-only checkpoint blob {digest} must survive cache eviction"
            );
        }
    }

    #[test]
    fn compressed_stream_upload_propagates_producer_error_without_committing_empty_object() {
        #[derive(Clone, Debug, Default)]
        struct StreamingCaptureStore {
            committed: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        }

        impl ObjectStore for StreamingCaptureStore {
            fn contains(&self, key: &str) -> Result<bool, StorageError> {
                Ok(self.committed.lock().expect("lock").contains_key(key))
            }

            fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
                let bytes = fs::read(source).map_err(StorageError::Io)?;
                let len = bytes.len() as u64;
                self.committed
                    .lock()
                    .expect("lock")
                    .insert(key.to_owned(), bytes);
                Ok(len)
            }

            fn supports_streaming_put(&self) -> bool {
                true
            }

            fn put_reader(
                &self,
                key: &str,
                mut reader: Box<dyn Read + Send>,
            ) -> Result<u64, StorageError> {
                let mut out = Vec::new();
                let n = io::copy(&mut reader, &mut out).map_err(StorageError::Io)?;
                self.committed
                    .lock()
                    .expect("lock")
                    .insert(key.to_owned(), out);
                Ok(n)
            }

            fn get(&self, _key: &str, _destination: &Path) -> Result<u64, StorageError> {
                Err(StorageError::ObjectNotFound("unsupported".into()))
            }

            fn delete(&self, _key: &str) -> Result<(), StorageError> {
                Ok(())
            }

            fn list(&self, _prefix: &str) -> Result<Vec<String>, StorageError> {
                Ok(Vec::new())
            }
        }

        let dir = TestDirectory::new("compressed-stream-err");
        let capture = StreamingCaptureStore::default();
        let store = CompressedObjectStore::with_min_bytes_and_level(capture.clone(), 1, 1);
        let missing = dir.path.join("does-not-exist.bin");
        let err = store
            .put_compressed_stream("zstd/blobs/sha256/missing", &missing)
            .expect_err("missing source must error");
        assert!(matches!(err, StorageError::Io(_)));
        assert!(
            capture.committed.lock().expect("lock").is_empty(),
            "streaming sink must NOT observe clean EOF and commit a 0-byte corrupt object"
        );
    }

    #[test]
    fn publish_local_checkpoint_to_remote_uploads_chunked_memory_raw_under_compressed_store() {
        let dir = TestDirectory::new("publish-local-raw-chunk");
        let fs_store = FilesystemObjectStore::new(dir.path.join("remote"));
        let compressed = CompressedObjectStore::with_min_bytes_and_level(fs_store, 1, 1);
        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(compressed));
        let store = LayerStore::with_backend(
            dir.path.join("local"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_chunked_lazy_memory(true);

        let base_file = dir.path.join("base.ext4");
        let rw_file = dir.path.join("rw.ext4");
        let vm_file = dir.path.join("vm.snap");
        let mem_file = dir.path.join("mem.bin");
        fs::write(&base_file, vec![0x11_u8; 8192]).expect("base");
        fs::write(&rw_file, vec![0x22_u8; 8192]).expect("rw");
        fs::write(&vm_file, b"vmstate-bytes").expect("vm");
        let mut mem_bytes = vec![0_u8; 64 * 1024];
        mem_bytes[0..256].fill(0xCD);
        fs::write(&mem_file, &mem_bytes).expect("mem");

        let base = store.put_file_local_only(&base_file).expect("put base");
        let manifest = store
            .commit_checkpoint_with_options(
                "sb-promote",
                "cp-1",
                &base.digest,
                &rw_file,
                &vm_file,
                &mem_file,
                None,
                false,
            )
            .expect("commit local only");
        let chunk_idx = manifest
            .memory_chunk_index
            .as_ref()
            .expect("memory chunk index built");

        assert!(
            store
                .publish_local_checkpoint_to_remote("sb-promote", "cp-1")
                .expect("promote to remote")
        );
        // Range-GET on the chunked memory blob MUST succeed under CompressedObjectStore
        // (proving it was uploaded with `raw_transport: true`).
        let range_len = chunk_idx.chunked_blob.bytes.min(16);
        assert!(range_len > 0);
        let range = remote
            .fetch_blob_range(&chunk_idx.chunked_blob.digest, 0, range_len)
            .expect("range get raw chunked blob");
        assert_eq!(range.len() as u64, range_len);
    }

    #[test]
    fn gc_guard_token_prevents_deleting_another_owners_lockfile() {
        let dir = TestDirectory::new("gc-guard-token");
        let flag = AtomicBool::new(false);
        let guard =
            GcGuard::try_acquire(&flag, &dir.path, Duration::from_secs(60)).expect("acquire");
        let marker = dir.path.join("gc.active");
        assert!(marker.is_file());
        // Simulate another live process taking over the lockfile with its own token.
        fs::write(&marker, b"other-live-owner-token").expect("overwrite token");
        drop(guard);
        assert_eq!(
            fs::read(&marker).expect("lockfile preserved"),
            b"other-live-owner-token"
        );
    }

    #[test]
    fn concurrent_pin_calls_for_same_owner_preserve_all_digests() {
        let dir = TestDirectory::new("concurrent-pin-rmw");
        let store = LayerStore::new(&dir.path);
        let digests: Vec<Digest> = (0..16_u8)
            .map(|i| store.put_bytes(&[i; 64]).expect("put").digest)
            .collect();

        let mut handles = Vec::new();
        for chunk in digests.chunks(2) {
            let s = store.clone();
            let pair = chunk.to_vec();
            handles.push(thread::spawn(move || {
                for digest in pair {
                    s.pin("shared-owner", &digest).expect("pin");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("join");
        }
        let persisted: BTreeSet<Digest> =
            serde_json::from_slice(&fs::read(store.pin_path("shared-owner")).expect("read pins"))
                .expect("parse pins");
        for digest in &digests {
            assert!(
                persisted.contains(digest),
                "concurrent pin lost digest {digest}"
            );
        }
    }

    #[test]
    fn object_artifact_backend_cleans_up_staging_lease_on_failed_publish() {
        let dir = TestDirectory::new("staging-lease-cleanup");
        let obj = FilesystemObjectStore::new(dir.path.join("remote"));
        let backend = ObjectArtifactBackend::new(obj);
        let dummy = BlobRef {
            digest: Digest::from_bytes(b"dummy"),
            bytes: 5,
        };
        let manifest = CheckpointManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            sandbox_id: "sb-fail".to_owned(),
            checkpoint_id: "cp-fail".to_owned(),
            base_layer: dummy.clone(),
            writable_layer: dummy.clone(),
            writable_delta: None,
            vm_state: dummy.clone(),
            memory: dummy.clone(),
            memory_chunk_index: None,
            memory_layers: Vec::new(),
            working_set: None,
            runtime_compat: None,
            created_at_unix_ms: 1,
        };
        let missing_upload = BlobUpload {
            digest: dummy.digest,
            source: dir.path.join("missing.bin"),
            bytes: 5,
            precompressed_source: None,
            precompression_attempted: false,
            raw_transport: false,
        };
        assert!(
            backend
                .publish_checkpoint(&manifest, &[missing_upload])
                .is_err()
        );
        assert!(
            backend
                .list_pending_manifests()
                .expect("list pending")
                .is_empty(),
            "failed publish_checkpoint must clean up remote staging lease"
        );
    }

    #[test]
    fn publish_local_blob_remote_replicates_local_only_blob_to_peer_node() {
        let dir = TestDirectory::new("publish-local-blob-remote");
        let remote_root = dir.path.join("remote");
        let node1_root = dir.path.join("node1");
        let node2_root = dir.path.join("node2");

        let raw_obj = FilesystemObjectStore::new(&remote_root);
        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(raw_obj));

        let local_only_store = LayerStore::new(dir.path.join("local-only"));
        let sample = dir.path.join("sample.tar");
        fs::write(&sample, b"hello-async-cas-writeback").expect("write sample");
        let local_ref = local_only_store
            .put_file_local_only(&sample)
            .expect("put local only");
        assert!(
            !local_only_store
                .publish_local_blob_remote(&local_ref.digest)
                .expect("local-only publish returns false")
        );

        let store1 = LayerStore::with_backend(
            &node1_root,
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );
        let store2 = LayerStore::with_backend(
            &node2_root,
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );

        let blob = store1
            .put_file_local_only(&sample)
            .expect("commit local only on node1");
        // Not yet in remote so peer node2 cannot fetch it yet.
        assert!(store2.ensure_blob_local(&blob.digest).is_err());

        // Async worker publishes local blob to remote.
        assert!(
            store1
                .publish_local_blob_remote(&blob.digest)
                .expect("publish local blob remote")
        );

        // Peer node2 can now hydrate the verified blob from remote.
        let (_peer_ref, peer_path) = store2
            .ensure_blob_local(&blob.digest)
            .expect("peer hydrate after remote publish");
        assert_eq!(
            fs::read(peer_path).expect("read peer blob"),
            b"hello-async-cas-writeback"
        );
    }
}
