//! Tier-2 Immutable Striped Write-Back `LoadingCache` (`R = 1` default + `R = 2/3` Chained
//! Pipeline Write `[N1 -> N2 -> N3]` + Post-OSS Replica Pruning + Dirty Pin Non-Eviction +
//! Crash-Safe WAL + Orphan `.tmp.<nonce>` TTL Sweeper, Issue #148, ADR-023).
//!
//! Architectural separation ("Storage PD Disaggregation"):
//! - Mutable 4 KiB random-write POSIX (`ext4` / `sqlite` / `git`) lives strictly on `#121`
//!   `mabox-wal` (fixed-shard `NVMe` quorum WAL).
//! - Immutable 4–16 MiB content-addressed chunks (Spot preemption dumps, GPU VRAM checkpoints,
//!   1→50 cross-host Fork fan-out blobs) stream straight into this Tier-2 `NVMe` write-back ring
//!   with ZERO CRAQ `clean/dirty` state machine and ZERO FDB Chain Table metadata coordination.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime};

use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::checkpoint::tier2_writeback::{
    Tier2ChunkPhase, Tier2WriteBackEvent, Tier2WriteBackFsm, Tier2WriteBackState,
    WriteBackReplication, evaluate_chain_quorum_ack, evaluate_replica_prune_guard,
    evaluate_writeback_eviction_guard, is_orphan_temp_sweep_eligible,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};

use crate::peer::{CacheNodeEndpoint, PeerHintDirectory, normalize_peer_url};
use crate::{ArtifactBackend, Digest, LayerStore, Sha256, StorageError, hex_encode};

/// Default immutable stripe chunk size (4 MiB).
pub const DEFAULT_TIER2_WRITEBACK_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Minimum allowed stripe chunk size (64 KiB).
pub const MIN_TIER2_WRITEBACK_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum allowed stripe chunk size (16 MiB) for [`Tier2WriteBackClient`] striping.
pub const MAX_TIER2_WRITEBACK_CHUNK_BYTES: usize = 16 * 1024 * 1024;
/// Maximum allowed single streamed CAS blob size (16 GiB) accepted by [`Tier2WriteBackStore`]
/// (streamed in constant `64 KiB` RAM chunks directly to `.tmp.<nonce>` on `NVMe`).
pub const MAX_TIER2_WRITEBACK_BLOB_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Default parallel OSS/R2 archiver workers per Tier-2 `CacheOnly` node.
pub const DEFAULT_TIER2_ARCHIVER_CONCURRENCY: usize = 4;
/// Default orphan `.tmp.<nonce>` TTL before background cleanup.
pub const DEFAULT_TIER2_TEMP_ORPHAN_TTL: Duration = Duration::from_secs(60);
/// Default compute-side parallel stripe upload/download concurrency.
pub const DEFAULT_TIER2_CLIENT_CONCURRENCY: usize = 8;

const STREAM_BUF_BYTES: usize = 64 * 1024;
const MAX_HTTP_RESPONSE_HEADER_BYTES: usize = 16 * 1024;
const WRITEBACK_PINS_WAL_FILE: &str = "writeback-pins.jsonl";

/// Header carrying downstream chain peers (`http://n2:9443,http://n3:9443`) for `R = 2/3`.
pub const HEADER_CHAIN_NEXT: &str = "X-Mabox-Chain-Next";
/// Header carrying requested replication factor (`1`, `2`, or `3`).
pub const HEADER_REPLICATION: &str = "X-Mabox-Replication";
/// Header carrying whether the peer is a secondary chain replica (`replica`) vs chain head (`head`).
pub const HEADER_CHAIN_ROLE: &str = "X-Mabox-Chain-Role";
/// Header returned on `201 Created` reporting committed chain replica count.
pub const HEADER_REPLICAS_COMMITTED: &str = "X-Mabox-Replicas-Committed";
/// Header required on `DELETE /v1/peer/writeback/replicas/{digest}` asserting OSS archival confirmation.
pub const HEADER_OSS_ARCHIVED: &str = "X-Mabox-Oss-Archived";

/// Optional ILVM runtime trace recorder emitting `ilvm trace-check` JSONL lines against
/// `formal/ilvm/tier2_writeback.ilvm`.
#[derive(Clone, Debug, Default)]
pub struct Tier2TraceRecorder {
    lines: Arc<Mutex<Vec<String>>>,
}

impl Tier2TraceRecorder {
    /// Creates an empty trace recorder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends one raw JSONL event line.
    pub fn record_line(&self, line: String) {
        let mut guard = self
            .lines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push(line);
    }

    /// Records `{"kind":"start","flow":"..."}`.
    pub fn record_start(&self, flow: &str) {
        self.record_line(format!(r#"{{"kind":"start","flow":"{flow}"}}"#));
    }

    /// Records `{"kind":"effect_ok","effect":"..."}`.
    pub fn record_effect_ok(&self, effect: &str) {
        self.record_line(format!(r#"{{"kind":"effect_ok","effect":"{effect}"}}"#));
    }

    /// Records `{"kind":"effect_rejected","effect":"..."}`.
    pub fn record_effect_rejected(&self, effect: &str) {
        self.record_line(format!(
            r#"{{"kind":"effect_rejected","effect":"{effect}"}}"#
        ));
    }

    /// Exports all recorded lines as a newline-terminated JSONL string.
    #[must_use]
    pub fn to_jsonl(&self) -> String {
        let guard = self
            .lines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_empty() {
            return String::new();
        }
        let mut out = guard.join("\n");
        out.push('\n');
        out
    }
}

/// Configuration for a Tier-2 `CacheOnly` node's [`Tier2WriteBackStore`].
#[derive(Clone, Debug)]
pub struct Tier2WriteBackConfig {
    /// Default replication policy (`Single` `R=1` or `Chained { replicas: 2..=3 }`).
    pub default_replication: WriteBackReplication,
    /// Number of parallel OSS/R2 archival worker threads on this Tier-2 node.
    pub archiver_concurrency: usize,
    /// TTL before abandoned `.tmp.<nonce>` partial-write blobs are swept.
    pub temp_orphan_ttl: Duration,
    /// Optional cap on unarchived dirty-pinned bytes on this node (`None` = bounded only by `NVMe`).
    pub max_dirty_pin_bytes: Option<u64>,
    /// When `true` (default), publishes raw immutable chunks to OSS/R2 so `206 Range` works too.
    pub raw_oss_publish: bool,
    /// Optional Bearer token used when forwarding chained writes or post-OSS prune `DELETE`s.
    pub peer_auth_token: Option<String>,
    /// Optional `rustls` client configuration for `https://` intra-cluster forwarding/pruning.
    pub tls_client_config: Option<Arc<ClientConfig>>,
    /// TCP connect + I/O timeout for downstream chain forwarding and post-OSS replica pruning.
    pub io_timeout: Duration,
    /// When `true`, background archiver workers automatically upload dirty-pinned chain-head chunks.
    pub auto_archive_enabled: bool,
    /// Optional ILVM runtime trace recorder for formal trace validation.
    pub trace_recorder: Option<Tier2TraceRecorder>,
}

impl Default for Tier2WriteBackConfig {
    fn default() -> Self {
        Self {
            default_replication: WriteBackReplication::Single,
            archiver_concurrency: DEFAULT_TIER2_ARCHIVER_CONCURRENCY,
            temp_orphan_ttl: DEFAULT_TIER2_TEMP_ORPHAN_TTL,
            max_dirty_pin_bytes: None,
            raw_oss_publish: true,
            peer_auth_token: None,
            tls_client_config: None,
            io_timeout: Duration::from_secs(30),
            auto_archive_enabled: true,
            trace_recorder: None,
        }
    }
}

/// Metrics snapshot for a Tier-2 [`Tier2WriteBackStore`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Tier2WriteBackMetricsSnapshot {
    pub chunks_committed: u64,
    pub bytes_committed: u64,
    pub chain_forwards: u64,
    pub digest_mismatches_rejected: u64,
    pub dirty_pinned_chunks: u64,
    pub dirty_pinned_bytes: u64,
    pub chunks_archived_oss: u64,
    pub replicas_pruned: u64,
    pub prune_rejected_before_oss: u64,
    pub orphan_temps_swept: u64,
}

#[derive(Debug, Default)]
struct Tier2WriteBackMetrics {
    chunks_committed: AtomicU64,
    bytes_committed: AtomicU64,
    chain_forwards: AtomicU64,
    digest_mismatches_rejected: AtomicU64,
    chunks_archived_oss: AtomicU64,
    replicas_pruned: AtomicU64,
    prune_rejected_before_oss: AtomicU64,
    orphan_temps_swept: AtomicU64,
}

/// Error returned by Tier-2 write-back ingestion and replica pruning handlers.
#[derive(Debug)]
pub enum WriteBackError {
    /// Client sent invalid digest, length mismatch, or SHA-256 checksum mismatch (`400`).
    BadRequest(String),
    /// Node reached `max_dirty_pin_bytes` backpressure ceiling (`507`).
    InsufficientStorage(String),
    /// Replica prune rejected because OSS archival has not been confirmed (`409`).
    Conflict(String),
    /// Downstream chain peer failed during `R = 2/3` pipelined forwarding (`502`).
    BadGateway(String),
    /// Local `NVMe` / WAL I/O failure (`500`).
    Internal(String),
}

impl fmt::Display for WriteBackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(m)
            | Self::InsufficientStorage(m)
            | Self::Conflict(m)
            | Self::BadGateway(m)
            | Self::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for WriteBackError {}

impl WriteBackError {
    /// Maps this error to its HTTP status code and reason phrase.
    #[must_use]
    pub const fn http_status(&self) -> (u16, &'static str) {
        match self {
            Self::BadRequest(_) => (400, "Bad Request"),
            Self::Conflict(_) => (409, "Conflict"),
            Self::InsufficientStorage(_) => (507, "Insufficient Storage"),
            Self::BadGateway(_) => (502, "Bad Gateway"),
            Self::Internal(_) => (500, "Internal Server Error"),
        }
    }
}

/// Result of accepting a `PUT /v1/peer/writeback/blobs/{digest}` chunk on a Tier-2 node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WriteBackAcceptReceipt {
    pub digest: Digest,
    pub bytes: u64,
    pub replicas_committed: u8,
    pub idempotent_hit: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum WriteBackWalEntry {
    Pin {
        digest: String,
        bytes: u64,
        replicas: u8,
        is_chain_head: bool,
        extra_replica_peers: Vec<String>,
    },
    Clean {
        digest: String,
    },
    Pruned {
        digest: String,
    },
}

#[derive(Clone, Debug)]
struct ManagedChunkRecord {
    fsm: Tier2WriteBackState,
    is_chain_head: bool,
    extra_replica_peers: Vec<String>,
    archived_by_local: bool,
}

#[derive(Default)]
struct DedupDigestQueue {
    pending: VecDeque<Digest>,
    in_queue: BTreeSet<Digest>,
}

impl DedupDigestQueue {
    fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    fn push_unique(&mut self, digest: Digest) -> bool {
        if !self.in_queue.insert(digest.clone()) {
            return false;
        }
        self.pending.push_back(digest);
        true
    }

    fn pop(&mut self) -> Option<Digest> {
        let next = self.pending.pop_front()?;
        self.in_queue.remove(&next);
        Some(next)
    }
}

/// Explicit lifecycle enum for the Tier-2 background archiver work queue.
/// Prevents enqueues once draining/closed and frees queue storage on close.
enum ArchiveQueue {
    Running(DedupDigestQueue),
    Draining(DedupDigestQueue),
    Closed,
}

impl ArchiveQueue {
    fn new() -> Self {
        Self::Running(DedupDigestQueue::default())
    }

    fn enqueue(&mut self, digest: Digest) -> bool {
        match self {
            Self::Running(q) => q.push_unique(digest),
            Self::Draining(_) | Self::Closed => false,
        }
    }

    fn begin_shutdown(&mut self) {
        let current = std::mem::replace(self, Self::Closed);
        *self = match current {
            Self::Running(q) | Self::Draining(q) if !q.is_empty() => Self::Draining(q),
            Self::Running(_) | Self::Draining(_) | Self::Closed => Self::Closed,
        };
    }

    fn should_wait(&self) -> bool {
        matches!(self, Self::Running(q) if q.is_empty())
    }

    fn pop_next(&mut self) -> Option<Digest> {
        match self {
            Self::Running(q) => q.pop(),
            Self::Draining(q) => {
                let next = q.pop();
                if q.is_empty() {
                    *self = Self::Closed;
                }
                next
            }
            Self::Closed => None,
        }
    }
}

/// Node-local Tier-2 `NVMe` write-back store attached to `PeerServerConfig::writeback_store`
/// when `allow_writeback == true` on `NodeRole::CacheOnly` nodes.
pub struct Tier2WriteBackStore {
    storage: Arc<LayerStore>,
    config: Tier2WriteBackConfig,
    chunks: Mutex<BTreeMap<Digest, ManagedChunkRecord>>,
    inflight_cv: Condvar,
    wal_lock: Mutex<()>,
    active_temps: Mutex<BTreeSet<PathBuf>>,
    dirty_pinned_bytes: AtomicU64,
    temp_nonce_seq: AtomicU64,
    metrics: Tier2WriteBackMetrics,
    archive_queue: Mutex<ArchiveQueue>,
    archive_cv: Condvar,
    shutdown_flag: AtomicBool,
    workers: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl fmt::Debug for Tier2WriteBackStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tier2WriteBackStore")
            .field("root", &self.storage.root())
            .field(
                "dirty_pinned_bytes",
                &self.dirty_pinned_bytes.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

struct RecoveredWalRecord {
    bytes: u64,
    replicas: u8,
    is_chain_head: bool,
    extra_replica_peers: Vec<String>,
    is_clean: bool,
    is_pruned: bool,
}

struct ActiveStageGuard<'a> {
    store: &'a Tier2WriteBackStore,
    digest: Digest,
    temp_path: Option<PathBuf>,
    committed: bool,
}

impl Drop for ActiveStageGuard<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Some(ref p) = self.temp_path {
            let _ = fs::remove_file(p);
            self.store
                .active_temps
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(p);
        }
        let mut guard = self
            .store
            .chunks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(rec) = guard.get_mut(&self.digest)
            && let Ok(aborted) =
                Tier2WriteBackFsm::step(&rec.fsm, &Tier2WriteBackEvent::AbortTempWrite)
        {
            rec.fsm = aborted.state;
            if let Ok(expired) =
                Tier2WriteBackFsm::step(&rec.fsm, &Tier2WriteBackEvent::ExpireTempTtl)
                && let Ok(swept) = Tier2WriteBackFsm::step(
                    &expired.state,
                    &Tier2WriteBackEvent::SweepOrphanTemp {
                        target_gen: expired.state.active_temp_gen,
                    },
                )
            {
                rec.fsm = swept.state;
            }
        }
        self.store.inflight_cv.notify_all();
    }
}

impl Tier2WriteBackStore {
    /// Opens (or creates) a [`Tier2WriteBackStore`] over `storage`, replaying any unarchived
    /// dirty pins from `writeback-pins.jsonl` (`RPO = 0` crash recovery) and starting background
    /// parallel OSS/R2 archival workers.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if staging directory creation, WAL replay, or worker thread
    /// creation fails.
    pub fn open(
        storage: Arc<LayerStore>,
        config: Tier2WriteBackConfig,
    ) -> Result<Arc<Self>, StorageError> {
        let staging_dir = storage.writeback_staging_dir();
        fs::create_dir_all(&staging_dir).map_err(StorageError::Io)?;

        let store = Arc::new(Self {
            storage,
            config,
            chunks: Mutex::new(BTreeMap::new()),
            inflight_cv: Condvar::new(),
            wal_lock: Mutex::new(()),
            active_temps: Mutex::new(BTreeSet::new()),
            dirty_pinned_bytes: AtomicU64::new(0),
            temp_nonce_seq: AtomicU64::new(1),
            metrics: Tier2WriteBackMetrics::default(),
            archive_queue: Mutex::new(ArchiveQueue::new()),
            archive_cv: Condvar::new(),
            shutdown_flag: AtomicBool::new(false),
            workers: Mutex::new(Vec::new()),
        });

        let recovered_heads = store.replay_wal()?;

        if store.config.auto_archive_enabled && store.config.archiver_concurrency > 0 {
            let mut handles = Vec::with_capacity(store.config.archiver_concurrency);
            for idx in 0..store.config.archiver_concurrency {
                let worker_store = Arc::clone(&store);
                let handle = thread::Builder::new()
                    .name(format!("mabox-t2-archiver-{idx}"))
                    .spawn(move || worker_store.archiver_loop())
                    .map_err(StorageError::Io)?;
                handles.push(handle);
            }
            *store
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = handles;
        }

        for digest in recovered_heads {
            store.enqueue_archive(&digest);
        }

        Ok(store)
    }

    /// Gracefully stops background OSS/R2 archiver workers.
    pub fn shutdown(&self) {
        if self.shutdown_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        {
            let mut q = self
                .archive_queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            q.begin_shutdown();
            self.archive_cv.notify_all();
        }
        let handles = {
            let mut guard = self
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        for handle in handles {
            let _ = handle.join();
        }
    }

    fn wal_path(&self) -> PathBuf {
        self.storage.root().join(WRITEBACK_PINS_WAL_FILE)
    }

    fn append_wal_entry(&self, entry: &WriteBackWalEntry) -> Result<(), StorageError> {
        let _guard = self
            .wal_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut line = serde_json::to_string(entry).map_err(StorageError::Json)?;
        line.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.wal_path())
            .map_err(StorageError::Io)?;
        file.write_all(line.as_bytes()).map_err(StorageError::Io)?;
        file.sync_data().map_err(StorageError::Io)?;
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn replay_wal(&self) -> Result<Vec<Digest>, StorageError> {
        let path = self.wal_path();
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let file = File::open(&path).map_err(StorageError::Io)?;
        let reader = BufReader::new(file);

        let mut recovered: BTreeMap<Digest, RecoveredWalRecord> = BTreeMap::new();
        for line_res in reader.lines() {
            let Ok(line) = line_res else {
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<WriteBackWalEntry>(trimmed) else {
                // Ignore truncated trailing WAL line from abrupt crash.
                continue;
            };
            match entry {
                WriteBackWalEntry::Pin {
                    digest,
                    bytes,
                    replicas,
                    is_chain_head,
                    extra_replica_peers,
                } => {
                    if let Ok(d) = Digest::parse(digest) {
                        recovered.insert(
                            d,
                            RecoveredWalRecord {
                                bytes,
                                replicas: replicas.max(1),
                                is_chain_head,
                                extra_replica_peers,
                                is_clean: false,
                                is_pruned: false,
                            },
                        );
                    }
                }
                WriteBackWalEntry::Clean { digest } => {
                    if let Ok(d) = Digest::parse(digest)
                        && let Some(rec) = recovered.get_mut(&d)
                    {
                        rec.is_clean = true;
                    }
                }
                WriteBackWalEntry::Pruned { digest } => {
                    if let Ok(d) = Digest::parse(digest)
                        && let Some(rec) = recovered.get_mut(&d)
                    {
                        rec.is_clean = true;
                        rec.is_pruned = true;
                    }
                }
            }
        }

        let mut to_archive = Vec::new();
        let mut chunks_guard = self
            .chunks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (digest, rec) in recovered {
            if rec.is_pruned || !self.storage.has_local_object(&digest) {
                continue;
            }
            let replication = if rec.replicas > 1 {
                WriteBackReplication::Chained {
                    replicas: rec.replicas,
                }
            } else {
                WriteBackReplication::Single
            };
            let mut fsm = Tier2WriteBackState::new(replication);
            fsm =
                Tier2WriteBackFsm::step(&fsm, &Tier2WriteBackEvent::StageTemp { bytes: rec.bytes })
                    .map_err(|e| StorageError::Backend(e.to_owned()))?
                    .state;
            fsm = Tier2WriteBackFsm::step(
                &fsm,
                &Tier2WriteBackEvent::CommitVerified {
                    bytes: rec.bytes,
                    replicas_committed: rec.replicas,
                    digest_verified: true,
                },
            )
            .map_err(|e| StorageError::Backend(e.to_owned()))?
            .state;

            if rec.is_clean {
                fsm = Tier2WriteBackFsm::step(&fsm, &Tier2WriteBackEvent::ConfirmOssArchived)
                    .map_err(|e| StorageError::Backend(e.to_owned()))?
                    .state;
                chunks_guard.insert(
                    digest,
                    ManagedChunkRecord {
                        fsm,
                        is_chain_head: rec.is_chain_head,
                        extra_replica_peers: rec.extra_replica_peers,
                        archived_by_local: true,
                    },
                );
            } else {
                self.storage
                    .pin_upload_digests(std::slice::from_ref(&digest));
                self.dirty_pinned_bytes
                    .fetch_add(rec.bytes, Ordering::Relaxed);
                if rec.is_chain_head {
                    to_archive.push(digest.clone());
                }
                chunks_guard.insert(
                    digest,
                    ManagedChunkRecord {
                        fsm,
                        is_chain_head: rec.is_chain_head,
                        extra_replica_peers: rec.extra_replica_peers,
                        archived_by_local: false,
                    },
                );
            }
        }
        Ok(to_archive)
    }

    /// Returns a snapshot of write-back counters and dirty-pinned memory/NVMe usage.
    #[must_use]
    pub fn metrics(&self) -> Tier2WriteBackMetricsSnapshot {
        let dirty_pinned_chunks = self
            .chunks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .filter(|rec| rec.fsm.phase == Tier2ChunkPhase::DirtyPinned)
            .count() as u64;
        Tier2WriteBackMetricsSnapshot {
            chunks_committed: self.metrics.chunks_committed.load(Ordering::Relaxed),
            bytes_committed: self.metrics.bytes_committed.load(Ordering::Relaxed),
            chain_forwards: self.metrics.chain_forwards.load(Ordering::Relaxed),
            digest_mismatches_rejected: self
                .metrics
                .digest_mismatches_rejected
                .load(Ordering::Relaxed),
            dirty_pinned_chunks,
            dirty_pinned_bytes: self.dirty_pinned_bytes.load(Ordering::Relaxed),
            chunks_archived_oss: self.metrics.chunks_archived_oss.load(Ordering::Relaxed),
            replicas_pruned: self.metrics.replicas_pruned.load(Ordering::Relaxed),
            prune_rejected_before_oss: self
                .metrics
                .prune_rejected_before_oss
                .load(Ordering::Relaxed),
            orphan_temps_swept: self.metrics.orphan_temps_swept.load(Ordering::Relaxed),
        }
    }

    /// Returns the pure [`Tier2WriteBackState`] for `digest` if tracked on this Tier-2 node.
    #[must_use]
    pub fn chunk_state(&self, digest: &Digest) -> Option<Tier2WriteBackState> {
        self.chunks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(digest)
            .map(|rec| rec.fsm)
    }

    /// Returns `true` if `digest` is currently dirty-pinned on this Tier-2 node (unarchived).
    #[must_use]
    pub fn is_dirty_pinned(&self, digest: &Digest) -> bool {
        self.chunks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(digest)
            .is_some_and(|rec| rec.fsm.phase == Tier2ChunkPhase::DirtyPinned)
    }

    /// Validates whether `digest` may be evicted by cache-pressure LRU, delegating strictly
    /// to [`evaluate_writeback_eviction_guard`] (`INV-S20`, `RPO = 0`).
    ///
    /// # Errors
    ///
    /// Returns an error if `digest` is currently dirty-pinned or not yet archived to Layer-0 OSS.
    pub fn check_eviction_allowed(&self, digest: &Digest) -> Result<(), &'static str> {
        let guard = self
            .chunks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.get(digest) {
            Some(rec) => evaluate_writeback_eviction_guard(
                rec.fsm.phase == Tier2ChunkPhase::DirtyPinned,
                rec.fsm.oss_archived,
            ),
            None => Ok(()),
        }
    }

    /// Streams an incoming immutable chunk from `PUT /v1/peer/writeback/blobs/{digest}` into
    /// a `.tmp.<nonce>` staging blob, simultaneously pipelining to downstream `chain_next` peers
    /// (`[N1 -> N2 -> N3]`), verifies SHA-256 fail-closed, commits atomically into `LayerStore`,
    /// pins dirty (`RPO = 0`), persists to `writeback-pins.jsonl`, and enqueues parallel OSS archival.
    ///
    /// # Errors
    ///
    /// Returns [`WriteBackError`] on invalid chunk length, dirty-pin backpressure exhaustion,
    /// SHA-256 mismatch, downstream chain failure, or local `NVMe`/WAL I/O failure.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn accept_writeback_stream<R: Read>(
        &self,
        digest: &Digest,
        content_length: u64,
        replication: WriteBackReplication,
        chain_next: &[String],
        is_chain_head: bool,
        reader: &mut R,
    ) -> Result<WriteBackAcceptReceipt, WriteBackError> {
        if content_length == 0 {
            return Err(WriteBackError::BadRequest(
                "tier2 write-back chunk must be non-empty".to_owned(),
            ));
        }
        if content_length > MAX_TIER2_WRITEBACK_BLOB_BYTES {
            return Err(WriteBackError::BadRequest(format!(
                "tier2 write-back blob size {content_length} exceeds max {MAX_TIER2_WRITEBACK_BLOB_BYTES}"
            )));
        }

        if let Some(max_dirty) = self.config.max_dirty_pin_bytes {
            let current = self.dirty_pinned_bytes.load(Ordering::Relaxed);
            if current.saturating_add(content_length) > max_dirty {
                return Err(WriteBackError::InsufficientStorage(format!(
                    "tier2 dirty-pin ceiling reached ({current} + {content_length} > {max_dirty})"
                )));
            }
        }

        // Normalize downstream chain peer URLs up front.
        let mut normalized_chain = Vec::with_capacity(chain_next.len());
        for raw in chain_next {
            let Some(url) = normalize_peer_url(raw) else {
                return Err(WriteBackError::BadRequest(format!(
                    "invalid downstream chain peer URL: {raw}"
                )));
            };
            normalized_chain.push(url);
        }

        let target_replicas = if is_chain_head {
            replication.target_replicas()
        } else {
            1
        };
        let expected_chain_hops = usize::from(target_replicas.saturating_sub(1));
        if is_chain_head && normalized_chain.len() < expected_chain_hops {
            return Err(WriteBackError::BadRequest(format!(
                "chained replication R={target_replicas} requires {expected_chain_hops} downstream peers, got {}",
                normalized_chain.len()
            )));
        }

        if is_chain_head && let Some(rec) = &self.config.trace_recorder {
            rec.record_start("chained_write_r2");
        }

        // Coalesce concurrent PUTs for the exact same immutable digest (e.g. duplicate 4 MiB
        // zero/shared pages written concurrently) and fast-path already-committed digests.
        let (already_committed, staged_fsm_opt) = {
            let mut guard = self
                .chunks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            loop {
                if let Some(rec) = guard.get(digest) {
                    if rec.fsm.phase == Tier2ChunkPhase::TempWriting && rec.fsm.writer_active {
                        guard = self
                            .inflight_cv
                            .wait(guard)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        continue;
                    }
                    if matches!(
                        rec.fsm.phase,
                        Tier2ChunkPhase::DirtyPinned | Tier2ChunkPhase::CleanCached
                    ) && self.storage.has_local_object(digest)
                    {
                        break (Some(rec.fsm.replicas_committed), None);
                    }
                }
                // Drive Pure FSM: Absent -> TempWriting
                let local_replication = if is_chain_head {
                    replication
                } else {
                    WriteBackReplication::Single
                };
                let initial = guard
                    .get(digest)
                    .map_or_else(|| Tier2WriteBackState::new(local_replication), |r| r.fsm);
                let outcome = Tier2WriteBackFsm::step(
                    &initial,
                    &Tier2WriteBackEvent::StageTemp {
                        bytes: content_length,
                    },
                )
                .map_err(|e| WriteBackError::Conflict(e.to_owned()))?;
                guard.insert(
                    digest.clone(),
                    ManagedChunkRecord {
                        fsm: outcome.state,
                        is_chain_head,
                        extra_replica_peers: normalized_chain.clone(),
                        archived_by_local: false,
                    },
                );
                break (None, Some((local_replication, outcome.state)));
            }
        };

        if let Some(existing_replicas) = already_committed {
            // Still verify incoming stream integrity and drain body so HTTP keep-alive stays clean.
            let mut hasher = Sha256::new();
            let mut remaining = content_length;
            let mut buf = vec![0_u8; STREAM_BUF_BYTES];
            while remaining > 0 {
                let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
                let n = reader.read(&mut buf[..want]).map_err(|err| {
                    WriteBackError::BadRequest(format!("body read failed: {err}"))
                })?;
                if n == 0 {
                    return Err(WriteBackError::BadRequest(
                        "truncated write-back chunk body".to_owned(),
                    ));
                }
                hasher.update(&buf[..n]);
                remaining -= n as u64;
            }
            let actual = hex_encode(&hasher.finalize());
            if actual != digest.as_str() {
                self.metrics
                    .digest_mismatches_rejected
                    .fetch_add(1, Ordering::Relaxed);
                return Err(WriteBackError::BadRequest(format!(
                    "SHA-256 mismatch: expected {}, got {actual}",
                    digest.as_str()
                )));
            }
            return Ok(WriteBackAcceptReceipt {
                digest: digest.clone(),
                bytes: content_length,
                replicas_committed: existing_replicas,
                idempotent_hit: true,
            });
        }

        let Some((local_replication, staged_fsm)) = staged_fsm_opt else {
            return Err(WriteBackError::Internal(
                "missing staged writeback state".to_owned(),
            ));
        };

        let mut stage_guard = ActiveStageGuard {
            store: self,
            digest: digest.clone(),
            temp_path: None,
            committed: false,
        };

        let staging_dir = self.storage.writeback_staging_dir();
        fs::create_dir_all(&staging_dir)
            .map_err(|e| WriteBackError::Internal(format!("create staging dir failed: {e}")))?;
        let nonce = self.temp_nonce_seq.fetch_add(1, Ordering::Relaxed);
        let temp_path = staging_dir.join(format!(
            ".tmp.{}.{}.{}.{}",
            digest.as_str(),
            staged_fsm.active_temp_gen,
            std::process::id(),
            nonce
        ));
        {
            self.active_temps
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(temp_path.clone());
        }
        stage_guard.temp_path = Some(temp_path.clone());

        let stream_result = self.stream_verify_and_forward(
            digest,
            content_length,
            replication,
            &normalized_chain,
            &temp_path,
            reader,
        );

        let downstream_replicas = match stream_result {
            Ok(count) => count,
            Err(err) => {
                if is_chain_head && let Some(rec) = &self.config.trace_recorder {
                    rec.record_effect_rejected("chain_stage_temp_n1");
                }
                return Err(err);
            }
        };

        if is_chain_head && let Some(rec) = &self.config.trace_recorder {
            rec.record_effect_ok("chain_stage_temp_n1");
        }

        let total_replicas = 1_u8.saturating_add(downstream_replicas);
        evaluate_chain_quorum_ack(local_replication, total_replicas, true)
            .map_err(|e| WriteBackError::BadGateway(e.to_owned()))?;

        // Atomically rename `.tmp.<nonce> -> objects/sha256/...` + hot cache link + dirty pin!
        self.storage
            .commit_verified_writeback_temp(&temp_path, digest)
            .map_err(|e| WriteBackError::Internal(format!("commit temp blob failed: {e}")))?;
        self.active_temps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&temp_path);

        self.storage
            .pin_upload_digests(std::slice::from_ref(digest));

        // Drive Pure FSM: TempWriting -> DirtyPinned
        {
            let mut guard = self
                .chunks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let rec = guard.get_mut(digest).ok_or_else(|| {
                WriteBackError::Internal("missing staged writeback chunk state".to_owned())
            })?;
            let committed = Tier2WriteBackFsm::step(
                &rec.fsm,
                &Tier2WriteBackEvent::CommitVerified {
                    bytes: content_length,
                    replicas_committed: total_replicas,
                    digest_verified: true,
                },
            )
            .map_err(|e| WriteBackError::Internal(e.to_owned()))?;
            rec.fsm = committed.state;
            stage_guard.committed = true;
            self.inflight_cv.notify_all();
        }

        self.dirty_pinned_bytes
            .fetch_add(content_length, Ordering::Relaxed);
        self.metrics
            .chunks_committed
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .bytes_committed
            .fetch_add(content_length, Ordering::Relaxed);

        if let Err(err) = self.append_wal_entry(&WriteBackWalEntry::Pin {
            digest: digest.as_str().to_owned(),
            bytes: content_length,
            replicas: total_replicas,
            is_chain_head,
            extra_replica_peers: normalized_chain,
        }) {
            return Err(WriteBackError::Internal(format!(
                "writeback dirty-pin WAL append failed: {err}"
            )));
        }

        if is_chain_head && let Some(rec) = &self.config.trace_recorder {
            rec.record_effect_ok("chain_verify_and_commit_quorum");
        }

        if is_chain_head && self.config.auto_archive_enabled {
            self.enqueue_archive(digest);
        }

        Ok(WriteBackAcceptReceipt {
            digest: digest.clone(),
            bytes: content_length,
            replicas_committed: total_replicas,
            idempotent_hit: false,
        })
    }

    fn stream_verify_and_forward<R: Read>(
        &self,
        digest: &Digest,
        content_length: u64,
        replication: WriteBackReplication,
        chain_next: &[String],
        temp_path: &Path,
        reader: &mut R,
    ) -> Result<u8, WriteBackError> {
        let mut temp_file = File::create(temp_path)
            .map_err(|e| WriteBackError::Internal(format!("create temp blob failed: {e}")))?;

        let mut downstream = if let Some((next_peer, tail_peers)) = chain_next.split_first() {
            self.metrics.chain_forwards.fetch_add(1, Ordering::Relaxed);
            Some(open_writeback_put_stream(
                next_peer,
                digest,
                content_length,
                replication,
                tail_peers,
                "replica",
                self.config.peer_auth_token.as_deref(),
                self.config.tls_client_config.as_deref(),
                self.config.io_timeout,
            )?)
        } else {
            None
        };

        let mut hasher = Sha256::new();
        let mut remaining = content_length;
        let mut buf = vec![0_u8; STREAM_BUF_BYTES];

        while remaining > 0 {
            let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let n = reader.read(&mut buf[..want]).map_err(|e| {
                WriteBackError::BadRequest(format!("write-back body read failed: {e}"))
            })?;
            if n == 0 {
                return Err(WriteBackError::BadRequest(format!(
                    "truncated write-back stream: {remaining} bytes missing"
                )));
            }
            let slice = &buf[..n];
            hasher.update(slice);
            temp_file.write_all(slice).map_err(|e| {
                WriteBackError::Internal(format!("local NVMe staging write failed: {e}"))
            })?;
            if let Some(ref mut ds) = downstream {
                ds.write_all(slice).map_err(|e| {
                    WriteBackError::BadGateway(format!("downstream chain stream write failed: {e}"))
                })?;
            }
            remaining -= n as u64;
        }

        temp_file
            .flush()
            .map_err(|e| WriteBackError::Internal(format!("flush temp blob failed: {e}")))?;
        drop(temp_file);

        let actual = hex_encode(&hasher.finalize());
        if actual != digest.as_str() {
            self.metrics
                .digest_mismatches_rejected
                .fetch_add(1, Ordering::Relaxed);
            return Err(WriteBackError::BadRequest(format!(
                "SHA-256 mismatch: expected {}, got {actual}",
                digest.as_str()
            )));
        }

        if let Some(mut ds) = downstream {
            ds.flush().map_err(|e| {
                WriteBackError::BadGateway(format!("downstream chain flush failed: {e}"))
            })?;
            let (status, committed) = finish_writeback_put_response(ds)?;
            if status != 200 && status != 201 {
                return Err(WriteBackError::BadGateway(format!(
                    "downstream chain peer rejected chunk with HTTP {status}"
                )));
            }
            Ok(committed.max(1))
        } else {
            Ok(0)
        }
    }

    /// Handles `DELETE /v1/peer/writeback/replicas/{digest}` sent by the chain head strictly
    /// AFTER Layer-0 OSS/R2 archival confirmation (`INV-S20`), pruning the extra secondary copy
    /// back down to `1` hot `NVMe` read replica cluster-wide.
    ///
    /// # Errors
    ///
    /// Returns [`WriteBackError::Conflict`] if `oss_archived_confirmed` is `false`, or
    /// [`WriteBackError::Internal`] if local blob removal fails.
    pub fn handle_prune_replica(
        &self,
        digest: &Digest,
        oss_archived_confirmed: bool,
    ) -> Result<bool, WriteBackError> {
        if evaluate_replica_prune_guard(oss_archived_confirmed, 2).is_err() {
            self.metrics
                .prune_rejected_before_oss
                .fetch_add(1, Ordering::Relaxed);
            return Err(WriteBackError::Conflict(
                "cannot prune Tier-2 replica before Layer-0 OSS archival is confirmed".to_owned(),
            ));
        }

        let mut freed_dirty = 0_u64;
        {
            let mut guard = self
                .chunks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(rec) = guard.get_mut(digest) {
                if rec.fsm.phase == Tier2ChunkPhase::DirtyPinned {
                    freed_dirty = rec.fsm.dirty_pinned_bytes;
                    let archived =
                        Tier2WriteBackFsm::step(&rec.fsm, &Tier2WriteBackEvent::ConfirmOssArchived)
                            .map_err(|e| WriteBackError::Conflict(e.to_owned()))?;
                    rec.fsm = archived.state;
                }
                if rec.fsm.phase == Tier2ChunkPhase::CleanCached
                    && let Ok(evicted) =
                        Tier2WriteBackFsm::step(&rec.fsm, &Tier2WriteBackEvent::RequestLruEvict)
                {
                    rec.fsm = evicted.state;
                }
            }
        }

        if freed_dirty > 0 {
            self.dirty_pinned_bytes
                .fetch_sub(freed_dirty, Ordering::Relaxed);
        }
        self.storage
            .unpin_upload_digests(std::slice::from_ref(digest));
        let removed = self
            .storage
            .evict_unpinned_local_blob(digest)
            .map_err(|e| WriteBackError::Internal(format!("evict pruned replica failed: {e}")))?;
        let _ = self.append_wal_entry(&WriteBackWalEntry::Pruned {
            digest: digest.as_str().to_owned(),
        });
        if removed {
            self.metrics.replicas_pruned.fetch_add(1, Ordering::Relaxed);
        }
        Ok(removed)
    }

    /// Synchronously archives every locally `DirtyPinned` chunk on this Tier-2 node to Layer-0
    /// OSS/R2 (including secondary replicas promoted during failover after a head crash!), flips
    /// them to `CleanCached`, unpins them from `LayerStore`, and dispatches post-OSS pruning to
    /// extra chain peers.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if OSS/R2 publication or WAL persistence fails.
    pub fn archive_all_dirty_now(&self) -> Result<usize, StorageError> {
        let dirty_digests: Vec<Digest> = {
            let guard = self
                .chunks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .iter()
                .filter_map(|(digest, rec)| {
                    (rec.fsm.phase == Tier2ChunkPhase::DirtyPinned).then_some(digest.clone())
                })
                .collect()
        };
        let mut archived_count = 0_usize;
        for digest in dirty_digests {
            if self.archive_one_digest(&digest)? {
                archived_count += 1;
            }
        }
        Ok(archived_count)
    }

    /// Scans `<root>/staging/writeback/` and unlinks abandoned `.tmp.*` partial-write files
    /// older than `temp_orphan_ttl` that are NOT held by an active writer (`INV-S20`, `INV-L7`).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if reading the staging directory fails.
    pub fn sweep_orphan_temps(&self, now: SystemTime) -> Result<usize, StorageError> {
        let dir = self.storage.writeback_staging_dir();
        if !dir.is_dir() {
            return Ok(0);
        }
        let ttl_ms = u64::try_from(self.config.temp_orphan_ttl.as_millis()).unwrap_or(u64::MAX);
        let active = self
            .active_temps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut swept = 0_usize;
        for entry_res in fs::read_dir(&dir).map_err(StorageError::Io)? {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            let is_temp = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.starts_with(".tmp."));
            if !is_temp {
                continue;
            }
            let writer_active = active.contains(&path);
            let age_ms = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|modified| now.duration_since(modified).ok())
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            if is_orphan_temp_sweep_eligible(age_ms, ttl_ms, writer_active)
                && fs::remove_file(&path).is_ok()
            {
                swept += 1;
                self.metrics
                    .orphan_temps_swept
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(swept)
    }

    fn enqueue_archive(&self, digest: &Digest) {
        let mut q = self
            .archive_queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.enqueue(digest.clone()) {
            self.archive_cv.notify_one();
        }
    }

    fn archiver_loop(&self) {
        loop {
            let digest = {
                let mut q = self
                    .archive_queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while q.should_wait() {
                    q = self
                        .archive_cv
                        .wait(q)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                let Some(next) = q.pop_next() else {
                    return;
                };
                next
            };

            if self.archive_one_digest(&digest).is_err()
                && !self.shutdown_flag.load(Ordering::Acquire)
            {
                // Transient OSS failure: keep chunk dirty-pinned (`RPO = 0`) and retry after brief backoff.
                thread::sleep(Duration::from_millis(100));
                if !self.shutdown_flag.load(Ordering::Acquire) {
                    self.enqueue_archive(&digest);
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn archive_one_digest(&self, digest: &Digest) -> Result<bool, StorageError> {
        let (is_dirty, is_head, extra_peers) = {
            let guard = self
                .chunks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.get(digest) {
                Some(rec) if rec.fsm.phase == Tier2ChunkPhase::DirtyPinned => {
                    (true, rec.is_chain_head, rec.extra_replica_peers.clone())
                }
                _ => return Ok(false),
            }
        };
        if !is_dirty {
            return Ok(false);
        }

        if is_head && let Some(rec) = &self.config.trace_recorder {
            rec.record_start("archive_dirty_to_oss");
        }

        let published = if self.config.raw_oss_publish {
            self.storage.publish_local_raw_blob_remote(digest)?
        } else {
            self.storage.publish_local_blob_remote(digest)?
        };
        if !published {
            // No remote backend attached; keep dirty-pinned until configured.
            return Ok(false);
        }

        if is_head && let Some(rec) = &self.config.trace_recorder {
            rec.record_effect_ok("oss_put_chunk");
        }

        let (freed_dirty, needs_prune) = {
            let mut guard = self
                .chunks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(rec) = guard.get_mut(digest) else {
                return Ok(false);
            };
            if rec.fsm.phase != Tier2ChunkPhase::DirtyPinned {
                return Ok(false);
            }
            let freed = rec.fsm.dirty_pinned_bytes;
            let outcome =
                Tier2WriteBackFsm::step(&rec.fsm, &Tier2WriteBackEvent::ConfirmOssArchived)
                    .map_err(|e| StorageError::Backend(e.to_owned()))?;
            rec.fsm = outcome.state;
            rec.archived_by_local = true;
            let should_prune =
                evaluate_replica_prune_guard(rec.fsm.oss_archived, rec.fsm.replicas_committed)
                    .unwrap_or(false)
                    && !extra_peers.is_empty();
            (freed, should_prune)
        };

        if freed_dirty > 0 {
            self.dirty_pinned_bytes
                .fetch_sub(freed_dirty, Ordering::Relaxed);
        }
        self.storage
            .unpin_upload_digests(std::slice::from_ref(digest));
        self.append_wal_entry(&WriteBackWalEntry::Clean {
            digest: digest.as_str().to_owned(),
        })?;
        self.metrics
            .chunks_archived_oss
            .fetch_add(1, Ordering::Relaxed);

        if needs_prune {
            if is_head && let Some(rec) = &self.config.trace_recorder {
                rec.record_start("prune_after_oss");
            }
            let mut all_pruned = true;
            for peer_url in &extra_peers {
                if send_prune_replica_delete(
                    peer_url,
                    digest,
                    self.config.peer_auth_token.as_deref(),
                    self.config.tls_client_config.as_deref(),
                    self.config.io_timeout,
                )
                .is_err()
                {
                    all_pruned = false;
                }
            }
            if all_pruned {
                let mut guard = self
                    .chunks
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(rec) = guard.get_mut(digest)
                    && let Ok(pruned) = Tier2WriteBackFsm::step(
                        &rec.fsm,
                        &Tier2WriteBackEvent::CompleteReplicaPrune,
                    )
                {
                    rec.fsm = pruned.state;
                }
                if is_head && let Some(rec) = &self.config.trace_recorder {
                    rec.record_effect_ok("prune_extra_replica");
                }
            }
        }

        Ok(true)
    }
}

impl Drop for Tier2WriteBackStore {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Configuration for the compute-side [`Tier2WriteBackClient`].
#[derive(Clone, Debug)]
pub struct Tier2WriteBackClientConfig {
    /// Replication policy (`Single` `R=1` default or `Chained { replicas: 2..=3 }`).
    pub replication: WriteBackReplication,
    /// Stripe chunk size in bytes (default 4 MiB, clamped to 64 KiB..=16 MiB).
    pub chunk_bytes: usize,
    /// Number of parallel stripe workers when streaming a large blob across the Tier-2 ring.
    pub max_parallel_chunks: usize,
    /// Optional Bearer token for Tier-2 peer authentication.
    pub auth_token: Option<String>,
    /// Optional `rustls` client configuration for `https://` Tier-2 peers.
    pub tls_client_config: Option<Arc<ClientConfig>>,
    /// TCP connect + I/O timeout per chunk request.
    pub io_timeout: Duration,
}

impl Default for Tier2WriteBackClientConfig {
    fn default() -> Self {
        Self {
            replication: WriteBackReplication::Single,
            chunk_bytes: DEFAULT_TIER2_WRITEBACK_CHUNK_BYTES,
            max_parallel_chunks: DEFAULT_TIER2_CLIENT_CONCURRENCY,
            auth_token: None,
            tls_client_config: None,
            io_timeout: Duration::from_secs(30),
        }
    }
}

/// Receipt for one immutable chunk committed to the Tier-2 `NVMe` ring.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StripedChunkReceipt {
    pub chunk_idx: u64,
    pub digest: Digest,
    pub bytes: u64,
    pub replicas_committed: u8,
    pub replica_peers: Vec<String>,
}

/// Manifest describing a large immutable blob striped across the Tier-2 `NVMe` ring.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StripedBlobManifest {
    pub total_bytes: u64,
    pub chunk_bytes: usize,
    pub replication_target: u8,
    pub chunks: Vec<StripedChunkReceipt>,
}

/// Compute-side striped write-back client streaming immutable 4–16 MiB chunks across a
/// Rendezvous-Hashed (HRW) Tier-2 `CacheOnly` `NVMe` ring (`R = 1` or `R = 2/3` chained).
#[derive(Clone, Debug)]
pub struct Tier2WriteBackClient {
    peers: PeerHintDirectory,
    config: Tier2WriteBackClientConfig,
}

impl Tier2WriteBackClient {
    /// Creates a new striped write-back client bound to `peers`.
    #[must_use]
    pub fn new(peers: PeerHintDirectory, mut config: Tier2WriteBackClientConfig) -> Self {
        config.chunk_bytes = config.chunk_bytes.clamp(
            MIN_TIER2_WRITEBACK_CHUNK_BYTES,
            MAX_TIER2_WRITEBACK_CHUNK_BYTES,
        );
        config.max_parallel_chunks = config.max_parallel_chunks.max(1);
        Self { peers, config }
    }

    /// Streams one immutable chunk into its HRW Top-`R` Tier-2 nodes (`[N1 -> N2 -> N3]`).
    ///
    /// If the primary HRW head is unreachable and additional healthy Tier-2 nodes exist in the
    /// ring, deterministically fails over to the next HRW chain before returning an error.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if fewer than `R` Tier-2 nodes are registered or all candidate
    /// chains fail to reach verified quorum.
    pub fn put_chunk_striped(
        &self,
        digest: &Digest,
        data: &[u8],
        chunk_idx: u64,
    ) -> Result<StripedChunkReceipt, StorageError> {
        let ranked = self.peers.rank_cache_nodes_for_chunk(digest, chunk_idx);
        let target = usize::from(self.config.replication.target_replicas());
        if ranked.len() < target {
            return Err(StorageError::Backend(format!(
                "tier2 write-back requires at least {target} Tier-2 CacheOnly nodes, found {}",
                ranked.len()
            )));
        }

        let mut last_err = None;
        for start in 0..=(ranked.len() - target) {
            let chain: Vec<&CacheNodeEndpoint> = ranked[start..start + target].iter().collect();
            let head = chain[0];
            let tail_urls: Vec<String> = chain[1..].iter().map(|n| n.peer_url.clone()).collect();
            match self.send_single_chunk(&head.peer_url, &tail_urls, digest, data) {
                Ok(replicas_committed) => {
                    let replica_peers: Vec<String> =
                        chain.iter().map(|n| n.peer_url.clone()).collect();
                    self.peers.register_blob_peers(digest, &replica_peers);
                    return Ok(StripedChunkReceipt {
                        chunk_idx,
                        digest: digest.clone(),
                        bytes: data.len() as u64,
                        replicas_committed,
                        replica_peers,
                    });
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            StorageError::Io(io::Error::other("all Tier-2 write-back chains failed"))
        }))
    }

    fn send_single_chunk(
        &self,
        head_url: &str,
        tail_urls: &[String],
        digest: &Digest,
        data: &[u8],
    ) -> Result<u8, StorageError> {
        let mut stream = open_writeback_put_stream(
            head_url,
            digest,
            data.len() as u64,
            self.config.replication,
            tail_urls,
            "head",
            self.config.auth_token.as_deref(),
            self.config.tls_client_config.as_deref(),
            self.config.io_timeout,
        )
        .map_err(|e| StorageError::Io(io::Error::other(e.to_string())))?;

        stream.write_all(data).map_err(StorageError::Io)?;
        stream.flush().map_err(StorageError::Io)?;
        let (status, committed) = finish_writeback_put_response(stream)
            .map_err(|e| StorageError::Io(io::Error::other(e.to_string())))?;
        if status != 200 && status != 201 {
            return Err(StorageError::Io(io::Error::other(format!(
                "tier2 write-back PUT to {head_url} failed with HTTP {status}"
            ))));
        }
        evaluate_chain_quorum_ack(self.config.replication, committed, true)
            .map_err(|e| StorageError::Backend(e.to_owned()))?;
        Ok(committed)
    }

    /// Splits a large immutable blob into `chunk_bytes` content-addressed chunks and streams them
    /// in parallel across all HRW Tier-2 nodes.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `data` is empty or any stripe chunk fails to commit to quorum.
    pub fn put_blob_striped(&self, data: &[u8]) -> Result<StripedBlobManifest, StorageError> {
        if data.is_empty() {
            return Err(StorageError::Backend(
                "cannot stripe an empty blob to Tier-2 write-back".to_owned(),
            ));
        }
        let chunk_bytes = self.config.chunk_bytes;
        let slices: Vec<(u64, &[u8])> = data
            .chunks(chunk_bytes)
            .enumerate()
            .map(|(idx, slice)| (idx as u64, slice))
            .collect();
        let total_chunks = slices.len();
        let worker_count = self.config.max_parallel_chunks.min(total_chunks).max(1);
        let next_idx = AtomicUsize::new(0);
        let results: Mutex<Vec<Option<StripedChunkReceipt>>> = Mutex::new(vec![None; total_chunks]);
        let first_err: Mutex<Option<StorageError>> = Mutex::new(None);

        thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| {
                    loop {
                        if first_err
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .is_some()
                        {
                            return;
                        }
                        let pos = next_idx.fetch_add(1, Ordering::Relaxed);
                        if pos >= total_chunks {
                            return;
                        }
                        let (chunk_idx, slice) = slices[pos];
                        let digest = Digest::from_bytes(slice);
                        match self.put_chunk_striped(&digest, slice, chunk_idx) {
                            Ok(receipt) => {
                                results
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)[pos] =
                                    Some(receipt);
                            }
                            Err(err) => {
                                let mut guard = first_err
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if guard.is_none() {
                                    *guard = Some(err);
                                }
                                return;
                            }
                        }
                    }
                });
            }
        });

        if let Some(err) = first_err
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return Err(err);
        }

        let mut chunks = Vec::with_capacity(total_chunks);
        for opt in results
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            let Some(receipt) = opt else {
                return Err(StorageError::Backend(
                    "missing stripe chunk receipt after parallel upload".to_owned(),
                ));
            };
            chunks.push(receipt);
        }

        Ok(StripedBlobManifest {
            total_bytes: data.len() as u64,
            chunk_bytes,
            replication_target: self.config.replication.target_replicas(),
            chunks,
        })
    }

    /// Reads and SHA-256-verifies one striped chunk from Tier-2 HRW replicas (falling back across
    /// surviving replicas and optional Layer-0 OSS backend on single-node failure or `429`).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if no Tier-2 replica or fallback backend can serve a verified chunk.
    pub fn get_chunk_striped(
        &self,
        receipt: &StripedChunkReceipt,
        fallback_remote: Option<&dyn ArtifactBackend>,
    ) -> Result<Vec<u8>, StorageError> {
        let mut candidates = Vec::new();
        for peer in &receipt.replica_peers {
            if !candidates.contains(peer) {
                candidates.push(peer.clone());
            }
        }
        for ep in self
            .peers
            .rank_cache_nodes_for_chunk(&receipt.digest, receipt.chunk_idx)
        {
            if !candidates.contains(&ep.peer_url) {
                candidates.push(ep.peer_url);
            }
        }

        for peer_url in &candidates {
            if let Ok(bytes) = fetch_peer_blob_verified(
                peer_url,
                &receipt.digest,
                self.config.auth_token.as_deref(),
                self.config.tls_client_config.as_deref(),
                self.config.io_timeout,
            ) {
                return Ok(bytes);
            }
        }

        if let Some(remote) = fallback_remote {
            let tmp = std::env::temp_dir().join(format!(
                "mabox-t2-fallback-{}-{}.bin",
                std::process::id(),
                receipt.digest.as_str()
            ));
            let res = remote.fetch_blob(&receipt.digest, &tmp);
            let read_res = match res {
                Ok(_) => fs::read(&tmp).map_err(StorageError::Io),
                Err(e) => Err(e),
            };
            let _ = fs::remove_file(&tmp);
            let bytes = read_res?;
            let actual_digest = Digest::from_bytes(&bytes);
            if actual_digest != receipt.digest {
                return Err(StorageError::CorruptBlob {
                    expected: receipt.digest.clone(),
                    actual: actual_digest,
                });
            }
            return Ok(bytes);
        }

        Err(StorageError::BlobNotFound(receipt.digest.clone()))
    }

    /// Reassembles a full striped blob in parallel from the Tier-2 ring (with optional OSS
    /// fallback), verifying every chunk's SHA-256 fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if any chunk cannot be fetched or fails SHA-256 verification.
    pub fn get_blob_striped(
        &self,
        manifest: &StripedBlobManifest,
        fallback_remote: Option<&dyn ArtifactBackend>,
    ) -> Result<Vec<u8>, StorageError> {
        let total_chunks = manifest.chunks.len();
        let worker_count = self.config.max_parallel_chunks.min(total_chunks).max(1);
        let next_idx = AtomicUsize::new(0);
        let chunks_out: Mutex<Vec<Option<Vec<u8>>>> = Mutex::new(vec![None; total_chunks]);
        let first_err: Mutex<Option<StorageError>> = Mutex::new(None);

        thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| {
                    loop {
                        if first_err
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .is_some()
                        {
                            return;
                        }
                        let pos = next_idx.fetch_add(1, Ordering::Relaxed);
                        if pos >= total_chunks {
                            return;
                        }
                        let receipt = &manifest.chunks[pos];
                        match self.get_chunk_striped(receipt, fallback_remote) {
                            Ok(bytes) => {
                                chunks_out
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)[pos] =
                                    Some(bytes);
                            }
                            Err(err) => {
                                let mut guard = first_err
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if guard.is_none() {
                                    *guard = Some(err);
                                }
                                return;
                            }
                        }
                    }
                });
            }
        });

        if let Some(err) = first_err
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return Err(err);
        }

        let capacity = usize::try_from(manifest.total_bytes).unwrap_or(0);
        let mut out = Vec::with_capacity(capacity);
        for part in chunks_out
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            let Some(bytes) = part else {
                return Err(StorageError::Backend(
                    "missing fetched stripe chunk during reassembly".to_owned(),
                ));
            };
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }
}

enum PeerWireStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for PeerWireStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for PeerWireStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

fn parse_peer_endpoint(peer_url: &str) -> Result<(bool, String, u16, String), WriteBackError> {
    let norm = normalize_peer_url(peer_url)
        .ok_or_else(|| WriteBackError::BadRequest(format!("invalid peer URL: {peer_url}")))?;
    let (is_tls, host_port) = if let Some(rest) = norm.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = norm.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(WriteBackError::BadRequest(format!(
            "unsupported peer scheme: {peer_url}"
        )));
    };
    let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
        let (ipv6, rest) = stripped
            .split_once(']')
            .ok_or_else(|| WriteBackError::BadRequest(format!("invalid IPv6 URL: {peer_url}")))?;
        let port = if let Some(p) = rest.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| {
                WriteBackError::BadRequest(format!("invalid port in peer URL: {peer_url}"))
            })?
        } else if is_tls {
            443
        } else {
            80
        };
        (ipv6.to_owned(), port)
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| {
            WriteBackError::BadRequest(format!("invalid port in peer URL: {peer_url}"))
        })?;
        (h.to_owned(), port)
    } else {
        (host_port.to_owned(), if is_tls { 443 } else { 80 })
    };
    Ok((is_tls, host, port, host_port.to_owned()))
}

fn connect_peer_stream(
    peer_url: &str,
    tls_client_config: Option<&ClientConfig>,
    timeout: Duration,
) -> Result<(PeerWireStream, String), WriteBackError> {
    let (is_tls, host, port, host_header) = parse_peer_endpoint(peer_url)?;
    let addrs: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| WriteBackError::BadGateway(format!("resolve {peer_url} failed: {e}")))?
        .collect();
    let mut last_err = None;
    let mut tcp = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        WriteBackError::BadGateway(format!(
            "connect {peer_url} failed: {}",
            last_err.map_or_else(|| "no addresses".to_owned(), |e| e.to_string())
        ))
    })?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));

    if is_tls {
        let cfg = tls_client_config.ok_or_else(|| {
            WriteBackError::BadGateway("https peer requires tls_client_config".to_owned())
        })?;
        let server_name = ServerName::try_from(host)
            .map_err(|e| WriteBackError::BadGateway(format!("invalid TLS server name: {e}")))?;
        let conn = ClientConnection::new(Arc::new(cfg.clone()), server_name)
            .map_err(|e| WriteBackError::BadGateway(format!("TLS init failed: {e}")))?;
        Ok((
            PeerWireStream::Tls(Box::new(StreamOwned::new(conn, tcp))),
            host_header,
        ))
    } else {
        Ok((PeerWireStream::Plain(tcp), host_header))
    }
}

#[allow(clippy::too_many_arguments)]
fn open_writeback_put_stream(
    peer_url: &str,
    digest: &Digest,
    content_length: u64,
    replication: WriteBackReplication,
    chain_next: &[String],
    chain_role: &str,
    auth_token: Option<&str>,
    tls_client_config: Option<&ClientConfig>,
    timeout: Duration,
) -> Result<PeerWireStream, WriteBackError> {
    let (mut stream, host_header) = connect_peer_stream(peer_url, tls_client_config, timeout)?;
    let mut req = format!(
        "PUT /v1/peer/writeback/blobs/{} HTTP/1.1\r\nHost: {host_header}\r\nContent-Length: {content_length}\r\n{HEADER_REPLICATION}: {}\r\n{HEADER_CHAIN_ROLE}: {chain_role}\r\nConnection: close\r\n",
        digest.as_str(),
        replication.target_replicas(),
    );
    if !chain_next.is_empty() {
        let _ = write!(req, "{HEADER_CHAIN_NEXT}: {}\r\n", chain_next.join(","));
    }
    if let Some(token) = auth_token {
        let _ = write!(req, "Authorization: Bearer {token}\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| WriteBackError::BadGateway(format!("write PUT header failed: {e}")))?;
    Ok(stream)
}

fn read_http_status_and_headers<R: BufRead>(
    reader: &mut R,
) -> Result<(u16, BTreeMap<String, String>), WriteBackError> {
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|e| WriteBackError::BadGateway(format!("read HTTP status failed: {e}")))?;
    if n == 0 {
        return Err(WriteBackError::BadGateway(
            "peer closed connection before HTTP status".to_owned(),
        ));
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            WriteBackError::BadGateway(format!("malformed HTTP status line: {status_line}"))
        })?;
    let mut headers = BTreeMap::new();
    let mut total = n;
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|e| WriteBackError::BadGateway(format!("read HTTP header failed: {e}")))?;
        total += read;
        if total > MAX_HTTP_RESPONSE_HEADER_BYTES {
            return Err(WriteBackError::BadGateway(
                "HTTP response headers exceeded limit".to_owned(),
            ));
        }
        if read == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok((status, headers))
}

/// Result of attempting to stream a CAS blob file into a Tier-2 write-back ring.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum FileWriteBackOutcome {
    /// Committed and dirty-pinned on `replicas_committed` Tier-2 `NVMe` node(s).
    Committed {
        bytes: u64,
        replicas_committed: u8,
        replica_peers: Vec<String>,
    },
    /// Peer returned `404` / `405` / `501` (read-only cache peer without `Tier2WriteBackStore`).
    UnsupportedByPeer { peer_url: String },
}

/// Streams a local immutable CAS blob file (`source`) directly to the HRW-ranked Tier-2
/// `CacheOnly` write-back node(s) (`PUT /v1/peer/writeback/blobs/{digest}`) with zero full-file
/// RAM buffering (`64 KiB` streaming chunks).
///
/// - `WriteBackReplication::Single` (`R = 1`): writes to `ranked[0]`.
/// - `WriteBackReplication::Chained { replicas: 2..=3 }`: fails closed if fewer than
///   `target_replicas` Tier-2 nodes are available, otherwise chains `[N1 -> N2 (-> N3)]`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_file_to_tier2_writeback(
    ranked_peers: &[CacheNodeEndpoint],
    digest: &Digest,
    source: &Path,
    replication: WriteBackReplication,
    auth_token: Option<&str>,
    tls_client_config: Option<&ClientConfig>,
    timeout: Duration,
) -> Result<FileWriteBackOutcome, StorageError> {
    let target = usize::from(replication.target_replicas());
    if ranked_peers.len() < target {
        return Err(StorageError::Backend(format!(
            "tier2 write-back replication R={target} requires at least {target} cache nodes, got {}",
            ranked_peers.len()
        )));
    }
    let head = &ranked_peers[0].peer_url;
    let chain_next: Vec<String> = ranked_peers[1..target]
        .iter()
        .map(|ep| ep.peer_url.clone())
        .collect();
    let mut replica_peers = Vec::with_capacity(target);
    replica_peers.push(head.clone());
    replica_peers.extend(chain_next.iter().cloned());

    let mut file = File::open(source).map_err(StorageError::Io)?;
    let content_length = file.metadata().map_err(StorageError::Io)?.len();
    let mut stream = open_writeback_put_stream(
        head,
        digest,
        content_length,
        replication,
        &chain_next,
        "head",
        auth_token,
        tls_client_config,
        timeout,
    )
    .map_err(|e| StorageError::Backend(e.to_string()))?;

    let mut buf = vec![0_u8; STREAM_BUF_BYTES];
    let mut remaining = content_length;
    let mut write_err: Option<io::Error> = None;
    while remaining > 0 {
        let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let read = file.read(&mut buf[..want]).map_err(StorageError::Io)?;
        if read == 0 {
            return Err(StorageError::Backend(format!(
                "source blob truncated while streaming {} to tier2 write-back",
                digest.as_str()
            )));
        }
        if let Err(err) = stream.write_all(&buf[..read]) {
            write_err = Some(err);
            break;
        }
        remaining = remaining.saturating_sub(read as u64);
    }
    if write_err.is_none()
        && let Err(err) = stream.flush()
    {
        write_err = Some(err);
    }

    match finish_writeback_put_response(stream) {
        Ok((200 | 201, committed)) => Ok(FileWriteBackOutcome::Committed {
            bytes: content_length,
            replicas_committed: committed.max(1),
            replica_peers,
        }),
        Ok((404 | 405 | 501, _)) => Ok(FileWriteBackOutcome::UnsupportedByPeer {
            peer_url: head.clone(),
        }),
        Ok((status, _)) => Err(StorageError::Backend(format!(
            "tier2 write-back PUT to {head} returned HTTP {status}"
        ))),
        Err(resp_err) => {
            if let Some(err) = write_err {
                Err(StorageError::Backend(format!(
                    "tier2 write-back stream write to {head} failed: {err}"
                )))
            } else {
                Err(StorageError::Backend(resp_err.to_string()))
            }
        }
    }
}

fn finish_writeback_put_response(stream: PeerWireStream) -> Result<(u16, u8), WriteBackError> {
    let mut reader = BufReader::new(stream);
    let (status, headers) = read_http_status_and_headers(&mut reader)?;
    let committed = headers
        .get(&HEADER_REPLICAS_COMMITTED.to_ascii_lowercase())
        .and_then(|v| v.parse::<u8>().ok())
        .unwrap_or(1);
    Ok((status, committed))
}

fn send_prune_replica_delete(
    peer_url: &str,
    digest: &Digest,
    auth_token: Option<&str>,
    tls_client_config: Option<&ClientConfig>,
    timeout: Duration,
) -> Result<(), WriteBackError> {
    let (mut stream, host_header) = connect_peer_stream(peer_url, tls_client_config, timeout)?;
    let mut req = format!(
        "DELETE /v1/peer/writeback/replicas/{} HTTP/1.1\r\nHost: {host_header}\r\n{HEADER_OSS_ARCHIVED}: true\r\nConnection: close\r\n",
        digest.as_str(),
    );
    if let Some(token) = auth_token {
        let _ = write!(req, "Authorization: Bearer {token}\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| WriteBackError::BadGateway(format!("write DELETE prune failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| WriteBackError::BadGateway(format!("flush DELETE prune failed: {e}")))?;
    let mut reader = BufReader::new(stream);
    let (status, _) = read_http_status_and_headers(&mut reader)?;
    if status == 200 || status == 204 || status == 404 {
        Ok(())
    } else {
        Err(WriteBackError::BadGateway(format!(
            "prune DELETE on {peer_url} returned HTTP {status}"
        )))
    }
}

fn fetch_peer_blob_verified(
    peer_url: &str,
    digest: &Digest,
    auth_token: Option<&str>,
    tls_client_config: Option<&ClientConfig>,
    timeout: Duration,
) -> Result<Vec<u8>, WriteBackError> {
    let (mut stream, host_header) = connect_peer_stream(peer_url, tls_client_config, timeout)?;
    let mut req = format!(
        "GET /v1/peer/blobs/{} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n",
        digest.as_str(),
    );
    if let Some(token) = auth_token {
        let _ = write!(req, "Authorization: Bearer {token}\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| WriteBackError::BadGateway(format!("write GET blob failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| WriteBackError::BadGateway(format!("flush GET blob failed: {e}")))?;

    let mut reader = BufReader::new(stream);
    let (status, headers) = read_http_status_and_headers(&mut reader)?;
    if status != 200 {
        return Err(WriteBackError::BadGateway(format!(
            "GET /v1/peer/blobs/{} returned HTTP {status}",
            digest.as_str()
        )));
    }
    let expected_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok());
    let mut body = match expected_len {
        Some(len) => Vec::with_capacity(len.min(MAX_TIER2_WRITEBACK_CHUNK_BYTES)),
        None => Vec::new(),
    };
    reader
        .read_to_end(&mut body)
        .map_err(|e| WriteBackError::BadGateway(format!("read GET body failed: {e}")))?;
    if let Some(len) = expected_len
        && body.len() != len
    {
        return Err(WriteBackError::BadGateway(format!(
            "truncated GET blob: expected {len}, got {}",
            body.len()
        )));
    }
    if Digest::from_bytes(&body) != *digest {
        return Err(WriteBackError::BadGateway(
            "peer returned corrupted blob digest".to_owned(),
        ));
    }
    Ok(body)
}
