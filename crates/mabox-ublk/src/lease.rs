//! Content-addressed template graph digesting, reference-counted lease manager,
//! and lock-free Prometheus telemetry for `mabox-ublk-daemon` (ADR-008).

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::observability::{LatencyHistogram, escape_prom_label};
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::ublk_uffd::{
    UblkGraphLeaseEffect, UblkGraphLeaseEvent, UblkGraphLeaseFsm, UblkGraphLeaseState,
};
use mabox_storage::{CheckpointManifest, Digest, LayerStore};

use crate::UblkError;
use crate::backend::{
    DEFAULT_GRAPH_CACHE_BYTES, MemoryBackendFactory, SharedMemoryBackend, SharedPageCache,
};
use crate::linux_ublk::is_ublk_supported;
use crate::protocol::{
    AcquireResponse, GraphSummary, LAZY_MEMORY_PROTOCOL_VERSION, LeaseSummary,
    ProviderStatusReport, ReleaseResponse,
};

/// Computes a deterministic SHA-256 content-addressed digest uniquely identifying
/// the immutable memory graph of `manifest` (base memory + optional chunk index +
/// ordered incremental dirty layers).
///
/// Any two sandboxes or forks sharing the same base memory and incremental layer
/// chain produce the exact same [`Digest`] and share one read-only ublk backend
/// and OS page cache!
#[must_use]
pub fn compute_graph_digest(manifest: &CheckpointManifest) -> Digest {
    let mut canonical = String::with_capacity(256);
    if let Some(memory) = manifest.memory.as_ref() {
        let _ = writeln!(
            canonical,
            "v1|base:{}:{}",
            memory.digest.as_str(),
            memory.bytes
        );
    } else {
        let _ = writeln!(
            canonical,
            "v1|disk_only:{}:{}",
            manifest.base_layer.digest.as_str(),
            manifest.base_layer.bytes
        );
    }
    if let Some(index) = &manifest.memory_chunk_index {
        let _ = writeln!(
            canonical,
            "chunk_index:{}:{}:{}:{}",
            index.chunked_blob.digest.as_str(),
            index.chunked_blob.bytes,
            index.chunk_bytes,
            index.chunks.len()
        );
    }
    for layer in &manifest.memory_layers {
        let _ = writeln!(canonical, "layer:logical={}", layer.logical_bytes);
        if let Some(packed) = &layer.packed_blob {
            let _ = writeln!(
                canonical,
                "  packed:{}:{}",
                packed.digest.as_str(),
                packed.bytes
            );
        }
        for chunk in &layer.chunks {
            let _ = writeln!(
                canonical,
                "  chunk:{}@{}:{}:{}",
                chunk.offset_bytes,
                chunk.blob_offset_bytes,
                chunk.blob.digest.as_str(),
                chunk.blob.bytes
            );
        }
    }
    Digest::from_bytes(canonical.as_bytes())
}

/// Lock-free telemetry counters and latency histogram for `mabox-ublk-daemon`.
pub struct UblkProviderStats {
    started_at: Instant,
    acquire_total: AtomicU64,
    acquire_reused_total: AtomicU64,
    release_total: AtomicU64,
    acquire_errors_total: AtomicU64,
    read_ops_total: AtomicU64,
    read_bytes_total: AtomicU64,
    zero_reads_total: AtomicU64,
    cache_hits_total: AtomicU64,
    cache_misses_total: AtomicU64,
    remote_misses_total: AtomicU64,
    acquire_duration: LatencyHistogram,
}

impl Default for UblkProviderStats {
    fn default() -> Self {
        Self::new()
    }
}

impl UblkProviderStats {
    #[must_use]
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            acquire_total: AtomicU64::new(0),
            acquire_reused_total: AtomicU64::new(0),
            release_total: AtomicU64::new(0),
            acquire_errors_total: AtomicU64::new(0),
            read_ops_total: AtomicU64::new(0),
            read_bytes_total: AtomicU64::new(0),
            zero_reads_total: AtomicU64::new(0),
            cache_hits_total: AtomicU64::new(0),
            cache_misses_total: AtomicU64::new(0),
            remote_misses_total: AtomicU64::new(0),
            acquire_duration: LatencyHistogram::new(),
        }
    }

    pub fn record_acquire(&self, reused: bool, elapsed: Duration) {
        self.acquire_total.fetch_add(1, Ordering::Relaxed);
        if reused {
            self.acquire_reused_total.fetch_add(1, Ordering::Relaxed);
        }
        self.acquire_duration.observe(elapsed);
    }

    pub fn inc_acquire_error(&self) {
        self.acquire_errors_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_release(&self) {
        self.release_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_read_op(&self, bytes: usize) {
        self.read_ops_total.fetch_add(1, Ordering::Relaxed);
        self.read_bytes_total
            .fetch_add(u64::try_from(bytes).unwrap_or(0), Ordering::Relaxed);
    }

    pub fn inc_zero_read(&self) {
        self.zero_reads_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_cache_hit(&self) {
        self.cache_hits_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_cache_miss(&self) {
        self.cache_misses_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_remote_misses(&self, count: u64) {
        self.remote_misses_total.fetch_add(count, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn read_ops_total(&self) -> u64 {
        self.read_ops_total.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn cache_hits_total(&self) -> u64 {
        self.cache_hits_total.load(Ordering::Relaxed)
    }

    /// Renders Prometheus `0.0.4` metrics combining monotonic counters with live lease gauges.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn render_prometheus(&self, status: &ProviderStatusReport) -> String {
        let mode = escape_prom_label(&status.backend_mode);
        let mut out = String::with_capacity(2048);

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_acquire_total Total lazy-memory lease acquire requests succeeded."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_acquire_total counter");
        let _ = writeln!(
            out,
            "mabox_ublk_acquire_total{{mode=\"{mode}\"}} {}",
            self.acquire_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_acquire_reused_total Lease acquire requests deduplicated onto an existing shared graph."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_acquire_reused_total counter");
        let _ = writeln!(
            out,
            "mabox_ublk_acquire_reused_total{{mode=\"{mode}\"}} {}",
            self.acquire_reused_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_acquire_errors_total Failed lazy-memory lease acquire requests."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_acquire_errors_total counter");
        let _ = writeln!(
            out,
            "mabox_ublk_acquire_errors_total{{mode=\"{mode}\"}} {}",
            self.acquire_errors_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_release_total Total lazy-memory lease releases."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_release_total counter");
        let _ = writeln!(
            out,
            "mabox_ublk_release_total{{mode=\"{mode}\"}} {}",
            self.release_total.load(Ordering::Relaxed)
        );

        self.acquire_duration.render_prometheus(
            &mut out,
            "mabox_ublk_acquire_duration_seconds",
            "Latency of lazy-memory lease acquisition in seconds.",
            &format!("mode=\"{mode}\""),
        );

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_read_ops_total Total shared page-cache read operations served."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_read_ops_total counter");
        let _ = writeln!(
            out,
            "mabox_ublk_read_ops_total {}",
            self.read_ops_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_read_bytes_total Total bytes served through the shared memory provider."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_read_bytes_total counter");
        let _ = writeln!(
            out,
            "mabox_ublk_read_bytes_total {}",
            self.read_bytes_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_cache_hits_total Shared template page-cache chunk hits."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_cache_hits_total counter");
        let _ = writeln!(
            out,
            "mabox_ublk_cache_hits_total {}",
            self.cache_hits_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_cache_misses_total Shared template page-cache chunk misses."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_cache_misses_total counter");
        let _ = writeln!(
            out,
            "mabox_ublk_cache_misses_total {}",
            self.cache_misses_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_remote_misses_total Remote CAS Range-GET fetches triggered by cold misses."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_remote_misses_total counter");
        let _ = writeln!(
            out,
            "mabox_ublk_remote_misses_total {}",
            self.remote_misses_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_active_graphs Current number of deduplicated shared memory graphs."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_active_graphs gauge");
        let _ = writeln!(out, "mabox_ublk_active_graphs {}", status.active_graphs);

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_active_leases Current number of active VM graph leases."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_active_leases gauge");
        let _ = writeln!(out, "mabox_ublk_active_leases {}", status.active_leases);

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_logical_bytes_mapped Total guest memory bytes mapped across all active leases."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_logical_bytes_mapped gauge");
        let _ = writeln!(
            out,
            "mabox_ublk_logical_bytes_mapped {}",
            status.total_logical_bytes_mapped
        );

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_deduplicated_graph_bytes Unique physical template graph bytes backing active leases."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_deduplicated_graph_bytes gauge");
        let _ = writeln!(
            out,
            "mabox_ublk_deduplicated_graph_bytes {}",
            status.deduplicated_graph_bytes
        );

        let _ = writeln!(
            out,
            "# HELP mabox_ublk_uptime_seconds Provider daemon uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE mabox_ublk_uptime_seconds gauge");
        let _ = writeln!(
            out,
            "mabox_ublk_uptime_seconds {:.3}",
            self.started_at.elapsed().as_secs_f64()
        );

        out
    }
}

struct GraphEntry {
    graph_digest: String,
    backend: Box<dyn SharedMemoryBackend>,
    cache: Arc<SharedPageCache>,
    leases: HashSet<String>,
    fsm: UblkGraphLeaseState,
    created_unix_ms: u64,
}

struct ActiveLease {
    lease_id: String,
    sandbox_id: String,
    checkpoint_id: String,
    graph_digest: String,
    backend_path: PathBuf,
    acquired_unix_ms: u64,
}

struct LeaseTable {
    graphs: HashMap<String, GraphEntry>,
    leases: HashMap<String, ActiveLease>,
    next_seq: u64,
}

/// Reference-counted template graph lease manager (ADR-008).
pub struct LeaseManager {
    storage: LayerStore,
    factory: Arc<dyn MemoryBackendFactory>,
    stats: Arc<UblkProviderStats>,
    graph_cache_bytes: usize,
    table: Mutex<LeaseTable>,
    /// Per-`graph_digest` single-flight locks serializing slow initialization,
    /// CAS pin/unpin transitions, and final-lease teardown without blocking
    /// unrelated graphs. Always acquired BEFORE `self.table`.
    graph_locks: Mutex<HashMap<String, Weak<Mutex<()>>>>,
}

impl LeaseManager {
    /// Creates a new lease manager backed by `storage` and `factory`.
    #[must_use]
    pub fn new(storage: LayerStore, factory: Arc<dyn MemoryBackendFactory>) -> Self {
        Self {
            storage,
            factory,
            stats: Arc::new(UblkProviderStats::new()),
            graph_cache_bytes: DEFAULT_GRAPH_CACHE_BYTES,
            table: Mutex::new(LeaseTable {
                graphs: HashMap::new(),
                leases: HashMap::new(),
                next_seq: 1,
            }),
            graph_locks: Mutex::new(HashMap::new()),
        }
    }

    fn graph_lock(&self, graph_digest: &str) -> Arc<Mutex<()>> {
        let mut locks = self
            .graph_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(weak) = locks.get(graph_digest)
            && let Some(lock) = weak.upgrade()
        {
            return lock;
        }
        if locks.len() > 256 {
            locks.retain(|_, weak| weak.strong_count() > 0);
        }
        let lock = Arc::new(Mutex::new(()));
        locks.insert(graph_digest.to_owned(), Arc::downgrade(&lock));
        lock
    }

    /// Overrides the per-graph shared chunk cache budget in bytes.
    #[must_use]
    pub fn with_graph_cache_bytes(mut self, bytes: usize) -> Self {
        self.graph_cache_bytes = bytes;
        self
    }

    /// Returns a handle to the provider's lock-free telemetry counters.
    #[must_use]
    pub fn stats(&self) -> Arc<UblkProviderStats> {
        Arc::clone(&self.stats)
    }

    /// Acquires (or reuses via reference counting) a read-only shared memory
    /// backend for `manifest`.
    ///
    /// # Errors
    ///
    /// Returns [`UblkError`] if `sandbox_id`/`checkpoint_id` are invalid, the
    /// manifest memory layers cannot be opened/verified, or backend creation fails.
    #[allow(clippy::too_many_lines)]
    pub fn acquire(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        manifest: &CheckpointManifest,
    ) -> Result<AcquireResponse, UblkError> {
        let started = Instant::now();
        if sandbox_id.trim().is_empty() || sandbox_id.chars().any(char::is_control) {
            self.stats.inc_acquire_error();
            return Err(UblkError::InvalidRequest(
                "sandbox_id must be a non-empty printable string".to_owned(),
            ));
        }
        if checkpoint_id.trim().is_empty() || checkpoint_id.chars().any(char::is_control) {
            self.stats.inc_acquire_error();
            return Err(UblkError::InvalidRequest(
                "checkpoint_id must be a non-empty printable string".to_owned(),
            ));
        }

        let graph_digest = compute_graph_digest(manifest).as_str().to_owned();
        let now_ms = unix_now_ms();

        // Serialize initialization and teardown per `graph_digest` so concurrent
        // acquires never double-create/unlink shared backends, failed acquires
        // never strip a live graph's CAS pins, and final-lease release never
        // races with re-acquire.
        let digest_lock = self.graph_lock(&graph_digest);
        let _digest_guard = digest_lock
            .lock()
            .map_err(|_| UblkError::Backend("graph lease lock poisoned".to_owned()))?;

        // Fast path: reuse an already-active shared backend for `graph_digest`!
        {
            let mut guard = self
                .table
                .lock()
                .map_err(|_| UblkError::Backend("lease table lock poisoned".to_owned()))?;
            let next_seq = guard.next_seq;
            let lease_id = format!("lease-{next_seq}-{}", &graph_digest[..12]);
            if let Some(entry) = guard.graphs.get_mut(&graph_digest) {
                let outcome =
                    UblkGraphLeaseFsm::step(&entry.fsm, &UblkGraphLeaseEvent::AcquireReuse)
                        .map_err(|err| {
                            UblkError::Backend(format!(
                                "ublk graph lease fsm rejected reuse: {err:?}"
                            ))
                        })?;
                mabox_core::invariant!(
                    UblkGraphLeaseFsm::check_invariants(&outcome.state).is_ok(),
                    "ublk graph lease invariant violated on reuse"
                );
                mabox_core::invariant!(
                    outcome.effects == [UblkGraphLeaseEffect::ReuseExistingBackend],
                    "ublk graph lease reuse must emit ReuseExistingBackend"
                );
                entry.fsm = outcome.state;
                entry.leases.insert(lease_id.clone());
                let backend_path = entry.backend.backend_path().to_path_buf();
                let backend_kind = entry.backend.backend_kind().to_owned();
                let refcount = entry.leases.len();
                mabox_core::invariant!(
                    usize::try_from(entry.fsm.active_leases) == Ok(refcount),
                    "ublk graph lease refcount diverged from FSM state"
                );
                guard.next_seq = next_seq.saturating_add(1);
                guard.leases.insert(
                    lease_id.clone(),
                    ActiveLease {
                        lease_id: lease_id.clone(),
                        sandbox_id: sandbox_id.to_owned(),
                        checkpoint_id: checkpoint_id.to_owned(),
                        graph_digest: graph_digest.clone(),
                        backend_path: backend_path.clone(),
                        acquired_unix_ms: now_ms,
                    },
                );
                self.stats.record_acquire(true, started.elapsed());
                tracing::info!(
                    sandbox_id = sandbox_id,
                    checkpoint_id = checkpoint_id,
                    graph_digest = %graph_digest,
                    lease_id = %lease_id,
                    refcount = refcount,
                    backend = %backend_path.display(),
                    "reused shared lazy-memory graph"
                );
                return Ok(AcquireResponse {
                    version: LAZY_MEMORY_PROTOCOL_VERSION,
                    ok: true,
                    lease_id,
                    backend_path,
                    graph_digest,
                    backend_kind,
                    refcount,
                    reused: true,
                });
            }
        }

        // Slow path (outside table lock): verify/open MemorySnapshotView and create backend.
        let view = match self.storage.open_memory_snapshot_view(manifest) {
            Ok(v) => Arc::new(v),
            Err(err) => {
                self.stats.inc_acquire_error();
                return Err(UblkError::Storage(err));
            }
        };
        let pin_owner = format!("ublk:{graph_digest}");
        let mut pin_digests = Vec::new();
        if let Some(memory) = manifest.memory.as_ref() {
            pin_digests.push(memory.digest.clone());
        }
        if let Some(idx) = &manifest.memory_chunk_index {
            pin_digests.push(idx.chunked_blob.digest.clone());
        }
        for layer in &manifest.memory_layers {
            if let Some(packed) = &layer.packed_blob {
                pin_digests.push(packed.digest.clone());
            } else {
                for chunk in &layer.chunks {
                    pin_digests.push(chunk.blob.digest.clone());
                }
            }
        }
        for digest in &pin_digests {
            if let Err(err) = self.storage.pin(&pin_owner, digest) {
                let _ = self.storage.unpin_owner(&pin_owner);
                self.stats.inc_acquire_error();
                return Err(UblkError::Storage(err));
            }
        }

        let cache = Arc::new(SharedPageCache::new(
            view,
            Arc::clone(&self.stats),
            self.graph_cache_bytes,
        ));
        let mut backend = match self.factory.create(&graph_digest, Arc::clone(&cache)) {
            Ok(b) => b,
            Err(err) => {
                let _ = self.storage.unpin_owner(&pin_owner);
                self.stats.inc_acquire_error();
                return Err(err);
            }
        };

        let mut guard = self
            .table
            .lock()
            .map_err(|_| UblkError::Backend("lease table lock poisoned".to_owned()))?;
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        let lease_id = format!("lease-{seq}-{}", &graph_digest[..12]);

        // Handle concurrent race where another thread registered the same `graph_digest`
        // while we were initializing: drive state & teardown intent through `UblkGraphLeaseFsm`
        // so duplicate backends shut down cleanly without ever unpinning live CAS pins.
        let prev_fsm = guard
            .graphs
            .get(&graph_digest)
            .map_or_else(UblkGraphLeaseState::idle, |existing| existing.fsm);
        let outcome = UblkGraphLeaseFsm::step(&prev_fsm, &UblkGraphLeaseEvent::AcquireCommitted)
            .map_err(|err| {
                UblkError::Backend(format!("ublk graph lease fsm rejected acquire: {err:?}"))
            })?;
        mabox_core::invariant!(
            UblkGraphLeaseFsm::check_invariants(&outcome.state).is_ok(),
            "ublk graph lease invariant violated on acquire commit"
        );
        let (backend_path, backend_kind, refcount, reused) = match outcome.effects.as_slice() {
            [UblkGraphLeaseEffect::ShutdownDuplicateBackendKeepPins] => {
                backend.shutdown();
                let existing = guard.graphs.get_mut(&graph_digest).ok_or_else(|| {
                    UblkError::Backend(
                        "active ublk graph entry missing after FSM commit".to_owned(),
                    )
                })?;
                existing.fsm = outcome.state;
                existing.leases.insert(lease_id.clone());
                let refcount = existing.leases.len();
                mabox_core::invariant!(
                    usize::try_from(existing.fsm.active_leases) == Ok(refcount),
                    "ublk graph lease refcount diverged from FSM state"
                );
                (
                    existing.backend.backend_path().to_path_buf(),
                    existing.backend.backend_kind().to_owned(),
                    refcount,
                    true,
                )
            }
            [UblkGraphLeaseEffect::RegisterNewGraph] => {
                let path = backend.backend_path().to_path_buf();
                let kind = backend.backend_kind().to_owned();
                let mut leases = HashSet::new();
                leases.insert(lease_id.clone());
                guard.graphs.insert(
                    graph_digest.clone(),
                    GraphEntry {
                        graph_digest: graph_digest.clone(),
                        backend,
                        cache,
                        leases,
                        fsm: outcome.state,
                        created_unix_ms: now_ms,
                    },
                );
                (path, kind, 1, false)
            }
            other => {
                return Err(UblkError::Backend(format!(
                    "unexpected ublk graph lease acquire effects: {other:?}"
                )));
            }
        };

        guard.leases.insert(
            lease_id.clone(),
            ActiveLease {
                lease_id: lease_id.clone(),
                sandbox_id: sandbox_id.to_owned(),
                checkpoint_id: checkpoint_id.to_owned(),
                graph_digest: graph_digest.clone(),
                backend_path: backend_path.clone(),
                acquired_unix_ms: now_ms,
            },
        );
        self.stats.record_acquire(reused, started.elapsed());
        tracing::info!(
            sandbox_id = sandbox_id,
            checkpoint_id = checkpoint_id,
            graph_digest = %graph_digest,
            lease_id = %lease_id,
            refcount = refcount,
            reused = reused,
            backend = %backend_path.display(),
            "acquired shared lazy-memory graph"
        );
        Ok(AcquireResponse {
            version: LAZY_MEMORY_PROTOCOL_VERSION,
            ok: true,
            lease_id,
            backend_path,
            graph_digest,
            backend_kind,
            refcount,
            reused,
        })
    }

    /// Releases a previously acquired lease, tearing down the shared backend
    /// and unpinning CAS blobs once its reference count reaches zero.
    ///
    /// # Errors
    ///
    /// Returns [`UblkError::UnknownLease`] if `lease_id` is not active.
    pub fn release(&self, lease_id: &str) -> Result<ReleaseResponse, UblkError> {
        // Peek `graph_digest` first, then release `self.table` so we always
        // acquire the per-digest lock BEFORE `self.table` (deadlock-free order).
        let graph_digest = {
            let guard = self
                .table
                .lock()
                .map_err(|_| UblkError::Backend("lease table lock poisoned".to_owned()))?;
            let Some(lease) = guard.leases.get(lease_id) else {
                return Err(UblkError::UnknownLease(lease_id.to_owned()));
            };
            lease.graph_digest.clone()
        };

        let digest_lock = self.graph_lock(&graph_digest);
        let _digest_guard = digest_lock
            .lock()
            .map_err(|_| UblkError::Backend("graph lease lock poisoned".to_owned()))?;

        let mut evicted_backend: Option<(String, Box<dyn SharedMemoryBackend>)> = None;
        let remaining_refcount = {
            let mut guard = self
                .table
                .lock()
                .map_err(|_| UblkError::Backend("lease table lock poisoned".to_owned()))?;
            let Some(lease) = guard.leases.remove(lease_id) else {
                return Err(UblkError::UnknownLease(lease_id.to_owned()));
            };
            let (remaining, should_evict) =
                if let Some(entry) = guard.graphs.get_mut(&lease.graph_digest) {
                    let outcome =
                        UblkGraphLeaseFsm::step(&entry.fsm, &UblkGraphLeaseEvent::ReleaseLease)
                            .map_err(|err| {
                                UblkError::Backend(format!(
                                    "ublk graph lease fsm rejected release: {err:?}"
                                ))
                            })?;
                    mabox_core::invariant!(
                        UblkGraphLeaseFsm::check_invariants(&outcome.state).is_ok(),
                        "ublk graph lease invariant violated on release"
                    );
                    entry.fsm = outcome.state;
                    entry.leases.remove(lease_id);
                    let remaining = entry.leases.len();
                    mabox_core::invariant!(
                        usize::try_from(entry.fsm.active_leases) == Ok(remaining),
                        "ublk graph lease refcount diverged from FSM state"
                    );
                    let evict = outcome
                        .effects
                        .contains(&UblkGraphLeaseEffect::ShutdownBackendAndUnpinCas);
                    (remaining, evict)
                } else {
                    (0, false)
                };
            if should_evict && let Some(entry) = guard.graphs.remove(&lease.graph_digest) {
                evicted_backend = Some((entry.graph_digest, entry.backend));
            }
            remaining
        };

        if let Some((graph_digest, mut backend)) = evicted_backend {
            backend.shutdown();
            let _ = self.storage.unpin_owner(&format!("ublk:{graph_digest}"));
            tracing::info!(
                lease_id = lease_id,
                graph_digest = %graph_digest,
                "released final lease and destroyed shared memory backend"
            );
        } else {
            tracing::info!(
                lease_id = lease_id,
                remaining_refcount = remaining_refcount,
                "released shared lazy-memory lease"
            );
        }
        self.stats.inc_release();
        Ok(ReleaseResponse {
            version: LAZY_MEMORY_PROTOCOL_VERSION,
            ok: true,
            released: true,
            remaining_refcount,
        })
    }

    /// Returns a direct shared-cache handle for an active `graph_digest` (used by benchmarks/tests).
    #[must_use]
    pub fn graph_cache(&self, graph_digest: &str) -> Option<Arc<SharedPageCache>> {
        self.table
            .lock()
            .ok()
            .and_then(|g| g.graphs.get(graph_digest).map(|e| Arc::clone(&e.cache)))
    }

    /// Lists all active sandbox leases sorted deterministically by `lease_id`.
    #[must_use]
    pub fn list_leases(&self) -> Vec<LeaseSummary> {
        let Ok(guard) = self.table.lock() else {
            return Vec::new();
        };
        let mut out: Vec<LeaseSummary> = guard
            .leases
            .values()
            .map(|l| LeaseSummary {
                lease_id: l.lease_id.clone(),
                sandbox_id: l.sandbox_id.clone(),
                checkpoint_id: l.checkpoint_id.clone(),
                graph_digest: l.graph_digest.clone(),
                backend_path: l.backend_path.clone(),
                acquired_unix_ms: l.acquired_unix_ms,
            })
            .collect();
        out.sort_by(|a, b| a.lease_id.cmp(&b.lease_id));
        out
    }

    /// Returns a live status snapshot of active graphs, leases, and deduplication savings.
    #[must_use]
    pub fn status(&self) -> ProviderStatusReport {
        let (graphs, active_leases, total_logical, dedup_bytes) =
            if let Ok(guard) = self.table.lock() {
                let mut list: Vec<GraphSummary> = guard
                    .graphs
                    .values()
                    .map(|e| GraphSummary {
                        graph_digest: e.graph_digest.clone(),
                        backend_kind: e.backend.backend_kind().to_owned(),
                        backend_path: e.backend.backend_path().to_path_buf(),
                        device_id: e.backend.device_id(),
                        logical_bytes: e.backend.logical_bytes(),
                        refcount: e.leases.len(),
                        created_unix_ms: e.created_unix_ms,
                    })
                    .collect();
                list.sort_by(|a, b| a.graph_digest.cmp(&b.graph_digest));
                let total_logical = list.iter().fold(0_u64, |acc, g| {
                    acc.saturating_add(
                        g.logical_bytes
                            .saturating_mul(u64::try_from(g.refcount).unwrap_or(0)),
                    )
                });
                let dedup_bytes = list
                    .iter()
                    .fold(0_u64, |acc, g| acc.saturating_add(g.logical_bytes));
                (list, guard.leases.len(), total_logical, dedup_bytes)
            } else {
                (Vec::new(), 0, 0, 0)
            };

        ProviderStatusReport {
            backend_mode: self.factory.mode().as_str().to_owned(),
            ublk_supported: is_ublk_supported(),
            active_graphs: graphs.len(),
            active_leases,
            acquire_total: self.stats.acquire_total.load(Ordering::Relaxed),
            acquire_reused_total: self.stats.acquire_reused_total.load(Ordering::Relaxed),
            release_total: self.stats.release_total.load(Ordering::Relaxed),
            read_ops_total: self.stats.read_ops_total.load(Ordering::Relaxed),
            read_bytes_total: self.stats.read_bytes_total.load(Ordering::Relaxed),
            zero_reads_total: self.stats.zero_reads_total.load(Ordering::Relaxed),
            cache_hits_total: self.stats.cache_hits_total.load(Ordering::Relaxed),
            cache_misses_total: self.stats.cache_misses_total.load(Ordering::Relaxed),
            remote_misses_total: self.stats.remote_misses_total.load(Ordering::Relaxed),
            total_logical_bytes_mapped: total_logical,
            deduplicated_graph_bytes: dedup_bytes,
            graphs,
        }
    }

    /// Renders Prometheus `0.0.4` exposition metrics for this provider daemon.
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let status = self.status();
        self.stats.render_prometheus(&status)
    }

    /// Shuts down all active devices and releases all CAS owner pins (called on daemon stop).
    pub fn shutdown_all(&self) {
        let drained: Vec<(String, Box<dyn SharedMemoryBackend>)> = {
            let Ok(mut guard) = self.table.lock() else {
                return;
            };
            guard.leases.clear();
            guard
                .graphs
                .drain()
                .filter_map(|(digest, entry)| {
                    let outcome =
                        UblkGraphLeaseFsm::step(&entry.fsm, &UblkGraphLeaseEvent::ForceShutdownAll)
                            .ok()?;
                    mabox_core::invariant!(
                        UblkGraphLeaseFsm::check_invariants(&outcome.state).is_ok(),
                        "ublk graph lease invariant violated on shutdown_all"
                    );
                    outcome
                        .effects
                        .contains(&UblkGraphLeaseEffect::ShutdownBackendAndUnpinCas)
                        .then_some((digest, entry.backend))
                })
                .collect()
        };
        for (digest, mut backend) in drained {
            let digest_lock = self.graph_lock(&digest);
            let _digest_guard = digest_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            backend.shutdown();
            let _ = self.storage.unpin_owner(&format!("ublk:{digest}"));
        }
    }
}

impl Drop for LeaseManager {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use mabox_storage::{CheckpointManifest, LayerStore};

    use super::LeaseManager;
    use crate::UblkError;
    use crate::backend::{BackendMode, MemoryBackendFactory, SharedMemoryBackend, SharedPageCache};

    struct TestBackend {
        path: PathBuf,
        logical_bytes: u64,
        shutdown_delay: Duration,
        shutdown_count: Arc<AtomicUsize>,
    }

    impl SharedMemoryBackend for TestBackend {
        fn backend_kind(&self) -> &'static str {
            "test-mock"
        }

        fn backend_path(&self) -> &Path {
            &self.path
        }

        fn device_id(&self) -> i32 {
            -1
        }

        fn logical_bytes(&self) -> u64 {
            self.logical_bytes
        }

        fn shutdown(&mut self) {
            if !self.shutdown_delay.is_zero() {
                thread::sleep(self.shutdown_delay);
            }
            self.shutdown_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct SlowFactory {
        create_delay: Duration,
        shutdown_delay: Duration,
        create_count: Arc<AtomicUsize>,
        shutdown_count: Arc<AtomicUsize>,
    }

    impl MemoryBackendFactory for SlowFactory {
        fn mode(&self) -> BackendMode {
            BackendMode::SharedFile
        }

        fn create(
            &self,
            graph_digest: &str,
            cache: Arc<SharedPageCache>,
        ) -> Result<Box<dyn SharedMemoryBackend>, UblkError> {
            self.create_count.fetch_add(1, Ordering::SeqCst);
            if !self.create_delay.is_zero() {
                thread::sleep(self.create_delay);
            }
            Ok(Box::new(TestBackend {
                path: PathBuf::from(format!("/tmp/mock-{graph_digest}.mem")),
                logical_bytes: cache.logical_bytes(),
                shutdown_delay: self.shutdown_delay,
                shutdown_count: Arc::clone(&self.shutdown_count),
            }))
        }
    }

    fn setup_manifest(label: &str) -> (PathBuf, LayerStore, CheckpointManifest) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root = std::env::temp_dir().join(format!(
            "mabox-ublk-lease-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("mkdir");
        let storage = LayerStore::new(root.join("storage"));
        let mem_file = root.join("guest.mem");
        let rootfs_file = root.join("rootfs.ext4");
        let vmstate_file = root.join("vm.state");
        fs::write(&mem_file, vec![0x42_u8; 16 * 1024]).expect("mem");
        fs::write(&rootfs_file, b"rootfs").expect("rootfs");
        fs::write(&vmstate_file, b"vmstate").expect("vmstate");
        let base_blob = storage.put_file(&rootfs_file).expect("put rootfs");
        let manifest = storage
            .commit_checkpoint_with_options(
                "sb-lease",
                "cp-1",
                &base_blob.digest,
                &rootfs_file,
                &vmstate_file,
                &mem_file,
                None,
                true,
            )
            .expect("commit checkpoint");
        (root, storage, manifest)
    }

    #[test]
    fn concurrent_acquire_is_single_flight_per_graph_digest() {
        let (root, storage, manifest) = setup_manifest("single-flight");
        let create_count = Arc::new(AtomicUsize::new(0));
        let shutdown_count = Arc::new(AtomicUsize::new(0));
        let factory = Arc::new(SlowFactory {
            create_delay: Duration::from_millis(40),
            shutdown_delay: Duration::ZERO,
            create_count: Arc::clone(&create_count),
            shutdown_count: Arc::clone(&shutdown_count),
        });
        let manager = Arc::new(LeaseManager::new(storage, factory));
        let barrier = Arc::new(Barrier::new(4));

        let mut threads = Vec::new();
        for idx in 0..4 {
            let mgr = Arc::clone(&manager);
            let bar = Arc::clone(&barrier);
            let mf = manifest.clone();
            threads.push(thread::spawn(move || {
                bar.wait();
                mgr.acquire(&format!("sb-{idx}"), "cp-1", &mf)
                    .expect("acquire")
            }));
        }

        let responses: Vec<_> = threads
            .into_iter()
            .map(|h| h.join().expect("join"))
            .collect();
        assert_eq!(
            create_count.load(Ordering::SeqCst),
            1,
            "concurrent acquires for the same graph digest must invoke factory.create once"
        );
        assert_eq!(shutdown_count.load(Ordering::SeqCst), 0);
        assert_eq!(manager.status().active_graphs, 1);
        assert_eq!(manager.status().active_leases, 4);

        for resp in responses {
            manager.release(&resp.lease_id).expect("release");
        }
        assert_eq!(shutdown_count.load(Ordering::SeqCst), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn final_release_serializes_against_concurrent_reacquire() {
        let (root, storage, manifest) = setup_manifest("release-reacquire");
        let create_count = Arc::new(AtomicUsize::new(0));
        let shutdown_count = Arc::new(AtomicUsize::new(0));
        let factory = Arc::new(SlowFactory {
            create_delay: Duration::ZERO,
            shutdown_delay: Duration::from_millis(50),
            create_count: Arc::clone(&create_count),
            shutdown_count: Arc::clone(&shutdown_count),
        });
        let manager = Arc::new(LeaseManager::new(storage, factory));
        let first = manager.acquire("sb-1", "cp-1", &manifest).expect("first");
        assert_eq!(create_count.load(Ordering::SeqCst), 1);

        let mgr_rel = Arc::clone(&manager);
        let first_id = first.lease_id.clone();
        let rel_thread = thread::spawn(move || mgr_rel.release(&first_id).expect("release"));
        thread::sleep(Duration::from_millis(10));
        let second = manager.acquire("sb-2", "cp-1", &manifest).expect("second");
        rel_thread.join().expect("rel join");

        // Teardown completed before the second graph was created, and the new
        // lease remains live with refcount 1.
        assert_eq!(shutdown_count.load(Ordering::SeqCst), 1);
        assert_eq!(create_count.load(Ordering::SeqCst), 2);
        assert_eq!(manager.status().active_graphs, 1);
        assert_eq!(manager.status().active_leases, 1);
        manager.release(&second.lease_id).expect("release second");
        assert_eq!(shutdown_count.load(Ordering::SeqCst), 2);
        let _ = fs::remove_dir_all(&root);
    }
}
