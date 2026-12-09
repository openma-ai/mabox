//! Durable write-ahead queue and bounded background uploader for asynchronous
//! remote checkpoint publication (ADR-013 PR C).
//!
//! Both `pause` and `snapshot` share one unified two-phase pipeline:
//! 1. Synchronously commit immutable local CAS objects, atomic local manifest,
//!    cache eviction pins, and a durable WAL record under
//!    `<storage_root>/pending_remote_uploads/`.
//! 2. Asynchronously build the seekable `memory_chunk_index` (when enabled) and
//!    publish blobs + manifest to S3/GCS with bounded concurrency, exponential
//!    backoff retries, disk-admission backpressure, crash-recovery startup
//!    replay, and graceful shutdown drain.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mabox_core::fsm::checkpoint::{
    UploadAdmissionDecision, UploadAttemptOutcome, UploadBarrierStatus, UploadEnqueueDecision,
    UploadQueueState, UploadRetryDecision, evaluate_upload_attempt,
};
use serde::{Deserialize, Serialize};

use crate::{CheckpointManifest, Digest, LayerStore, StorageError};

/// Default bounded concurrency for background remote snapshot uploads.
pub const DEFAULT_SNAPSHOT_UPLOAD_CONCURRENCY: usize = 4;

/// Maximum bounded concurrency permitted for background remote snapshot uploads.
pub const MAX_SNAPSHOT_UPLOAD_CONCURRENCY: usize = 32;

/// Durable write-ahead record persisted under `<root>/pending_remote_uploads/`
/// while a locally committed checkpoint or raw CAS pack blob awaits remote
/// object-store publication.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PendingRemoteUpload {
    pub sandbox_id: String,
    pub checkpoint_id: String,
    /// All immutable local CAS digests that must remain pinned against cache
    /// eviction until remote publication succeeds or the checkpoint/pack is deleted.
    pub blobs: Vec<Digest>,
    /// Estimated local disk footprint reserved against the upload backpressure budget.
    pub estimated_bytes: u64,
    /// Whether `publish_checkpoint_remote` should build `memory_chunk_index`
    /// in the background before uploading.
    #[serde(default)]
    pub needs_memory_chunk_index: bool,
    /// When `Some(digest)`, uploads this single immutable local CAS blob raw
    /// (bypassing outer transport compression so HTTP `206 Range` fetches work
    /// at exact byte offsets on remote OSS) instead of a checkpoint manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_blob_digest: Option<Digest>,
    pub enqueued_at_unix_ms: u64,
}

impl PendingRemoteUpload {
    /// Builds a durable write-ahead upload entry for one raw immutable CAS blob
    /// (such as a coalesced exchange Pack Blob).
    #[must_use]
    pub fn for_raw_blob(
        owner_id: impl Into<String>,
        pack_id: impl Into<String>,
        digest: Digest,
        estimated_bytes: u64,
        enqueued_at_unix_ms: u64,
    ) -> Self {
        Self {
            sandbox_id: owner_id.into(),
            checkpoint_id: pack_id.into(),
            blobs: vec![digest.clone()],
            estimated_bytes,
            needs_memory_chunk_index: false,
            raw_blob_digest: Some(digest),
            enqueued_at_unix_ms,
        }
    }
}

/// Result returned by [`LayerStore::commit_checkpoint_local`] and
/// [`LayerStore::commit_incremental_checkpoint_local`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckpointLocalCommit {
    /// Local immutable checkpoint manifest (immediately usable for local restore/fork).
    pub manifest: CheckpointManifest,
    /// Present when a remote backend is configured and background publication is queued.
    pub pending_upload: Option<PendingRemoteUpload>,
}

/// Terminal outcome emitted after the background uploader finishes (or exhausts
/// retries) for one queued checkpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckpointUploadOutcome {
    Durable {
        sandbox_id: String,
        checkpoint_id: String,
    },
    Failed {
        sandbox_id: String,
        checkpoint_id: String,
        reason: String,
    },
}

/// Configuration for [`CheckpointUploadManager`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckpointUploadConfig {
    /// Bounded number of concurrent remote checkpoint uploads (`1..=32`, default `4`).
    pub max_inflight: usize,
    /// Disk-admission watermark for queued + in-flight upload bytes (`0` disables backpressure).
    pub max_pending_bytes: u64,
    /// Base exponential retry delay on transient remote publish errors.
    pub retry_base_delay: Duration,
    /// Upper bound on exponential retry backoff.
    pub retry_max_delay: Duration,
    /// Maximum publish attempts before marking an upload failed.
    pub max_attempts: u32,
}

impl Default for CheckpointUploadConfig {
    fn default() -> Self {
        Self {
            max_inflight: DEFAULT_SNAPSHOT_UPLOAD_CONCURRENCY,
            // 16 GiB default cap when caller does not supply a disk-derived budget.
            max_pending_bytes: 16 * 1024 * 1024 * 1024,
            retry_base_delay: Duration::from_millis(250),
            retry_max_delay: Duration::from_secs(10),
            max_attempts: 8,
        }
    }
}

type UploadCallback = Arc<dyn Fn(CheckpointUploadOutcome) + Send + Sync>;

struct QueueState {
    /// Authoritative pure Sans-I/O upload queue, backpressure reservation,
    /// worker claim, and durability barrier state (`UploadQueueFsm`).
    fsm: UploadQueueState<(String, String)>,
    /// Upload payloads keyed by `(sandbox_id, checkpoint_id)` for queued items.
    payloads: BTreeMap<(String, String), PendingRemoteUpload>,
    callback: Option<UploadCallback>,
}

const MAX_TRACKED_OUTCOMES: usize = 4096;
const ADMISSION_RESERVATION_TTL_MS: u64 = 5_000;

struct UploadQueueInner {
    store: LayerStore,
    config: CheckpointUploadConfig,
    started_at: Instant,
    state: Mutex<QueueState>,
    work_cv: Condvar,
    space_cv: Condvar,
    done_cv: Condvar,
}

impl UploadQueueInner {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

struct ShutdownGuard {
    inner: Arc<UploadQueueInner>,
}

impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.fsm.request_shutdown();
        self.inner.work_cv.notify_all();
        self.inner.space_cv.notify_all();
        self.inner.done_cv.notify_all();
    }
}

/// Bounded multi-threaded background uploader managing durable remote checkpoint
/// publication, disk-admission backpressure, crash-recovery WAL replay, and
/// graceful drain synchronization.
#[derive(Clone)]
pub struct CheckpointUploadManager {
    inner: Arc<UploadQueueInner>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    _shutdown_guard: Arc<ShutdownGuard>,
}

impl std::fmt::Debug for CheckpointUploadManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckpointUploadManager")
            .field("max_inflight", &self.inner.config.max_inflight)
            .field("max_pending_bytes", &self.inner.config.max_pending_bytes)
            .field("pending_count", &self.pending_count())
            .field("pending_bytes", &self.pending_bytes())
            .finish_non_exhaustive()
    }
}

impl CheckpointUploadManager {
    /// Starts a bounded background upload pool for `store`.
    #[must_use]
    pub fn new(store: LayerStore, mut config: CheckpointUploadConfig) -> Self {
        config.max_inflight = config
            .max_inflight
            .clamp(1, MAX_SNAPSHOT_UPLOAD_CONCURRENCY);
        config.max_attempts = config.max_attempts.max(1);
        let worker_count = config.max_inflight;
        let max_pending_bytes = config.max_pending_bytes;
        let inner = Arc::new(UploadQueueInner {
            store,
            config,
            started_at: Instant::now(),
            state: Mutex::new(QueueState {
                fsm: UploadQueueState::new(max_pending_bytes, MAX_TRACKED_OUTCOMES),
                payloads: BTreeMap::new(),
                callback: None,
            }),
            work_cv: Condvar::new(),
            space_cv: Condvar::new(),
            done_cv: Condvar::new(),
        });
        let mut handles = Vec::with_capacity(worker_count);
        for idx in 0..worker_count {
            let worker_inner = Arc::clone(&inner);
            if let Ok(handle) = thread::Builder::new()
                .name(format!("mabox-cp-upload-{idx}"))
                .spawn(move || upload_worker_loop(&worker_inner))
            {
                handles.push(handle);
            }
        }
        {
            let mut guard = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.fsm.set_workers_alive(!handles.is_empty());
        }
        let shutdown_guard = Arc::new(ShutdownGuard {
            inner: Arc::clone(&inner),
        });
        Self {
            inner,
            workers: Arc::new(Mutex::new(handles)),
            _shutdown_guard: shutdown_guard,
        }
    }

    /// Registers a callback invoked on every terminal upload completion or failure.
    pub fn set_callback<F>(&self, callback: F)
    where
        F: Fn(CheckpointUploadOutcome) + Send + Sync + 'static,
    {
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.callback = Some(Arc::new(callback));
    }

    /// Removes any registered completion callback, releasing any captured sender
    /// handles during graceful shutdown.
    pub fn clear_callback(&self) {
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.callback = None;
    }

    /// Returns the number of queued + currently uploading checkpoints.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fsm
            .active_count()
    }

    /// Returns total estimated bytes reserved by queued + in-flight uploads.
    #[must_use]
    pub fn pending_bytes(&self) -> u64 {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fsm
            .pending_bytes
    }

    /// Returns `true` when `(sandbox_id, checkpoint_id)` is still queued or uploading.
    #[must_use]
    pub fn is_pending(&self, sandbox_id: &str, checkpoint_id: &str) -> bool {
        let key = (sandbox_id.to_owned(), checkpoint_id.to_owned());
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fsm
            .is_active(&key)
    }

    /// Enforces pre-pause disk-admission backpressure: if admitting
    /// `estimated_bytes` would exceed `max_pending_bytes` while other uploads
    /// are already active, waits until in-flight uploads free budget (or
    /// `timeout` expires).
    ///
    /// A single snapshot larger than `max_pending_bytes` is always admitted once
    /// the queue becomes empty so a large VM can never deadlock.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Backend`] if backpressure waits past `timeout`.
    pub fn admit_or_wait(
        &self,
        estimated_bytes: u64,
        timeout: Duration,
    ) -> Result<(), StorageError> {
        let budget = self.inner.config.max_pending_bytes;
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            let now = Instant::now();
            let now_ms = self.inner.now_ms();
            match guard
                .fsm
                .admit(now_ms, estimated_bytes, ADMISSION_RESERVATION_TTL_MS)
            {
                UploadAdmissionDecision::RejectShutdown => {
                    return Err(StorageError::Backend(
                        "checkpoint upload manager is shut down".into(),
                    ));
                }
                UploadAdmissionDecision::RejectNoWorkers => {
                    return Err(StorageError::Backend(
                        "checkpoint upload manager has no live worker threads".into(),
                    ));
                }
                UploadAdmissionDecision::BypassBudget
                | UploadAdmissionDecision::AdmitAndReserve => {
                    return Ok(());
                }
                UploadAdmissionDecision::WaitForSpace => {}
            }
            if now >= deadline {
                return Err(StorageError::Backend(format!(
                    "async snapshot upload backpressure timeout after {} ms (pending_bytes={}, reserved_bytes={}, requested_bytes={}, budget_bytes={})",
                    timeout.as_millis(),
                    guard.fsm.pending_bytes,
                    guard.fsm.reserved_bytes,
                    estimated_bytes,
                    budget
                )));
            }
            let wake_at = guard
                .fsm
                .next_reservation_expiry_ms()
                .map_or(deadline, |exp_ms| {
                    deadline.min(self.inner.started_at + Duration::from_millis(exp_ms))
                });
            let wait = wake_at.saturating_duration_since(now);
            let (next_guard, _) = self
                .inner
                .space_cv
                .wait_timeout(guard, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
        }
    }

    /// Enqueues one locally committed checkpoint for background remote upload,
    /// returning an error if the manager has already shut down or has no live
    /// worker threads.
    ///
    /// Duplicate keys already queued or in-flight are coalesced idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Backend`] when the upload manager is shut down
    /// or failed to spawn worker threads.
    pub fn try_enqueue(&self, upload: PendingRemoteUpload) -> Result<(), StorageError> {
        let key = (upload.sandbox_id.clone(), upload.checkpoint_id.clone());
        let now_ms = self.inner.now_ms();
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard
            .fsm
            .enqueue(now_ms, key.clone(), upload.estimated_bytes)
        {
            UploadEnqueueDecision::RejectedShutdown => {
                self.inner.space_cv.notify_all();
                self.inner.done_cv.notify_all();
                Err(StorageError::Backend(
                    "checkpoint upload manager is shut down".to_owned(),
                ))
            }
            UploadEnqueueDecision::RejectedNoWorkers => {
                self.inner.space_cv.notify_all();
                self.inner.done_cv.notify_all();
                Err(StorageError::Backend(
                    "checkpoint upload manager has no live worker threads".to_owned(),
                ))
            }
            UploadEnqueueDecision::CoalescedDuplicate => {
                self.inner.space_cv.notify_all();
                Ok(())
            }
            UploadEnqueueDecision::Enqueued => {
                guard.payloads.insert(key, upload);
                self.inner.work_cv.notify_one();
                Ok(())
            }
        }
    }

    /// Enqueues one locally committed checkpoint for background remote upload.
    /// Duplicate keys already queued or in-flight are coalesced idempotently.
    pub fn enqueue(&self, upload: PendingRemoteUpload) {
        let _ = self.try_enqueue(upload);
    }

    /// Persists a durable WAL entry, pins `digest` against cache eviction, and
    /// enqueues one locally committed raw CAS blob (such as a sealed coalesced
    /// Pack Blob) for asynchronous raw upload to remote object storage.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] when WAL persistence fails or the upload
    /// manager is shut down / has no live worker threads.
    pub fn enqueue_raw_blob(
        &self,
        owner_id: &str,
        pack_id: &str,
        digest: &Digest,
        estimated_bytes: u64,
    ) -> Result<PendingRemoteUpload, StorageError> {
        let now_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let pending = PendingRemoteUpload::for_raw_blob(
            owner_id,
            pack_id,
            digest.clone(),
            estimated_bytes,
            now_unix_ms,
        );
        self.inner.store.write_pending_remote_upload(&pending)?;
        self.inner
            .store
            .pin_upload_digests(std::slice::from_ref(digest));
        if let Err(err) = self.try_enqueue(pending.clone()) {
            if self
                .inner
                .store
                .remove_pending_remote_upload_checked(owner_id, pack_id)
                .unwrap_or(false)
            {
                self.inner
                    .store
                    .unpin_upload_digests(std::slice::from_ref(digest));
            }
            return Err(err);
        }
        Ok(pending)
    }

    /// Blocks until a queued raw blob upload `(owner_id, pack_id)` finishes
    /// remote publication (or fails / times out).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Backend`] if the upload fails, is not durable, or times out.
    pub fn wait_for_raw_blob(
        &self,
        owner_id: &str,
        pack_id: &str,
        digest: &Digest,
        timeout: Duration,
    ) -> Result<(), StorageError> {
        let key = (owner_id.to_owned(), pack_id.to_owned());
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            match guard.fsm.wait_barrier(&key) {
                UploadBarrierStatus::WaitActive => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(StorageError::Backend(format!(
                            "timed out waiting for raw blob {owner_id}/{pack_id} ({digest}) remote durability after {} ms",
                            timeout.as_millis()
                        )));
                    }
                    let wait = deadline.saturating_duration_since(now);
                    let (next_guard, _) = self
                        .inner
                        .done_cv
                        .wait_timeout(guard, wait)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard = next_guard;
                }
                UploadBarrierStatus::Failed => {
                    let reason = guard
                        .fsm
                        .failed_outcomes
                        .get(&key)
                        .map_or("unknown error", String::as_str);
                    return Err(StorageError::Backend(format!(
                        "remote upload failed for raw blob {owner_id}/{pack_id} ({digest}): {reason}"
                    )));
                }
                UploadBarrierStatus::Durable => return Ok(()),
                UploadBarrierStatus::CheckRemoteStore => break,
            }
        }
        drop(guard);
        if self.inner.store.is_blob_remote_durable(digest) {
            return Ok(());
        }
        Err(StorageError::Backend(format!(
            "raw blob {owner_id}/{pack_id} ({digest}) is not durable in remote storage"
        )))
    }

    /// Startup crash-recovery scan: reads all durable WAL entries from
    /// `<storage_root>/pending_remote_uploads/`, re-pins their referenced local
    /// CAS blobs against cache eviction, and re-enqueues them for remote upload.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if scanning the WAL directory fails or the
    /// upload manager cannot accept work.
    pub fn recover_pending_uploads(&self) -> Result<usize, StorageError> {
        let entries = self.inner.store.list_pending_remote_uploads()?;
        let mut recovered = 0_usize;
        let mut seen = BTreeSet::new();
        for entry in entries {
            let key = (entry.sandbox_id.clone(), entry.checkpoint_id.clone());
            if !seen.insert(key) {
                continue;
            }
            let blobs = entry.blobs.clone();
            self.inner.store.pin_upload_digests(&blobs);
            if let Err(err) = self.try_enqueue(entry) {
                self.inner.store.unpin_upload_digests(&blobs);
                return Err(err);
            }
            recovered += 1;
        }
        Ok(recovered)
    }

    /// Blocks until `(sandbox_id, checkpoint_id)` finishes background remote
    /// upload (the `wait_durable` barrier for drain, golden bake, or cold-restore
    /// callers).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Backend`] if the upload fails, is not durable, or times out.
    pub fn wait_for_checkpoint(
        &self,
        sandbox_id: &str,
        checkpoint_id: &str,
        timeout: Duration,
    ) -> Result<(), StorageError> {
        let key = (sandbox_id.to_owned(), checkpoint_id.to_owned());
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            match guard.fsm.wait_barrier(&key) {
                UploadBarrierStatus::WaitActive => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(StorageError::Backend(format!(
                            "timed out waiting for checkpoint {sandbox_id}/{checkpoint_id} remote durability after {} ms",
                            timeout.as_millis()
                        )));
                    }
                    let wait = deadline.saturating_duration_since(now);
                    let (next_guard, _) = self
                        .inner
                        .done_cv
                        .wait_timeout(guard, wait)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard = next_guard;
                }
                UploadBarrierStatus::Failed => {
                    let reason = guard
                        .fsm
                        .failed_outcomes
                        .get(&key)
                        .map_or("unknown error", String::as_str);
                    return Err(StorageError::Backend(format!(
                        "remote upload failed for checkpoint {sandbox_id}/{checkpoint_id}: {reason}"
                    )));
                }
                UploadBarrierStatus::Durable => return Ok(()),
                UploadBarrierStatus::CheckRemoteStore => break,
            }
        }
        drop(guard);
        if self
            .inner
            .store
            .is_checkpoint_remote_durable(sandbox_id, checkpoint_id)
        {
            return Ok(());
        }
        Err(StorageError::Backend(format!(
            "checkpoint {sandbox_id}/{checkpoint_id} is not durable in remote storage"
        )))
    }

    /// Blocks until every queued and in-flight remote upload finishes (used on
    /// graceful shutdown, deploy, scale-in, and Spot preemption drain).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Backend`] if `timeout` elapses before all uploads drain.
    pub fn wait_for_all_drained(&self, timeout: Duration) -> Result<(), StorageError> {
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !guard.fsm.is_drained() {
            let now = Instant::now();
            if now >= deadline {
                return Err(StorageError::Backend(format!(
                    "timed out draining {} pending remote snapshot uploads after {} ms",
                    guard.fsm.active_count(),
                    timeout.as_millis()
                )));
            }
            let wait = deadline.saturating_duration_since(now);
            let (next_guard, _) = self
                .inner
                .done_cv
                .wait_timeout(guard, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
        }
        Ok(())
    }

    /// Signals background worker threads to finish queued jobs and exit, joining
    /// their thread handles cleanly.
    pub fn shutdown(&self) {
        {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.fsm.request_shutdown();
            self.inner.work_cv.notify_all();
            self.inner.space_cv.notify_all();
            self.inner.done_cv.notify_all();
        }
        let handles: Vec<JoinHandle<()>> = {
            let mut workers = self
                .workers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *workers)
        };
        for handle in handles {
            let _ = handle.join();
        }
    }
}

#[allow(clippy::too_many_lines)]
fn upload_worker_loop(inner: &UploadQueueInner) {
    loop {
        let job = {
            let mut guard = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while guard.fsm.queued.is_empty() && !guard.fsm.is_shutdown() {
                guard = inner
                    .work_cv
                    .wait(guard)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            let Some(key) = guard.fsm.claim_next() else {
                // Queue is empty and shutdown was requested.
                break;
            };
            let Some(job) = guard.payloads.remove(&key) else {
                let _ = guard.fsm.complete(
                    &key,
                    false,
                    Some("missing queued upload payload".to_owned()),
                );
                inner.space_cv.notify_all();
                inner.done_cv.notify_all();
                continue;
            };
            job
        };

        let mut last_error = None;
        let mut backoff = inner.config.retry_base_delay;
        let max_backoff_ms =
            u64::try_from(inner.config.retry_max_delay.as_millis()).unwrap_or(u64::MAX);
        for attempt in 1..=inner.config.max_attempts {
            let (attempt_outcome, err_msg) = if let Some(raw_digest) = &job.raw_blob_digest {
                match inner.store.publish_local_raw_blob_remote(raw_digest) {
                    Ok(_) => {
                        if inner
                            .store
                            .remove_pending_remote_upload_checked(
                                &job.sandbox_id,
                                &job.checkpoint_id,
                            )
                            .unwrap_or(false)
                        {
                            inner.store.unpin_upload_digests(&job.blobs);
                        }
                        (UploadAttemptOutcome::Published, None)
                    }
                    Err(StorageError::BlobNotFound(_)) => (
                        UploadAttemptOutcome::ManifestRemoved,
                        Some("local raw blob removed before remote upload".to_owned()),
                    ),
                    Err(err) => (UploadAttemptOutcome::TransientError, Some(err.to_string())),
                }
            } else {
                match inner
                    .store
                    .publish_checkpoint_remote(&job.sandbox_id, &job.checkpoint_id)
                {
                    Ok(_) => (UploadAttemptOutcome::Published, None),
                    Err(StorageError::ManifestNotFound { .. }) => (
                        UploadAttemptOutcome::ManifestRemoved,
                        Some("checkpoint manifest removed before upload".to_owned()),
                    ),
                    Err(err) => (UploadAttemptOutcome::TransientError, Some(err.to_string())),
                }
            };
            let current_backoff_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX);
            match evaluate_upload_attempt(
                attempt_outcome,
                attempt,
                inner.config.max_attempts,
                current_backoff_ms,
                max_backoff_ms,
            ) {
                UploadRetryDecision::Succeeded => {
                    last_error = None;
                    break;
                }
                UploadRetryDecision::RemovedCheckUnpin => {
                    // Checkpoint was removed before upload finished; clean up WAL/pins
                    // only if we actually removed the WAL record (preventing double-unpin
                    // of shared base_layer blobs), and report failure instead of Durable.
                    if inner
                        .store
                        .remove_pending_remote_upload_checked(&job.sandbox_id, &job.checkpoint_id)
                        .unwrap_or(false)
                    {
                        inner.store.unpin_upload_digests(&job.blobs);
                    }
                    last_error = err_msg;
                    break;
                }
                UploadRetryDecision::RetryWithNextBackoffMs(next_ms) => {
                    last_error = err_msg;
                    thread::sleep(backoff);
                    backoff = Duration::from_millis(next_ms);
                }
                UploadRetryDecision::TerminalFailure => {
                    last_error = err_msg;
                    break;
                }
            }
        }

        let key = (job.sandbox_id.clone(), job.checkpoint_id.clone());
        let outcome = match last_error {
            None => CheckpointUploadOutcome::Durable {
                sandbox_id: job.sandbox_id.clone(),
                checkpoint_id: job.checkpoint_id.clone(),
            },
            Some(reason) => {
                // Retain the WAL file and pins on terminal failure so operator
                // inspection or worker restart can still recover the local blobs.
                CheckpointUploadOutcome::Failed {
                    sandbox_id: job.sandbox_id.clone(),
                    checkpoint_id: job.checkpoint_id.clone(),
                    reason,
                }
            }
        };

        // Invoke completion callback BEFORE removing `key` from `active` and
        // signaling `done_cv` so `wait_for_checkpoint` / `wait_for_all_drained`
        // strictly happens-after callback delivery.
        let callback = inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .callback
            .clone();
        if let Some(cb) = callback {
            cb(outcome.clone());
        }

        {
            let mut guard = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (succeeded, failure_reason) = match &outcome {
                CheckpointUploadOutcome::Durable { .. } => (true, None),
                CheckpointUploadOutcome::Failed { reason, .. } => (false, Some(reason.clone())),
            };
            let _ = guard.fsm.complete(&key, succeeded, failure_reason);
            inner.space_cv.notify_all();
            inner.done_cv.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ArtifactBackend, BlobRef, BlobUpload, CheckpointManifest, FilesystemObjectStore,
        LayerStoreConfig, ObjectArtifactBackend,
    };
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "mabox-upload-queue-{prefix}-{}-{n}",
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

    #[derive(Debug)]
    struct GatedFlakyBackend {
        inner: Arc<ObjectArtifactBackend<FilesystemObjectStore>>,
        fail_first: AtomicUsize,
        gate_open: Mutex<bool>,
        gate_cv: Condvar,
        entered_publish: AtomicUsize,
        release_on_enter: AtomicBool,
    }

    impl GatedFlakyBackend {
        fn new(root: &Path, fail_first: usize, initially_open: bool) -> Self {
            let obj = FilesystemObjectStore::new(root.join("remote"));
            Self {
                inner: Arc::new(ObjectArtifactBackend::new(obj)),
                fail_first: AtomicUsize::new(fail_first),
                gate_open: Mutex::new(initially_open),
                gate_cv: Condvar::new(),
                entered_publish: AtomicUsize::new(0),
                release_on_enter: AtomicBool::new(false),
            }
        }

        fn open_gate(&self) {
            let mut guard = self.gate_open.lock().expect("gate lock");
            *guard = true;
            self.gate_cv.notify_all();
        }
    }

    impl ArtifactBackend for GatedFlakyBackend {
        fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
            self.inner.publish_blob(digest, source)
        }

        fn fetch_blob(&self, digest: &Digest, destination: &Path) -> Result<BlobRef, StorageError> {
            self.inner.fetch_blob(digest, destination)
        }

        fn publish_manifest(&self, manifest: &CheckpointManifest) -> Result<(), StorageError> {
            self.inner.publish_manifest(manifest)
        }

        fn publish_checkpoint(
            &self,
            manifest: &CheckpointManifest,
            blobs: &[BlobUpload],
        ) -> Result<(), StorageError> {
            self.entered_publish.fetch_add(1, Ordering::AcqRel);
            {
                let mut guard = self.gate_open.lock().expect("gate lock");
                while !*guard && !self.release_on_enter.load(Ordering::Acquire) {
                    guard = self.gate_cv.wait(guard).expect("gate wait");
                }
            }
            let remaining = self.fail_first.load(Ordering::Acquire);
            if remaining > 0
                && self
                    .fail_first
                    .compare_exchange(
                        remaining,
                        remaining - 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
            {
                return Err(StorageError::Backend("transient S3 503".into()));
            }
            self.inner.publish_checkpoint(manifest, blobs)
        }

        fn fetch_manifest(
            &self,
            sandbox_id: &str,
            checkpoint_id: &str,
        ) -> Result<CheckpointManifest, StorageError> {
            self.inner.fetch_manifest(sandbox_id, checkpoint_id)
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

        fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
            self.inner.list_manifests()
        }

        fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
            self.inner.list_blobs()
        }
    }

    fn write_fixture_files(
        dir: &Path,
        tag: &str,
    ) -> (
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let base = dir.join(format!("base-{tag}.ext4"));
        let rw = dir.join(format!("rw-{tag}.ext4"));
        let vmstate = dir.join(format!("vm-{tag}.snap"));
        let mem = dir.join(format!("mem-{tag}.bin"));
        fs::write(&base, vec![0x11_u8; 8192]).expect("base");
        let mut rw_bytes = vec![0x11_u8; 8192];
        rw_bytes[0..64].fill(0x22);
        fs::write(&rw, rw_bytes).expect("rw");
        fs::write(&vmstate, format!("vmstate-{tag}").as_bytes()).expect("vmstate");
        let mut mem_bytes = vec![0_u8; 64 * 1024];
        mem_bytes[0..128].fill(0xAB);
        fs::write(&mem, mem_bytes).expect("mem");
        (base, rw, vmstate, mem)
    }

    #[test]
    fn upload_pin_prevents_eviction_and_wal_replays_after_crash_restart() {
        let dir = TempDir::new("pin-wal-replay");
        let remote = Arc::new(GatedFlakyBackend::new(&dir.0, 0, true));
        let tiny_cfg = LayerStoreConfig {
            hot_cache_capacity_bytes: 16 * 1024,
            warm_cache_capacity_bytes: 32 * 1024,
            gc_grace: Duration::from_secs(0),
        };
        let store = LayerStore::with_backend(dir.0.join("local"), tiny_cfg.clone(), remote.clone())
            .with_chunked_lazy_memory(true);
        let (base_p, rw_p, snap_p, mem_p) = write_fixture_files(&dir.0, "crash");
        let base_blob = store.put_file(&base_p).expect("put base");

        // Phase 1 local commit: persists local manifest + pins + WAL without remote upload.
        let local = store
            .commit_checkpoint_local(
                "sb-crash",
                "cp-1",
                &base_blob.digest,
                &rw_p,
                &snap_p,
                &mem_p,
            )
            .expect("commit local");
        let pending = local.pending_upload.expect("pending upload queued");
        assert!(pending.needs_memory_chunk_index);
        assert!(store.is_upload_pinned(&local.manifest.memory.as_ref().expect("mem").digest));
        // Remote does NOT have the checkpoint yet!
        assert!(remote.fetch_manifest("sb-crash", "cp-1").is_err());

        // Flood cache with unrelated blobs and trigger GC with grace=0: pinned local
        // checkpoint objects MUST survive intact!
        for idx in 0..8 {
            let noise = dir.0.join(format!("noise-{idx}.bin"));
            fs::write(
                &noise,
                vec![u8::try_from(idx + 50).expect("byte"); 32 * 1024],
            )
            .expect("write noise");
            let _ = store.put_file(&noise).expect("put noise");
        }
        let _ = store
            .gc(std::time::SystemTime::now() + Duration::from_secs(60))
            .expect("gc");
        assert!(store.has_local_blob(&local.manifest.memory.as_ref().expect("mem").digest));
        assert!(store.has_local_blob(&local.manifest.vm_state.as_ref().expect("vm").digest));

        // Simulate abrupt worker crash (`kill -9`): drop original LayerStore without uploading.
        drop(store);

        // Fresh process restarts on the same local directory and replays WAL.
        let restarted = LayerStore::with_backend(dir.0.join("local"), tiny_cfg, remote.clone())
            .with_chunked_lazy_memory(true);
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let outcomes_cb = Arc::clone(&outcomes);
        let manager = CheckpointUploadManager::new(
            restarted.clone(),
            CheckpointUploadConfig {
                max_inflight: 2,
                max_pending_bytes: 1024 * 1024,
                retry_base_delay: Duration::from_millis(5),
                retry_max_delay: Duration::from_millis(20),
                max_attempts: 4,
            },
        );
        manager.set_callback(move |outcome| {
            outcomes_cb.lock().expect("outcomes").push(outcome);
        });
        let recovered = manager.recover_pending_uploads().expect("recover WAL");
        assert_eq!(recovered, 1);
        manager
            .wait_for_all_drained(Duration::from_secs(10))
            .expect("drain recovered uploads");

        // Remote now holds the durable manifest WITH background-built chunk index!
        let remote_manifest = remote
            .fetch_manifest("sb-crash", "cp-1")
            .expect("remote manifest durable");
        assert!(remote_manifest.memory_chunk_index.is_some());
        assert_eq!(
            restarted.list_pending_remote_uploads().expect("list WAL"),
            Vec::<PendingRemoteUpload>::new()
        );
        assert!(!restarted.is_upload_pinned(&local.manifest.memory.as_ref().expect("mem").digest));
        let recorded = outcomes.lock().expect("outcomes").clone();
        assert_eq!(
            recorded,
            vec![CheckpointUploadOutcome::Durable {
                sandbox_id: "sb-crash".to_owned(),
                checkpoint_id: "cp-1".to_owned(),
            }]
        );
        manager.shutdown();
    }

    #[test]
    fn backpressure_retry_and_graceful_drain_work_under_concurrent_burst() {
        let dir = TempDir::new("backpressure-retry");
        // Gate starts closed and first 2 remote attempts fail with transient 503.
        let remote = Arc::new(GatedFlakyBackend::new(&dir.0, 2, false));
        let store = LayerStore::with_backend(
            dir.0.join("local"),
            LayerStoreConfig::default(),
            remote.clone(),
        );
        let (base_p, rw_p, snap_p, mem_p) = write_fixture_files(&dir.0, "bp");
        let base_blob = store.put_file(&base_p).expect("put base");

        let local1 = store
            .commit_checkpoint_local("sb-bp", "cp-1", &base_blob.digest, &rw_p, &snap_p, &mem_p)
            .expect("local 1");
        let pending1 = local1.pending_upload.expect("pending 1");
        let budget = pending1.estimated_bytes;

        let manager = CheckpointUploadManager::new(
            store.clone(),
            CheckpointUploadConfig {
                max_inflight: 2,
                max_pending_bytes: budget,
                retry_base_delay: Duration::from_millis(5),
                retry_max_delay: Duration::from_millis(20),
                max_attempts: 5,
            },
        );
        manager.enqueue(pending1);

        // With 1 upload filling the byte budget and blocked at the gate, a 2nd admission
        // MUST backpressure and time out cleanly on a short deadline.
        let bp_err = manager.admit_or_wait(budget, Duration::from_millis(40));
        assert!(bp_err.is_err(), "expected disk-admission backpressure");

        // Open gate: transient 503s retry automatically and drain completes cleanly.
        remote.open_gate();
        manager
            .admit_or_wait(budget, Duration::from_secs(5))
            .expect("admission succeeds once in-flight upload drains");
        manager
            .wait_for_checkpoint("sb-bp", "cp-1", Duration::from_secs(5))
            .expect("checkpoint durable after retries");
        assert!(remote.fetch_manifest("sb-bp", "cp-1").is_ok());
        assert!(remote.entered_publish.load(Ordering::Acquire) >= 3);
        manager.shutdown();
    }

    #[test]
    fn removed_manifest_reports_failure_without_double_unpinning_shared_base_blob() {
        let dir = TempDir::new("removed-manifest-no-double-unpin");
        let remote = Arc::new(GatedFlakyBackend::new(&dir.0, 0, true));
        let store = LayerStore::with_backend(
            dir.0.join("local"),
            LayerStoreConfig::default(),
            remote.clone(),
        );
        let (base_p, rw_p, snap_p, mem_p) = write_fixture_files(&dir.0, "shared");
        let base_blob = store.put_file(&base_p).expect("put base");

        // Two local commits share `base_blob.digest`, so its upload pin refcount is 2.
        let local1 = store
            .commit_checkpoint_local("sb-a", "cp-1", &base_blob.digest, &rw_p, &snap_p, &mem_p)
            .expect("commit 1");
        let local2 = store
            .commit_checkpoint_local("sb-b", "cp-2", &base_blob.digest, &rw_p, &snap_p, &mem_p)
            .expect("commit 2");
        let pending1 = local1.pending_upload.expect("pending 1");
        let _pending2 = local2.pending_upload.expect("pending 2");

        // Remove cp-1 BEFORE uploading it: `remove_checkpoint` removes cp-1's WAL and
        // decrements `base_blob` pin count from 2 -> 1.
        store
            .remove_checkpoint("sb-a", "cp-1")
            .expect("remove cp-1");
        assert!(
            store.is_upload_pinned(&base_blob.digest),
            "cp-2 must keep shared base_blob pinned"
        );

        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let outcomes_cb = Arc::clone(&outcomes);
        let manager = CheckpointUploadManager::new(
            store.clone(),
            CheckpointUploadConfig {
                max_inflight: 1,
                max_pending_bytes: 1024 * 1024,
                retry_base_delay: Duration::from_millis(5),
                retry_max_delay: Duration::from_millis(20),
                max_attempts: 2,
            },
        );
        manager.set_callback(move |outcome| {
            outcomes_cb.lock().expect("outcomes").push(outcome);
        });
        manager.enqueue(pending1);

        // Waiting on the removed checkpoint MUST return Err (never Durable / Ok).
        let wait_err = manager
            .wait_for_checkpoint("sb-a", "cp-1", Duration::from_secs(5))
            .expect_err("removed manifest must fail wait_for_checkpoint");
        assert!(wait_err.to_string().contains("removed before upload"));
        // Worker MUST NOT have double-unpinned `base_blob` (cp-2's pin remains intact!).
        assert!(
            store.is_upload_pinned(&base_blob.digest),
            "ManifestNotFound must not double-unpin shared base_blob when WAL was already removed"
        );
        let recorded = outcomes.lock().expect("outcomes").clone();
        assert_eq!(recorded.len(), 1);
        assert!(matches!(
            &recorded[0],
            CheckpointUploadOutcome::Failed { sandbox_id, checkpoint_id, .. }
            if sandbox_id == "sb-a" && checkpoint_id == "cp-1"
        ));
        manager.shutdown();
    }

    #[test]
    fn wait_for_checkpoint_rejects_unknown_nondurable_and_shutdown_rejects_admission_and_enqueue() {
        let dir = TempDir::new("unknown-and-shutdown");
        let remote = Arc::new(GatedFlakyBackend::new(&dir.0, 0, true));
        let store =
            LayerStore::with_backend(dir.0.join("local"), LayerStoreConfig::default(), remote);
        let manager = CheckpointUploadManager::new(
            store,
            CheckpointUploadConfig {
                max_inflight: 1,
                max_pending_bytes: 4096,
                retry_base_delay: Duration::from_millis(5),
                retry_max_delay: Duration::from_millis(20),
                max_attempts: 2,
            },
        );

        // An unknown checkpoint not present in remote storage must fail durability wait.
        assert!(
            manager
                .wait_for_checkpoint("sb-missing", "cp-missing", Duration::from_secs(1))
                .is_err()
        );

        // Concurrent admission reservations enforce budget before enqueue.
        manager
            .admit_or_wait(3000, Duration::from_millis(50))
            .expect("first admission reserves 3000 bytes");
        assert!(
            manager
                .admit_or_wait(3000, Duration::from_millis(30))
                .is_err(),
            "second admission exceeding budget while first reservation is live must block/timeout"
        );

        manager.shutdown();
        assert!(
            manager
                .admit_or_wait(100, Duration::from_millis(50))
                .is_err()
        );
        let pending = PendingRemoteUpload {
            sandbox_id: "sb-after".to_owned(),
            checkpoint_id: "cp-after".to_owned(),
            blobs: Vec::new(),
            estimated_bytes: 100,
            needs_memory_chunk_index: false,
            raw_blob_digest: None,
            enqueued_at_unix_ms: 0,
        };
        assert!(manager.try_enqueue(pending).is_err());
        assert!(
            manager
                .wait_for_checkpoint("sb-after", "cp-after", Duration::from_secs(1))
                .is_err()
        );
    }

    #[test]
    fn duplicate_coalesced_try_enqueue_consumes_admission_reservation() {
        let dir = TempDir::new("dup-reservation");
        // Gate the worker so the first upload stays active while a duplicate admission arrives.
        let remote = Arc::new(GatedFlakyBackend::new(&dir.0, 0, false));
        let store = LayerStore::with_backend(
            dir.0.join("local"),
            LayerStoreConfig::default(),
            Arc::clone(&remote) as Arc<dyn ArtifactBackend>,
        );
        let (base_p, rw_p, snap_p, mem_p) = write_fixture_files(&dir.0, "dup");
        let base_blob = store.put_file(&base_p).expect("put base");
        let local = store
            .commit_checkpoint_local(
                "sb-dup",
                "cp-dup",
                &base_blob.digest,
                &rw_p,
                &snap_p,
                &mem_p,
            )
            .expect("commit local");
        let mut upload = local.pending_upload.expect("pending upload");
        upload.estimated_bytes = 2000;

        let manager = CheckpointUploadManager::new(
            store,
            CheckpointUploadConfig {
                max_inflight: 1,
                max_pending_bytes: 5000,
                retry_base_delay: Duration::from_millis(5),
                retry_max_delay: Duration::from_millis(20),
                max_attempts: 2,
            },
        );

        manager
            .admit_or_wait(2000, Duration::from_millis(100))
            .expect("first admit");
        manager.try_enqueue(upload.clone()).expect("first enqueue");
        // Wait until worker is genuinely blocked in `publish_checkpoint` so key stays active.
        for _ in 0..100 {
            if remote.entered_publish.load(Ordering::Acquire) > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(manager.is_pending("sb-dup", "cp-dup"));

        // Second caller admits 2000 bytes then coalesces on the already-active key.
        // Without consuming the reservation on coalesce, `reserved_bytes` stays leaked at 2000,
        // causing a third admission of 2500 bytes (2000 active + 0 reserved + 2500 <= 5000) to block!
        manager
            .admit_or_wait(2000, Duration::from_millis(100))
            .expect("second admit");
        manager
            .try_enqueue(upload)
            .expect("duplicate coalesce must succeed");

        let admit_third = manager.admit_or_wait(2500, Duration::from_millis(100));
        remote.open_gate();
        manager.shutdown();
        admit_third.expect("coalesced duplicate enqueue must release its admission reservation");
    }
}
