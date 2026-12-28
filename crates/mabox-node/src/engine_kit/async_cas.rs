//! Non-blocking local-first CAS writeback with durable WAL and bounded
//! background remote replication (migrating ADR-013 PR C to `crun`, `gVisor`,
//! and every future sandbox engine).
//!
//! ## Why local-first + async WAL?
//! Synchronous `tar -> put_file -> S3/GCS upload` stalls `pause()`, `snapshot()`,
//! and `destroy()` for hundreds of milliseconds to seconds on cloud object
//! storage. [`AsyncCasWriteback`] splits durability cleanly:
//! 1. **Hot path (<10 ms)**: packs the directory or file, commits locally into
//!    `LayerStore` CAS (`put_file_local_only`), pins the digest against GC,
//!    atomically persists a WAL entry under `<storage_root>/pending_engine_uploads/`,
//!    and returns the content-addressed [`Digest`] immediately.
//! 2. **Background worker**: drains queued digests via
//!    `LayerStore::publish_local_blob_remote` with bounded retries and
//!    exponential backoff, removes the WAL entry, and unpins the digest once
//!    remote replication succeeds.
//! 3. **Crash recovery**: on startup (`AsyncCasWriteback::new`), any WAL entries
//!    left behind by a crash are immediately pinned and re-enqueued so zero
//!    local commits are lost before reaching object storage.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::checkpoint::{
    UploadAttemptOutcome, UploadEnqueueDecision, UploadQueueState, UploadRetryDecision,
    evaluate_upload_attempt_jittered,
};
use mabox_core::fsm::workspace::{
    OciContainmentEffect, OciContainmentEvent, OciContainmentState, OciPathContainmentFsm,
    OciPathStep,
};
use mabox_storage::{Digest, LayerStore};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

static ASYNC_TAR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Default maximum retry attempts per pending upload before leaving the WAL on
/// disk for restart recovery.
const DEFAULT_MAX_RETRIES: u32 = 5;
const BASE_RETRY_BACKOFF: Duration = Duration::from_millis(50);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(5);
const MAX_PENDING_ASYNC_CAS_UPLOADS: usize = 1_024;
const PACING_SLEEP_SLICE: Duration = Duration::from_millis(100);

/// Durable WAL record persisted under `<storage_root>/pending_engine_uploads/`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PendingEngineUpload {
    pub digest: String,
    pub label: String,
    pub enqueued_unix_ms: u64,
}

/// Snapshot of asynchronous CAS writeback metrics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AsyncCasStats {
    pub committed_local: u64,
    pub uploaded_remote: u64,
    pub upload_failures: u64,
    pub pending: usize,
}

struct WritebackQueue {
    /// Authoritative pure Sans-I/O upload queue FSM (`UploadQueueState`).
    fsm: UploadQueueState<String>,
    payloads: BTreeMap<String, PendingEngineUpload>,
    committed_local: u64,
}

impl Default for WritebackQueue {
    fn default() -> Self {
        let mut fsm = UploadQueueState::new(0, 0);
        fsm.set_workers_alive(true);
        Self {
            fsm,
            payloads: BTreeMap::new(),
            committed_local: 0,
        }
    }
}

struct WritebackInner {
    storage: LayerStore,
    wal_dir: PathBuf,
    max_retries: u32,
    io_max_bytes_per_sec: AtomicU64,
    state: Mutex<WritebackQueue>,
    cv: Condvar,
}

/// Shared, thread-safe local-first CAS commit + asynchronous remote writeback
/// coordinator.
pub struct AsyncCasWriteback {
    inner: Arc<WritebackInner>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for AsyncCasWriteback {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stats = self.stats();
        formatter
            .debug_struct("AsyncCasWriteback")
            .field("wal_dir", &self.inner.wal_dir)
            .field("stats", &stats)
            .finish_non_exhaustive()
    }
}

impl AsyncCasWriteback {
    /// Creates an [`AsyncCasWriteback`] coordinator backed by `storage`,
    /// replaying any crash-surviving WAL entries immediately on a background
    /// worker thread.
    #[must_use]
    pub fn new(storage: LayerStore) -> Self {
        Self::with_max_retries(storage, DEFAULT_MAX_RETRIES)
    }

    /// Creates an [`AsyncCasWriteback`] coordinator with an explicit per-blob
    /// retry cap (primarily used in tests).
    #[must_use]
    pub fn with_max_retries(storage: LayerStore, max_retries: u32) -> Self {
        let wal_dir = storage.root().join("pending_engine_uploads");
        let inner = Arc::new(WritebackInner {
            storage,
            wal_dir,
            max_retries: max_retries.max(1),
            io_max_bytes_per_sec: AtomicU64::new(0),
            state: Mutex::new(WritebackQueue::default()),
            cv: Condvar::new(),
        });

        let replayed = Self::scan_wal_dir(&inner.wal_dir);
        if !replayed.is_empty() {
            let mut guard = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
            for entry in replayed {
                if let Ok(digest) = Digest::parse(&entry.digest) {
                    if guard.fsm.enqueue(0, entry.digest.clone(), 0)
                        == UploadEnqueueDecision::Enqueued
                    {
                        inner.storage.pin_upload_digests(&[digest]);
                        guard.payloads.insert(entry.digest.clone(), entry);
                    }
                } else {
                    Self::remove_wal_file(&inner.wal_dir, &entry.digest);
                }
            }
        }

        let worker_inner = Arc::clone(&inner);
        let handle = thread::Builder::new()
            .name("mabox-engine-cas-wb".to_owned())
            .spawn(move || Self::worker_loop(&worker_inner))
            .ok();
        if handle.is_none() {
            let mut guard = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.fsm.set_workers_alive(false);
        }

        Self {
            inner,
            worker: Mutex::new(handle),
        }
    }

    /// Returns the underlying [`LayerStore`].
    #[must_use]
    pub fn storage(&self) -> &LayerStore {
        &self.inner.storage
    }

    /// Returns the WAL directory path (`<storage_root>/pending_engine_uploads`).
    #[must_use]
    pub fn wal_dir(&self) -> &Path {
        &self.inner.wal_dir
    }

    /// Returns current queue & upload statistics.
    #[must_use]
    pub fn stats(&self) -> AsyncCasStats {
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        AsyncCasStats {
            committed_local: guard.committed_local,
            uploaded_remote: guard.fsm.uploaded_ok,
            upload_failures: guard.fsm.uploaded_failed,
            pending: guard.fsm.active_count(),
        }
    }

    /// Returns the number of blobs currently queued or actively uploading to
    /// remote object storage.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fsm
            .active_count()
    }

    /// Configures an optional background remote-upload rate ceiling in bytes/sec
    /// (`0` disables throttling). Prevents background disk-snapshot CAS uploads
    /// from starving live guest I/O.
    pub fn set_io_max_bytes_per_sec(&self, bytes_per_sec: u64) {
        self.inner
            .io_max_bytes_per_sec
            .store(bytes_per_sec, Ordering::Release);
    }

    /// Returns the configured background upload rate limit in bytes/sec (`0` = unlimited).
    #[must_use]
    pub fn io_max_bytes_per_sec(&self) -> u64 {
        self.inner.io_max_bytes_per_sec.load(Ordering::Acquire)
    }

    /// Commits a regular file locally into CAS immediately and schedules remote
    /// replication asynchronously via the durable WAL when a remote backend is
    /// configured.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string when local CAS commit or WAL write
    /// fails.
    pub fn commit_file_async(&self, label: &str, source_path: &Path) -> Result<Digest, String> {
        let blob_ref = self
            .inner
            .storage
            .put_file_local_only(source_path)
            .map_err(|err| format!("local CAS commit for {label:?} failed: {err}"))?;
        let digest = blob_ref.digest;

        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.committed_local = guard.committed_local.saturating_add(1);

        if self.inner.storage.has_remote() {
            let digest_hex = digest.as_str().to_owned();
            if !guard.fsm.is_active(&digest_hex) {
                if guard.fsm.is_shutdown() {
                    return Err("async CAS writeback is shut down".to_owned());
                }
                if guard.fsm.active_count() >= MAX_PENDING_ASYNC_CAS_UPLOADS {
                    return Err(format!(
                        "async CAS writeback queue full ({} pending >= {MAX_PENDING_ASYNC_CAS_UPLOADS})",
                        guard.fsm.active_count()
                    ));
                }
                let entry = PendingEngineUpload {
                    digest: digest_hex.clone(),
                    label: label.to_owned(),
                    enqueued_unix_ms: unix_now_ms(),
                };
                Self::write_wal_file(&self.inner.wal_dir, &entry)?;
                match guard.fsm.enqueue(0, digest_hex.clone(), 0) {
                    UploadEnqueueDecision::Enqueued => {
                        self.inner
                            .storage
                            .pin_upload_digests(std::slice::from_ref(&digest));
                        guard.payloads.insert(digest_hex, entry);
                        self.inner.cv.notify_one();
                    }
                    UploadEnqueueDecision::CoalescedDuplicate => {}
                    UploadEnqueueDecision::RejectedShutdown => {
                        return Err("async CAS writeback is shut down".to_owned());
                    }
                    UploadEnqueueDecision::RejectedNoWorkers => {
                        return Err("async CAS writeback has no live worker thread".to_owned());
                    }
                }
            }
        }
        Ok(digest)
    }

    /// Deterministically archives `src_dir` into a temporary tarball under
    /// `staging_root`, commits it locally into CAS, and enqueues asynchronous
    /// remote replication.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string if packing or local CAS commit fails.
    pub fn publish_dir_async(
        &self,
        label: &str,
        src_dir: &Path,
        staging_root: &Path,
    ) -> Result<Digest, String> {
        fs::create_dir_all(staging_root).map_err(|err| {
            format!(
                "create staging dir {} for {label:?}: {err}",
                staging_root.display()
            )
        })?;
        let safe_label = sanitize_fragment(label);
        let seq = ASYNC_TAR_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_tar = staging_root.join(format!(
            ".async-cas-{safe_label}-{}-{seq}.tar",
            std::process::id()
        ));
        if let Err(err) = pack_directory_to_tar(src_dir, &tmp_tar) {
            let _ = fs::remove_file(&tmp_tar);
            return Err(err);
        }
        let res = self.commit_file_async(label, &tmp_tar);
        let _ = fs::remove_file(&tmp_tar);
        res
    }

    /// Hydrates a directory from CAS (fetching from remote object storage on
    /// demand if not present locally) with strict zip-slip protection.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string when CAS fetch or tar extraction fails.
    pub fn hydrate_dir_from_cas(&self, digest: &Digest, dest_dir: &Path) -> Result<(), String> {
        let (_blob_ref, blob_path) = self
            .inner
            .storage
            .ensure_blob_local(digest)
            .map_err(|err| format!("fetch CAS blob {digest} failed: {err}"))?;
        unpack_directory_from_tar(&blob_path, dest_dir)
    }

    /// Blocks until all currently queued remote uploads finish or `timeout`
    /// expires. Returns `true` when the queue drained completely.
    pub fn flush_all(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while !guard.fsm.is_drained() {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next_guard, wait_res) = self
                .inner
                .cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            guard = next_guard;
            if wait_res.timed_out() && !guard.fsm.is_drained() {
                return false;
            }
        }
        true
    }

    /// Signals the background worker to stop and waits for it to exit cleanly.
    pub fn shutdown(&self) {
        {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.fsm.request_shutdown();
            self.inner.cv.notify_all();
        }
        if let Some(handle) = self
            .worker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
    }

    fn worker_loop(inner: &Arc<WritebackInner>) {
        loop {
            let next_entry = {
                let mut guard = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
                while guard.fsm.queued.is_empty() && !guard.fsm.is_shutdown() {
                    guard = inner.cv.wait(guard).unwrap_or_else(PoisonError::into_inner);
                }
                if guard.fsm.is_shutdown() && guard.fsm.queued.is_empty() {
                    return;
                }
                let Some(digest) = guard.fsm.claim_next() else {
                    continue;
                };
                let Some(entry) = guard.payloads.remove(&digest) else {
                    let _ = guard.fsm.complete(&digest, false, None);
                    if guard.fsm.is_drained() {
                        inner.cv.notify_all();
                    }
                    continue;
                };
                entry
            };

            let uploaded_ok = Self::process_one(inner, &next_entry);

            let mut guard = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = guard.fsm.complete(&next_entry.digest, uploaded_ok, None);
            if guard.fsm.is_drained() {
                inner.cv.notify_all();
            }
        }
    }

    fn sleep_interruptible_pacing(inner: &WritebackInner, total: Duration) {
        let mut rem = total;
        while !rem.is_zero() {
            let slice = rem.min(PACING_SLEEP_SLICE);
            let guard = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.fsm.is_shutdown() {
                break;
            }
            let (g, _) = inner
                .cv
                .wait_timeout(guard, slice)
                .unwrap_or_else(PoisonError::into_inner);
            if g.fsm.is_shutdown() {
                break;
            }
            rem = rem.saturating_sub(slice);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn process_one(inner: &Arc<WritebackInner>, entry: &PendingEngineUpload) -> bool {
        let Ok(digest) = Digest::parse(&entry.digest) else {
            Self::remove_wal_file(&inner.wal_dir, &entry.digest);
            return false;
        };

        let mut backoff = BASE_RETRY_BACKOFF;
        let max_backoff_ms = u64::try_from(MAX_RETRY_BACKOFF.as_millis()).unwrap_or(u64::MAX);
        for attempt in 1..=inner.max_retries {
            let max_bps = inner.io_max_bytes_per_sec.load(Ordering::Acquire);
            let blob_bytes = if max_bps > 0 {
                inner
                    .storage
                    .resolve(&digest)
                    .ok()
                    .and_then(|p| fs::metadata(p).ok())
                    .map_or(0, |m| m.len())
            } else {
                0
            };
            let upload_started = Instant::now();
            match inner.storage.publish_local_blob_remote(&digest) {
                Ok(published) => {
                    if published && max_bps > 0 && blob_bytes > 0 {
                        let target_nanos = u128::from(blob_bytes).saturating_mul(1_000_000_000)
                            / u128::from(max_bps);
                        let elapsed_nanos = upload_started.elapsed().as_nanos();
                        if target_nanos > elapsed_nanos {
                            let sleep_nanos =
                                u64::try_from((target_nanos - elapsed_nanos).min(5_000_000_000))
                                    .unwrap_or(5_000_000_000);
                            Self::sleep_interruptible_pacing(
                                inner,
                                Duration::from_nanos(sleep_nanos),
                            );
                        }
                    }
                    Self::remove_wal_file(&inner.wal_dir, &entry.digest);
                    inner.storage.unpin_upload_digests(&[digest]);
                    debug!(
                        label = %entry.label,
                        digest = %entry.digest,
                        published,
                        "async engine CAS writeback completed"
                    );
                    return true;
                }
                Err(err) => {
                    warn!(
                        label = %entry.label,
                        digest = %entry.digest,
                        attempt,
                        max_retries = inner.max_retries,
                        error = %err,
                        "async engine CAS remote upload failed"
                    );
                    let cur_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX);
                    if let UploadRetryDecision::RetryWithNextBackoffMs(next_ms) =
                        evaluate_upload_attempt_jittered(
                            UploadAttemptOutcome::TransientError,
                            attempt,
                            inner.max_retries,
                            cur_ms,
                            max_backoff_ms,
                            u64::from(attempt).wrapping_add(entry.enqueued_unix_ms),
                        )
                    {
                        let shutdown_now = {
                            let guard = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
                            if guard.fsm.is_shutdown() {
                                true
                            } else {
                                let (g, _) = inner
                                    .cv
                                    .wait_timeout(guard, backoff)
                                    .unwrap_or_else(PoisonError::into_inner);
                                g.fsm.is_shutdown()
                            }
                        };
                        if shutdown_now {
                            // Keep WAL file on disk for next startup replay; unpin in-memory.
                            inner.storage.unpin_upload_digests(&[digest]);
                            return false;
                        }
                        backoff = Duration::from_millis(next_ms);
                    }
                }
            }
        }

        // Exhausted retries: leave WAL on disk so restart replays it, release memory pin.
        inner.storage.unpin_upload_digests(&[digest]);
        false
    }

    fn wal_path(wal_dir: &Path, digest: &str) -> PathBuf {
        let safe = sanitize_fragment(digest);
        wal_dir.join(format!("{safe}.json"))
    }

    fn write_wal_file(wal_dir: &Path, entry: &PendingEngineUpload) -> Result<(), String> {
        fs::create_dir_all(wal_dir)
            .map_err(|err| format!("create async CAS WAL dir {}: {err}", wal_dir.display()))?;
        let final_path = Self::wal_path(wal_dir, &entry.digest);
        let tmp_path = wal_dir.join(format!(
            ".{}-{}.tmp",
            sanitize_fragment(&entry.digest),
            std::process::id()
        ));
        let encoded = serde_json::to_vec_pretty(entry)
            .map_err(|err| format!("encode async CAS WAL entry: {err}"))?;
        fs::write(&tmp_path, encoded)
            .map_err(|err| format!("write async CAS WAL temp {}: {err}", tmp_path.display()))?;
        fs::rename(&tmp_path, &final_path)
            .map_err(|err| format!("commit async CAS WAL {}: {err}", final_path.display()))?;
        Ok(())
    }

    fn remove_wal_file(wal_dir: &Path, digest: &str) {
        let _ = fs::remove_file(Self::wal_path(wal_dir, digest));
    }

    fn scan_wal_dir(wal_dir: &Path) -> Vec<PendingEngineUpload> {
        let Ok(entries) = fs::read_dir(wal_dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read(&path)
                && let Ok(rec) = serde_json::from_slice::<PendingEngineUpload>(&raw)
            {
                out.push(rec);
            }
        }
        out.sort_by_key(|r| r.enqueued_unix_ms);
        out
    }
}

impl Drop for AsyncCasWriteback {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn sanitize_fragment(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Deterministically packs `src_dir` into a `tar` archive at `tar_path`.
///
/// # Errors
///
/// Returns a descriptive error when `src_dir` does not exist or writing the
/// tar archive fails.
pub(crate) fn pack_directory_to_tar(src_dir: &Path, tar_path: &Path) -> Result<(), String> {
    pack_directory_to_tar_filtered(src_dir, tar_path, &|_| false)
}

/// Variant of [`pack_directory_to_tar`] that omits any entry whose filename
/// matches `skip_entry`.
///
/// # Errors
///
/// Returns a descriptive error when `src_dir` does not exist or writing the
/// tar archive fails.
pub(crate) fn pack_directory_to_tar_filtered<F>(
    src_dir: &Path,
    tar_path: &Path,
    skip_entry: &F,
) -> Result<(), String>
where
    F: Fn(&std::ffi::OsStr) -> bool,
{
    if !src_dir.is_dir() {
        return Err(format!(
            "source directory {} does not exist",
            src_dir.display()
        ));
    }
    let file = fs::File::create(tar_path)
        .map_err(|err| format!("create tar {}: {err}", tar_path.display()))?;
    let writer = io::BufWriter::with_capacity(256 * 1024, file);
    let mut builder = tar::Builder::new(writer);
    append_dir_to_tar_filtered(&mut builder, src_dir, Path::new(""), skip_entry)?;
    let mut writer = builder
        .into_inner()
        .map_err(|err| format!("finish tar {}: {err}", tar_path.display()))?;
    io::Write::flush(&mut writer)
        .map_err(|err| format!("flush tar {}: {err}", tar_path.display()))?;
    Ok(())
}

/// Safely unpacks a `tar` archive into `dest_dir` with strict zip-slip path
/// validation.
///
/// # Errors
///
const MAX_TAR_SYMLINK_DEPTH: usize = 40;

fn verify_tar_ancestors_contained(dest_dir: &Path, clean_rel: &Path) -> Result<(), String> {
    let components: Vec<_> = clean_rel.components().collect();
    let end = components.len().saturating_sub(1);
    if end == 0 {
        return Ok(());
    }
    let mut initial_steps: VecDeque<OciPathStep<OsString>> = VecDeque::with_capacity(end);
    for comp in &components[..end] {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => {
                initial_steps.push_back(OciPathStep::Normal((*part).to_os_string()));
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "tar entry contains disallowed path component: {}",
                    clean_rel.display()
                ));
            }
        }
    }
    let mut fsm = OciContainmentState::new(initial_steps, MAX_TAR_SYMLINK_DEPTH);
    while !fsm.finished {
        let outcome =
            OciPathContainmentFsm::step(&fsm, &OciContainmentEvent::Advance).map_err(|err| {
                format!(
                    "tar symlink containment error for {}: {err:?}",
                    clean_rel.display()
                )
            })?;
        fsm = outcome.state;
        if outcome
            .effects
            .contains(&OciContainmentEffect::ProbeCurrentPath)
        {
            let mut candidate = dest_dir.to_path_buf();
            for seg in &fsm.current {
                candidate.push(seg);
            }
            if let Ok(meta) = fs::symlink_metadata(&candidate)
                && meta.file_type().is_symlink()
            {
                let target = fs::read_link(&candidate)
                    .map_err(|err| format!("read symlink {}: {err}", candidate.display()))?;
                let mut is_absolute = target.is_absolute();
                let mut target_steps = Vec::new();
                for comp in target.components() {
                    match comp {
                        Component::CurDir => {}
                        Component::ParentDir => target_steps.push(OciPathStep::Parent),
                        Component::Normal(p) => {
                            target_steps.push(OciPathStep::Normal(p.to_os_string()));
                        }
                        Component::RootDir | Component::Prefix(_) => {
                            is_absolute = true;
                        }
                    }
                }
                let probe_outcome = OciPathContainmentFsm::step(
                    &fsm,
                    &OciContainmentEvent::ProbeSymlink {
                        is_absolute,
                        target_steps,
                    },
                )
                .map_err(|err| {
                    format!(
                        "tar entry {} escapes destination via symlink {}: {err:?}",
                        clean_rel.display(),
                        candidate.display()
                    )
                })?;
                fsm = probe_outcome.state;
            } else {
                let probe_outcome =
                    OciPathContainmentFsm::step(&fsm, &OciContainmentEvent::ProbeNotSymlink)
                        .map_err(|err| {
                            format!(
                                "tar symlink containment error for {}: {err:?}",
                                clean_rel.display()
                            )
                        })?;
                fsm = probe_outcome.state;
            }
        }
    }
    Ok(())
}

/// Returns a descriptive error on path traversal or I/O failure.
#[allow(clippy::too_many_lines)]
pub(crate) fn unpack_directory_from_tar(tar_path: &Path, dest_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dest_dir)
        .map_err(|err| format!("create unpack destination {}: {err}", dest_dir.display()))?;
    let file = fs::File::open(tar_path)
        .map_err(|err| format!("open tar {}: {err}", tar_path.display()))?;
    let reader = io::BufReader::with_capacity(256 * 1024, file);
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|err| format!("read tar entries: {err}"))?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|err| format!("tar entry error: {err}"))?;
        let rel = entry
            .path()
            .map_err(|err| format!("tar path error: {err}"))?
            .into_owned();
        let mut clean_rel = PathBuf::new();
        for comp in rel.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => clean_rel.push(seg),
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(format!("tar entry escapes destination: {}", rel.display()));
                }
            }
        }
        if clean_rel.as_os_str().is_empty() {
            continue;
        }
        verify_tar_ancestors_contained(dest_dir, &clean_rel)?;
        let target = dest_dir.join(&clean_rel);
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            if let Ok(meta) = fs::symlink_metadata(&target)
                && !meta.file_type().is_dir()
            {
                let _ = fs::remove_file(&target);
            }
            fs::create_dir_all(&target).map_err(|err| err.to_string())?;
        } else if entry_type.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            }
            if let Ok(meta) = fs::symlink_metadata(&target) {
                if meta.file_type().is_dir() {
                    fs::remove_dir_all(&target).map_err(|err| err.to_string())?;
                } else {
                    fs::remove_file(&target).map_err(|err| err.to_string())?;
                }
            }
            let mode = entry.header().mode().ok();
            let mut out = fs::File::create(&target).map_err(|err| err.to_string())?;
            io::copy(&mut entry, &mut out).map_err(|err| err.to_string())?;
            drop(out);
            #[cfg(unix)]
            if let Some(m) = mode {
                use std::os::unix::fs::PermissionsExt as _;
                if fs::symlink_metadata(&target).is_ok_and(|meta| !meta.file_type().is_symlink()) {
                    let _ = fs::set_permissions(&target, fs::Permissions::from_mode(m & 0o7777));
                }
            }
            #[cfg(not(unix))]
            let _ = mode;
        } else if entry_type.is_hard_link() {
            if let Ok(Some(link_target)) = entry.link_name() {
                let mut clean_link = PathBuf::new();
                for comp in link_target.components() {
                    match comp {
                        Component::CurDir | Component::RootDir => {}
                        Component::Normal(seg) => clean_link.push(seg),
                        Component::ParentDir | Component::Prefix(_) => {
                            return Err(format!(
                                "tar hardlink {} escapes destination via {}",
                                rel.display(),
                                link_target.display()
                            ));
                        }
                    }
                }
                if !clean_link.as_os_str().is_empty() {
                    verify_tar_ancestors_contained(dest_dir, &clean_link)?;
                    let src = dest_dir.join(&clean_link);
                    if src.is_file() {
                        if let Some(parent) = target.parent() {
                            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
                        }
                        if let Ok(meta) = fs::symlink_metadata(&target) {
                            if meta.file_type().is_dir() {
                                let _ = fs::remove_dir_all(&target);
                            } else {
                                let _ = fs::remove_file(&target);
                            }
                        }
                        if fs::hard_link(&src, &target).is_err() {
                            fs::copy(&src, &target).map_err(|err| err.to_string())?;
                        }
                    }
                }
            }
        } else if entry_type.is_symlink() {
            #[cfg(unix)]
            if let Ok(Some(link_target)) = entry.link_name() {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|err| err.to_string())?;
                }
                if let Ok(meta) = fs::symlink_metadata(&target) {
                    if meta.file_type().is_dir() {
                        let _ = fs::remove_dir_all(&target);
                    } else {
                        let _ = fs::remove_file(&target);
                    }
                }
                let _ = std::os::unix::fs::symlink(link_target.as_ref(), &target);
            }
        }
    }
    Ok(())
}

fn append_dir_to_tar_filtered<W: io::Write, F: Fn(&std::ffi::OsStr) -> bool>(
    builder: &mut tar::Builder<W>,
    dir: &Path,
    prefix: &Path,
    skip_entry: &F,
) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|err| format!("read dir {}: {err}", dir.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        let Some(name) = path.file_name() else {
            continue;
        };
        if skip_entry(name) {
            continue;
        }
        let rel = prefix.join(name);
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("stat entry {}: {err}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_dir() {
            builder
                .append_dir(&rel, &path)
                .map_err(|err| format!("tar dir {}: {err}", rel.display()))?;
            append_dir_to_tar_filtered(builder, &path, &rel, skip_entry)?;
        } else if ft.is_file() {
            builder
                .append_path_with_name(&path, &rel)
                .map_err(|err| format!("tar file {}: {err}", rel.display()))?;
        } else if ft.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&path)
                    .map_err(|err| format!("read symlink {}: {err}", path.display()))?;
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                header.set_cksum();
                builder
                    .append_link(&mut header, &rel, target)
                    .map_err(|err| format!("tar symlink {}: {err}", rel.display()))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_storage::{
        ArtifactBackend, FilesystemObjectStore, LayerStoreConfig, ObjectArtifactBackend,
    };

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-async-cas-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn async_cas_commits_locally_and_replicates_to_remote_peer_with_wal_cleanup() {
        let dir = temp_dir("remote-replicate");
        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(dir.join("remote")),
        ));
        let store1 = LayerStore::with_backend(
            dir.join("node1"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );
        let store2 = LayerStore::with_backend(
            dir.join("node2"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );

        let src_dir = dir.join("vol-data");
        fs::create_dir_all(src_dir.join("nested")).expect("mkdir");
        fs::write(src_dir.join("nested/state.txt"), b"persisted-across-nodes").expect("write");

        let wb1 = AsyncCasWriteback::new(store1);
        let digest = wb1
            .publish_dir_async("vol-a", &src_dir, &dir.join("staging"))
            .expect("local commit + async enqueue");
        assert!(
            wb1.flush_all(Duration::from_secs(5)),
            "background worker should drain upload queue"
        );
        let stats = wb1.stats();
        assert_eq!(stats.committed_local, 1);
        assert_eq!(stats.uploaded_remote, 1);
        assert_eq!(stats.pending, 0);
        assert!(
            !AsyncCasWriteback::wal_path(wb1.wal_dir(), digest.as_str()).exists(),
            "WAL file must be deleted once remote upload completes"
        );

        // Peer node2 hydrates the directory seamlessly from remote CAS.
        let wb2 = AsyncCasWriteback::new(store2);
        let restored_dir = dir.join("restored");
        wb2.hydrate_dir_from_cas(&digest, &restored_dir)
            .expect("peer hydrate");
        assert_eq!(
            fs::read(restored_dir.join("nested/state.txt")).expect("read restored"),
            b"persisted-across-nodes"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn async_cas_replays_persisted_wal_entries_after_crash_restart() {
        let dir = temp_dir("wal-replay");
        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(dir.join("remote")),
        ));
        let store1 = LayerStore::with_backend(
            dir.join("node1"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );
        let store2 = LayerStore::with_backend(
            dir.join("node2"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );

        // Simulate a process crash right after local CAS commit + WAL write,
        // before remote upload ever ran.
        let payload = dir.join("checkpoint.tar");
        fs::write(&payload, b"crash-surviving-checkpoint-blob").expect("write payload");
        let local_blob = store1.put_file_local_only(&payload).expect("local put");
        assert!(store2.ensure_blob_local(&local_blob.digest).is_err());

        let wal_dir = store1.root().join("pending_engine_uploads");
        AsyncCasWriteback::write_wal_file(
            &wal_dir,
            &PendingEngineUpload {
                digest: local_blob.digest.as_str().to_owned(),
                label: "recovered-cp".to_owned(),
                enqueued_unix_ms: unix_now_ms(),
            },
        )
        .expect("write simulated crash WAL");

        // Starting a fresh AsyncCasWriteback replays the WAL and publishes to remote!
        let recovered = AsyncCasWriteback::new(store1);
        assert!(recovered.flush_all(Duration::from_secs(5)));
        assert_eq!(recovered.stats().uploaded_remote, 1);
        assert!(!AsyncCasWriteback::wal_path(&wal_dir, local_blob.digest.as_str()).exists());

        let (_ref, peer_path) = store2
            .ensure_blob_local(&local_blob.digest)
            .expect("peer fetches replayed blob");
        assert_eq!(
            fs::read(peer_path).expect("read replayed"),
            b"crash-surviving-checkpoint-blob"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unpack_directory_from_tar_blocks_symlink_escape() {
        let dir = temp_dir("async-cas-symlink-escape");
        let outside = dir.join("outside");
        let dest = dir.join("dest");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&dest).unwrap();

        let mut tar_bytes = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_bytes);
            let mut sh = tar::Header::new_gnu();
            sh.set_entry_type(tar::EntryType::Symlink);
            sh.set_size(0);
            sh.set_mode(0o777);
            sh.set_cksum();
            b.append_link(&mut sh, "esc", &outside).unwrap();

            let mut fh = tar::Header::new_gnu();
            let payload = b"ASYNC-CAS-PWN";
            fh.set_size(payload.len() as u64);
            fh.set_mode(0o644);
            fh.set_cksum();
            b.append_data(&mut fh, "esc/pwn.txt", &payload[..]).unwrap();
            b.finish().unwrap();
        }
        let tar_path = dir.join("evil.tar");
        fs::write(&tar_path, &tar_bytes).unwrap();
        let res = unpack_directory_from_tar(&tar_path, &dest);
        assert!(
            res.is_err(),
            "unpack_directory_from_tar must reject symlink escape"
        );
        assert!(
            !outside.join("pwn.txt").exists(),
            "CRITICAL ESCAPE: unpack_directory_from_tar wrote outside dest_dir!"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unpack_directory_from_tar_restores_in_tree_hardlinks() {
        let dir = temp_dir("async-cas-hardlink");
        let dest = dir.join("dest");
        fs::create_dir_all(&dest).expect("mkdir dest");

        let mut tar_bytes = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_bytes);
            let payload = b"busybox-binary-bytes";
            let mut fh = tar::Header::new_gnu();
            fh.set_size(payload.len() as u64);
            fh.set_mode(0o755);
            fh.set_cksum();
            b.append_data(&mut fh, "bin/busybox", &payload[..])
                .expect("append regular");

            let mut lh = tar::Header::new_gnu();
            lh.set_entry_type(tar::EntryType::Link);
            lh.set_size(0);
            lh.set_mode(0o755);
            lh.set_cksum();
            b.append_link(&mut lh, "bin/sh", "bin/busybox")
                .expect("append hardlink");
            b.finish().expect("finish tar");
        }
        let tar_path = dir.join("hardlink.tar");
        fs::write(&tar_path, &tar_bytes).expect("write tar");

        unpack_directory_from_tar(&tar_path, &dest).expect("unpack hardlink tar");
        assert_eq!(
            fs::read(dest.join("bin/sh")).expect("read unpacked hardlink"),
            b"busybox-binary-bytes"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn async_cas_bounds_pending_queue_and_interrupts_pacing_on_shutdown_issue_145() {
        let dir = temp_dir("async-cas-bounds-145");
        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(dir.join("remote")),
        ));
        let store = LayerStore::with_backend(
            dir.join("cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );
        let wb = AsyncCasWriteback::new(store);
        wb.set_io_max_bytes_per_sec(1_000);

        // Fill queue exactly to `MAX_PENDING_ASYNC_CAS_UPLOADS` via FSM so the
        // next `commit_file_async` hits the backpressure guard deterministically.
        {
            let mut guard = wb.inner.state.lock().expect("lock");
            for i in 0..super::MAX_PENDING_ASYNC_CAS_UPLOADS {
                let d = format!("{i:064x}");
                let _ = guard.fsm.enqueue(0, d.clone(), 0);
                guard.payloads.insert(
                    d.clone(),
                    PendingEngineUpload {
                        digest: d,
                        label: "fill".to_owned(),
                        enqueued_unix_ms: 0,
                    },
                );
            }
        }
        let sample = dir.join("sample.bin");
        fs::write(&sample, b"bounded-queue-payload").expect("write sample");
        let err = wb
            .commit_file_async("overflow", &sample)
            .expect_err("queue at MAX_PENDING_ASYNC_CAS_UPLOADS must fail closed");
        assert!(err.contains("full"), "unexpected error: {err}");

        // Interruptible pacing actually sleeps when running, and exits immediately once shut down.
        let t_pace = Instant::now();
        AsyncCasWriteback::sleep_interruptible_pacing(&wb.inner, Duration::from_millis(30));
        assert!(
            t_pace.elapsed() >= Duration::from_millis(20),
            "sleep_interruptible_pacing must actually sleep when not shut down"
        );

        // Shutdown interrupts worker/pacing promptly without hanging.
        let started = Instant::now();
        wb.shutdown();
        assert!(started.elapsed() < Duration::from_secs(2));
        let t_post_shutdown = Instant::now();
        AsyncCasWriteback::sleep_interruptible_pacing(&wb.inner, Duration::from_secs(2));
        assert!(t_post_shutdown.elapsed() < Duration::from_millis(100));
        let _ = fs::remove_dir_all(&dir);
    }
}
