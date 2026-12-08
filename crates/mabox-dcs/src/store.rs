//! Single-source-of-truth SlateDB-backed DCS storage engine (`INV-S13`).
//!
//! By design (Issue #89), `mabox-dcs` maintains **zero external `papaya` mirror
//! state**: every read and write goes straight to `SlateDB`'s `MemTable` + 64 MiB
//! in-memory Moka block cache with `DurabilityLevel::Remote` reads and
//! `WriteHandle::await_durable()` writes (`RPO = 0`).
//!
//! Only three lightweight in-memory coordination helpers live outside `SlateDB`:
//! 1. `local_lease_deadline_ms: AtomicU64` (checked via `evaluate_serve_guard`
//!    before and after every read/write);
//! 2. Per-`cluster_id` async `tokio::sync::Mutex<()>` serializing per-cluster
//!    CAS mutations;
//! 3. Per-`cluster_id` `tokio::sync::Notify` map waking long-polling Patroni
//!    watchers strictly *after* `await_durable()` commits to OSS.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use mabox_core::fsm::persistence::dcs_fencing::{
    DcsCasDecision, DcsCasPrecondition, DcsNodePhase, DcsRecordTtlMeta, ServeDecision,
    evaluate_cas_precondition, evaluate_serve_guard, is_record_ttl_expired,
};
use serde::{Deserialize, Serialize};
use slatedb::config::{DurabilityLevel, ReadOptions, ScanOptions, WriteOptions};
use slatedb::{CloseReason, Db, ErrorKind, WriteBatch};
use tokio::sync::{Mutex as AsyncMutex, Notify};

use crate::clock::DcsClock;

/// Maximum server-side wait duration accepted by `/watch` endpoints.
pub const MAX_WATCH_WAIT_MS: u64 = 60_000;

/// Public API view of a live DCS key-value / lease record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DcsRecordView {
    pub key: String,
    pub value: String,
    pub version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_ttl_ms: Option<u64>,
    pub updated_unix_ms: u64,
}

/// Complete live snapshot of a Patroni / HA cluster namespace.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClusterSnapshot {
    pub cluster_id: String,
    pub cluster_index: u64,
    pub epoch: u64,
    pub now_unix_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leader: Option<DcsRecordView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initialize: Option<DcsRecordView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<DcsRecordView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync: Option<DcsRecordView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failover: Option<DcsRecordView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history: Option<DcsRecordView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<DcsRecordView>,
    pub members: BTreeMap<String, DcsRecordView>,
    pub keys: BTreeMap<String, DcsRecordView>,
}

/// Outcome of a `/watch` long-poll request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WatchOutcome {
    pub changed: bool,
    pub cluster_index: u64,
    pub snapshot: ClusterSnapshot,
}

/// Outcome of a durable key-value or leader CAS write.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MutateOutcome {
    pub cluster_index: u64,
    pub record: DcsRecordView,
}

/// Outcome of a durable key or cluster deletion.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeleteOutcome {
    pub deleted: bool,
    pub cluster_index: u64,
}

/// Input parameters for a generic CAS KV upsert.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PutKvRequest {
    pub value: String,
    #[serde(default)]
    pub ttl_ms: Option<u64>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub create_only: bool,
    #[serde(default)]
    pub expected_version: Option<u64>,
    #[serde(default)]
    pub expected_owner: Option<String>,
}

/// Input parameters for a conditional KV delete.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeleteKvRequest {
    #[serde(default)]
    pub expected_version: Option<u64>,
    #[serde(default)]
    pub expected_owner: Option<String>,
}

/// Input parameters for atomic leader acquisition.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AcquireLeaderRequest {
    pub owner: String,
    #[serde(default)]
    pub value: Option<String>,
    pub ttl_ms: u64,
}

/// Input parameters for atomic leader renewal.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RenewLeaderRequest {
    pub owner: String,
    pub ttl_ms: u64,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub expected_version: Option<u64>,
}

/// Input parameters for atomic leader voluntary release.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReleaseLeaderRequest {
    pub owner: String,
    #[serde(default)]
    pub expected_version: Option<u64>,
}

/// Errors returned by [`DcsEngine`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DcsError {
    /// Invalid cluster ID, key path, or TTL value (`400 Bad Request`).
    InvalidInput(String),
    /// Key does not exist or its TTL has expired (`404 Not Found`).
    NotFound(String),
    /// CAS precondition failed (`409 Conflict`).
    Conflict { current_version: u64 },
    /// Node is `Passive` / `Claiming` / `OpeningDb` / `SteppingDown` (`503 Service Unavailable`).
    NotActive { leader_url: Option<String> },
    /// Active's monotonic `local_lease_deadline` expired (`503 Service Unavailable`).
    LeaseExpired { leader_url: Option<String> },
    /// `SlateDB` OSS epoch fencing rejected a zombie writer (`503 Service Unavailable`).
    Fenced { leader_url: Option<String> },
    /// Storage I/O or serialization failure (`500 Internal Server Error`).
    Storage(String),
}

impl DcsError {
    /// Optional Active leader URL hint for `X-Mabox-Dcs-Leader` on `503` responses.
    #[must_use]
    pub fn leader_hint(&self) -> Option<&str> {
        match self {
            Self::NotActive { leader_url }
            | Self::LeaseExpired { leader_url }
            | Self::Fenced { leader_url } => leader_url.as_deref(),
            Self::InvalidInput(_)
            | Self::NotFound(_)
            | Self::Conflict { .. }
            | Self::Storage(_) => None,
        }
    }
}

impl fmt::Display for DcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::NotFound(key) => write!(f, "key not found: {key}"),
            Self::Conflict { current_version } => {
                write!(f, "cas conflict (current_version={current_version})")
            }
            Self::NotActive { .. } => f.write_str("dcs node is not active"),
            Self::LeaseExpired { .. } => f.write_str("active local lease deadline expired"),
            Self::Fenced { .. } => f.write_str("active writer fenced by newer oss epoch"),
            Self::Storage(msg) => write!(f, "storage error: {msg}"),
        }
    }
}

impl std::error::Error for DcsError {}

/// Durable metadata record stored per cluster in `SlateDB` (`c/{cluster_id}\0meta`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct ClusterMetaRecord {
    cluster_index: u64,
}

/// Durable KV / lease record stored in `SlateDB` (`c/{cluster_id}\0k/{key}`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct StoredKvRecord {
    key: String,
    value: String,
    version: u64,
    owner: Option<String>,
    lease_epoch: u64,
    expires_at_mono_ms: Option<u64>,
    ttl_ms: Option<u64>,
    updated_unix_ms: u64,
    #[serde(default)]
    deleted: bool,
}

impl StoredKvRecord {
    const fn ttl_meta(&self) -> DcsRecordTtlMeta {
        DcsRecordTtlMeta {
            lease_epoch: self.lease_epoch,
            expires_at_mono_ms: self.expires_at_mono_ms,
            ttl_ms: self.ttl_ms,
            updated_unix_ms: self.updated_unix_ms,
        }
    }

    fn is_live(
        &self,
        active_epoch: u64,
        takeover_mono_ms: u64,
        now_mono_ms: u64,
        now_unix_ms: u64,
    ) -> bool {
        if self.deleted {
            return false;
        }
        !is_record_ttl_expired(
            self.ttl_meta(),
            active_epoch,
            takeover_mono_ms,
            now_mono_ms,
            now_unix_ms,
        )
    }

    fn remaining_ttl_ms(
        &self,
        active_epoch: u64,
        takeover_mono_ms: u64,
        now_mono_ms: u64,
        now_unix_ms: u64,
    ) -> Option<u64> {
        let ttl_ms = self.ttl_ms?;
        if self.lease_epoch == active_epoch {
            self.expires_at_mono_ms
                .map(|deadline| deadline.saturating_sub(now_mono_ms))
        } else {
            let rem_mono = ttl_ms.saturating_sub(now_mono_ms.saturating_sub(takeover_mono_ms));
            let rem_wall = ttl_ms.saturating_sub(now_unix_ms.saturating_sub(self.updated_unix_ms));
            Some(rem_mono.min(rem_wall))
        }
    }

    fn to_view(
        &self,
        active_epoch: u64,
        takeover_mono_ms: u64,
        now_mono_ms: u64,
        now_unix_ms: u64,
    ) -> DcsRecordView {
        DcsRecordView {
            key: self.key.clone(),
            value: self.value.clone(),
            version: self.version,
            owner: self.owner.clone(),
            ttl_ms: self.ttl_ms,
            remaining_ttl_ms: self.remaining_ttl_ms(
                active_epoch,
                takeover_mono_ms,
                now_mono_ms,
                now_unix_ms,
            ),
            updated_unix_ms: self.updated_unix_ms,
        }
    }
}

/// Core single-source-of-truth DCS engine backed directly by `SlateDB`.
pub struct DcsEngine {
    node_id: String,
    clock: Arc<dyn DcsClock>,
    /// Helper 1: monotonic `local_lease_deadline` guard (zero when passive/expired).
    local_lease_deadline_ms: AtomicU64,
    phase: AtomicU8,
    active_epoch: AtomicU64,
    active_takeover_mono_ms: AtomicU64,
    known_leader_url: RwLock<Option<String>>,
    active_db: RwLock<Option<Arc<Db>>>,
    /// Helper 2: per-`cluster_id` async mutex serializing per-cluster CAS transitions.
    cluster_locks: RwLock<BTreeMap<String, Arc<AsyncMutex<()>>>>,
    /// Helper 3: per-`cluster_id` watch notifier woken strictly after `await_durable()`.
    cluster_notifies: RwLock<BTreeMap<String, Arc<Notify>>>,
    /// Woken immediately whenever this node steps down or gets fenced.
    step_down_notify: Arc<Notify>,
}

impl fmt::Debug for DcsEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DcsEngine")
            .field("node_id", &self.node_id)
            .field("phase", &self.phase())
            .field("active_epoch", &self.active_epoch())
            .field("local_lease_deadline_ms", &self.local_lease_deadline_ms())
            .finish_non_exhaustive()
    }
}

impl DcsEngine {
    /// Creates a new engine starting in [`DcsNodePhase::Passive`] with no open `SlateDB`.
    #[must_use]
    pub fn new(node_id: impl Into<String>, clock: Arc<dyn DcsClock>) -> Self {
        Self {
            node_id: node_id.into(),
            clock,
            local_lease_deadline_ms: AtomicU64::new(0),
            phase: AtomicU8::new(DcsNodePhase::Passive.as_u8()),
            active_epoch: AtomicU64::new(0),
            active_takeover_mono_ms: AtomicU64::new(0),
            known_leader_url: RwLock::new(None),
            active_db: RwLock::new(None),
            cluster_locks: RwLock::new(BTreeMap::new()),
            cluster_notifies: RwLock::new(BTreeMap::new()),
            step_down_notify: Arc::new(Notify::new()),
        }
    }

    /// Node identifier.
    #[must_use]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Returns the injected monotonic/wall clock.
    #[must_use]
    pub fn clock(&self) -> &Arc<dyn DcsClock> {
        &self.clock
    }

    /// Current lifecycle phase.
    #[must_use]
    pub fn phase(&self) -> DcsNodePhase {
        DcsNodePhase::from_u8(self.phase.load(Ordering::Acquire))
    }

    /// Current Active epoch (`0` when passive).
    #[must_use]
    pub fn active_epoch(&self) -> u64 {
        self.active_epoch.load(Ordering::Acquire)
    }

    /// Current monotonic `local_lease_deadline_ms` (`0` when passive/stepped down).
    #[must_use]
    pub fn local_lease_deadline_ms(&self) -> u64 {
        self.local_lease_deadline_ms.load(Ordering::Acquire)
    }

    /// Current known leader URL (used for `X-Mabox-Dcs-Leader` hints on `503`).
    #[must_use]
    pub fn known_leader_url(&self) -> Option<String> {
        self.known_leader_url
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Updates the known leader URL hint observed in OSS.
    pub fn set_known_leader_url(&self, url: Option<String>) {
        let mut guard = self
            .known_leader_url
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = url;
    }

    /// Returns whether this node is currently `Active` AND strictly within its
    /// monotonic `local_lease_deadline_ms`.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        matches!(
            evaluate_serve_guard(
                self.phase(),
                self.clock.now_mono_ms(),
                self.local_lease_deadline_ms(),
            ),
            ServeDecision::Allow
        )
    }

    /// Returns a clone of the currently open `SlateDB` handle (if any).
    #[must_use]
    pub fn active_db_handle(&self) -> Option<Arc<Db>> {
        self.active_db
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns the step-down notifier so the coordinator and watchers wake
    /// immediately on lease expiry or fencing.
    #[must_use]
    pub fn step_down_notifier(&self) -> Arc<Notify> {
        Arc::clone(&self.step_down_notify)
    }

    /// Updates non-Active phase tag (`Passive`, `Claiming`, `OpeningDb`, `SteppingDown`).
    pub(crate) fn set_phase_non_serving(&self, phase: DcsNodePhase) {
        self.local_lease_deadline_ms.store(0, Ordering::Release);
        self.phase.store(phase.as_u8(), Ordering::Release);
    }

    /// Installs the newly opened `SlateDB` writer and promotes this engine to
    /// `Active` with conservative monotonic `local_lease_deadline_ms`.
    pub(crate) fn install_active_db(
        &self,
        db: Arc<Db>,
        epoch: u64,
        takeover_mono_ms: u64,
        local_lease_deadline_ms: u64,
        advertise_url: String,
    ) {
        {
            let mut db_guard = self
                .active_db
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *db_guard = Some(db);
        }
        self.active_epoch.store(epoch, Ordering::Release);
        self.active_takeover_mono_ms
            .store(takeover_mono_ms, Ordering::Release);
        self.set_known_leader_url(Some(advertise_url));
        // Publish deadline BEFORE marking Active with Release ordering so any
        // reader observing Active sees the non-zero deadline immediately.
        self.local_lease_deadline_ms
            .store(local_lease_deadline_ms, Ordering::Release);
        self.phase
            .store(DcsNodePhase::Active.as_u8(), Ordering::Release);
    }

    /// Advances Active's monotonic `local_lease_deadline_ms` after a successful
    /// OSS lease renewal.
    pub(crate) fn advance_local_lease_deadline(&self, new_deadline_ms: u64) {
        self.local_lease_deadline_ms
            .fetch_max(new_deadline_ms, Ordering::AcqRel);
    }

    /// Immediately blocks all reads and writes (zeroing `local_lease_deadline_ms`)
    /// and notifies blocked watchers and the takeover coordinator to close `SlateDB`.
    pub fn signal_step_down(&self) {
        self.local_lease_deadline_ms.store(0, Ordering::Release);
        let current = self.phase();
        if matches!(current, DcsNodePhase::Active | DcsNodePhase::OpeningDb) {
            self.phase
                .store(DcsNodePhase::SteppingDown.as_u8(), Ordering::Release);
        }
        self.step_down_notify.notify_waiters();
    }

    /// Detaches and returns the currently open `SlateDB` handle during step-down
    /// so the coordinator can close it asynchronously outside any lock.
    pub(crate) fn take_active_db(&self) -> Option<Arc<Db>> {
        self.local_lease_deadline_ms.store(0, Ordering::Release);
        self.active_epoch.store(0, Ordering::Release);
        let mut db_guard = self
            .active_db
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        db_guard.take()
    }

    fn guard_active_db(&self) -> Result<(Arc<Db>, u64, u64), DcsError> {
        let phase = self.phase();
        let deadline = self.local_lease_deadline_ms();
        let now_mono = self.clock.now_mono_ms();
        match evaluate_serve_guard(phase, now_mono, deadline) {
            ServeDecision::Allow => {
                let db = self.active_db_handle().ok_or_else(|| DcsError::NotActive {
                    leader_url: self.known_leader_url(),
                })?;
                let epoch = self.active_epoch.load(Ordering::Acquire);
                let takeover_mono = self.active_takeover_mono_ms.load(Ordering::Acquire);
                Ok((db, epoch, takeover_mono))
            }
            ServeDecision::RejectNotActive => Err(DcsError::NotActive {
                leader_url: self.known_leader_url(),
            }),
            ServeDecision::RejectLeaseExpiredStepDown => {
                self.signal_step_down();
                Err(DcsError::LeaseExpired {
                    leader_url: self.known_leader_url(),
                })
            }
        }
    }

    fn verify_post_read_guard(&self) -> Result<(), DcsError> {
        let phase = self.phase();
        let deadline = self.local_lease_deadline_ms();
        let now_mono = self.clock.now_mono_ms();
        match evaluate_serve_guard(phase, now_mono, deadline) {
            ServeDecision::Allow => Ok(()),
            ServeDecision::RejectNotActive => Err(DcsError::NotActive {
                leader_url: self.known_leader_url(),
            }),
            ServeDecision::RejectLeaseExpiredStepDown => {
                self.signal_step_down();
                Err(DcsError::LeaseExpired {
                    leader_url: self.known_leader_url(),
                })
            }
        }
    }

    fn map_slatedb_error(&self, err: &slatedb::Error) -> DcsError {
        match err.kind() {
            ErrorKind::Closed(CloseReason::Fenced) => {
                self.signal_step_down();
                DcsError::Fenced {
                    leader_url: self.known_leader_url(),
                }
            }
            ErrorKind::Closed(_) => {
                self.signal_step_down();
                DcsError::NotActive {
                    leader_url: self.known_leader_url(),
                }
            }
            _ => DcsError::Storage(err.to_string()),
        }
    }

    fn cluster_lock(&self, cluster_id: &str) -> Arc<AsyncMutex<()>> {
        {
            let guard = self
                .cluster_locks
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(lock) = guard.get(cluster_id) {
                return Arc::clone(lock);
            }
        }
        let mut guard = self
            .cluster_locks
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(cluster_id.to_string())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    fn cluster_notify(&self, cluster_id: &str) -> Arc<Notify> {
        {
            let guard = self
                .cluster_notifies
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(notify) = guard.get(cluster_id) {
                return Arc::clone(notify);
            }
        }
        let mut guard = self
            .cluster_notifies
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(cluster_id.to_string())
                .or_insert_with(|| Arc::new(Notify::new())),
        )
    }

    fn notify_cluster_committed(&self, cluster_id: &str) {
        let notify = self.cluster_notify(cluster_id);
        notify.notify_waiters();
    }

    /// Reads a single live key from a cluster namespace directly from `SlateDB`
    /// (`DurabilityLevel::Remote`, served from in-memory `MemTable` + Moka cache).
    ///
    /// # Errors
    ///
    /// Returns [`DcsError::NotActive`] / [`DcsError::LeaseExpired`] if the node
    /// cannot safely serve, [`DcsError::NotFound`] if absent or TTL-expired, or
    /// [`DcsError::InvalidInput`] / [`DcsError::Storage`].
    pub async fn get_kv(&self, cluster_id: &str, key: &str) -> Result<DcsRecordView, DcsError> {
        validate_cluster_id(cluster_id)?;
        validate_key(key)?;

        let (db, active_epoch, takeover_mono_ms) = self.guard_active_db()?;
        let raw_key = kv_storage_key(cluster_id, key);
        let raw = db
            .get_with_options(&raw_key, &remote_read_options())
            .await
            .map_err(|e| self.map_slatedb_error(&e))?;
        self.verify_post_read_guard()?;

        let Some(bytes) = raw else {
            return Err(DcsError::NotFound(key.to_string()));
        };
        let record: StoredKvRecord =
            serde_json::from_slice(&bytes).map_err(|e| DcsError::Storage(e.to_string()))?;
        let now_mono = self.clock.now_mono_ms();
        let now_unix = self.clock.now_unix_ms();
        if !record.is_live(active_epoch, takeover_mono_ms, now_mono, now_unix) {
            return Err(DcsError::NotFound(key.to_string()));
        }
        Ok(record.to_view(active_epoch, takeover_mono_ms, now_mono, now_unix))
    }

    /// Reads a complete live cluster snapshot directly from `SlateDB` in one
    /// prefix scan (`DurabilityLevel::Remote`).
    ///
    /// # Errors
    ///
    /// Returns [`DcsError`] if the node is not Active, its lease expired, or
    /// `SlateDB` fails.
    pub async fn get_cluster_snapshot(
        &self,
        cluster_id: &str,
    ) -> Result<ClusterSnapshot, DcsError> {
        validate_cluster_id(cluster_id)?;
        let (db, active_epoch, takeover_mono_ms) = self.guard_active_db()?;
        let snapshot = self
            .read_cluster_snapshot_inner(&db, cluster_id, active_epoch, takeover_mono_ms)
            .await?;
        self.verify_post_read_guard()?;
        Ok(snapshot)
    }

    async fn read_cluster_snapshot_inner(
        &self,
        db: &Db,
        cluster_id: &str,
        active_epoch: u64,
        takeover_mono_ms: u64,
    ) -> Result<ClusterSnapshot, DcsError> {
        let prefix = cluster_prefix(cluster_id);
        let meta_key = cluster_meta_key(cluster_id);
        let kv_prefix = cluster_kv_prefix(cluster_id);

        let mut iter = db
            .scan_prefix_with_options(&prefix, .., &remote_scan_options())
            .await
            .map_err(|e| self.map_slatedb_error(&e))?;

        let now_mono = self.clock.now_mono_ms();
        let now_unix = self.clock.now_unix_ms();

        let mut cluster_index = 0_u64;
        let mut leader = None;
        let mut initialize = None;
        let mut config = None;
        let mut sync = None;
        let mut failover = None;
        let mut history = None;
        let mut status = None;
        let mut members = BTreeMap::new();
        let mut keys = BTreeMap::new();

        while let Some(kv) = iter.next().await.map_err(|e| self.map_slatedb_error(&e))? {
            if kv.key.as_ref() == meta_key.as_bytes() {
                let meta: ClusterMetaRecord = serde_json::from_slice(&kv.value)
                    .map_err(|e| DcsError::Storage(e.to_string()))?;
                cluster_index = meta.cluster_index;
                continue;
            }
            if !kv.key.as_ref().starts_with(kv_prefix.as_bytes()) {
                continue;
            }
            let record: StoredKvRecord =
                serde_json::from_slice(&kv.value).map_err(|e| DcsError::Storage(e.to_string()))?;
            if !record.is_live(active_epoch, takeover_mono_ms, now_mono, now_unix) {
                continue;
            }
            let view = record.to_view(active_epoch, takeover_mono_ms, now_mono, now_unix);
            match record.key.as_str() {
                "leader" => leader = Some(view.clone()),
                "initialize" => initialize = Some(view.clone()),
                "config" => config = Some(view.clone()),
                "sync" => sync = Some(view.clone()),
                "failover" => failover = Some(view.clone()),
                "history" => history = Some(view.clone()),
                "status" => status = Some(view.clone()),
                other => {
                    if let Some(member_name) = other.strip_prefix("members/") {
                        members.insert(member_name.to_string(), view.clone());
                    }
                }
            }
            keys.insert(record.key, view);
        }

        Ok(ClusterSnapshot {
            cluster_id: cluster_id.to_string(),
            cluster_index,
            epoch: active_epoch,
            now_unix_ms: now_unix,
            leader,
            initialize,
            config,
            sync,
            failover,
            history,
            status,
            members,
            keys,
        })
    }

    /// Long-polls a cluster until its durable `cluster_index` advances past
    /// `wait_index`, its active `leader` TTL expires, `wait_ms` elapses, or
    /// this node steps down (`503`).
    ///
    /// # Errors
    ///
    /// Returns [`DcsError`] if the node is not Active, steps down mid-watch,
    /// or `SlateDB` fails.
    pub async fn watch_cluster(
        &self,
        cluster_id: &str,
        wait_index: u64,
        wait_ms: u64,
    ) -> Result<WatchOutcome, DcsError> {
        validate_cluster_id(cluster_id)?;
        let bounded_wait_ms = wait_ms.min(MAX_WATCH_WAIT_MS);
        let notify = self.cluster_notify(cluster_id);
        let step_down = self.step_down_notifier();

        // Register watcher notification BEFORE checking current state to prevent
        // lost wakeups between read and wait.
        let notified = notify.notified();
        let stepped_down = step_down.notified();
        tokio::pin!(notified);
        tokio::pin!(stepped_down);
        notified.as_mut().enable();
        stepped_down.as_mut().enable();

        let snapshot = self.get_cluster_snapshot(cluster_id).await?;
        if snapshot.cluster_index > wait_index || bounded_wait_ms == 0 {
            return Ok(WatchOutcome {
                changed: snapshot.cluster_index > wait_index,
                cluster_index: snapshot.cluster_index,
                snapshot,
            });
        }

        // If a leader lease is currently live and will expire sooner than
        // `bounded_wait_ms`, wake right at its expiry so Patroni starts election immediately.
        let leader_expiry_wait = snapshot
            .leader
            .as_ref()
            .and_then(|l| l.remaining_ttl_ms)
            .map(|rem| rem.saturating_add(1));
        let effective_wait_ms =
            leader_expiry_wait.map_or(bounded_wait_ms, |rem| rem.min(bounded_wait_ms));

        let had_leader = snapshot.leader.is_some();

        tokio::select! {
            () = &mut stepped_down => {
                return Err(DcsError::NotActive {
                    leader_url: self.known_leader_url(),
                });
            }
            () = &mut notified => {}
            () = tokio::time::sleep(Duration::from_millis(effective_wait_ms)) => {}
        }

        let latest = self.get_cluster_snapshot(cluster_id).await?;
        let leader_expired = had_leader && latest.leader.is_none();
        Ok(WatchOutcome {
            changed: latest.cluster_index > wait_index || leader_expired,
            cluster_index: latest.cluster_index,
            snapshot: latest,
        })
    }

    /// Performs a linearizable, group-committed (`await_durable`) CAS upsert
    /// serialized per `cluster_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DcsError::Conflict`] on CAS mismatch, [`DcsError::NotActive`] /
    /// [`DcsError::LeaseExpired`] / [`DcsError::Fenced`] if not Active or fenced,
    /// or [`DcsError::InvalidInput`] / [`DcsError::Storage`].
    pub async fn put_kv(
        &self,
        cluster_id: &str,
        key: &str,
        req: PutKvRequest,
    ) -> Result<MutateOutcome, DcsError> {
        validate_cluster_id(cluster_id)?;
        validate_key(key)?;
        if req.ttl_ms == Some(0) {
            return Err(DcsError::InvalidInput("ttl_ms must be > 0".to_string()));
        }

        // Fast fail-closed check before acquiring cluster lock.
        let _ = self.guard_active_db()?;
        let lock = self.cluster_lock(cluster_id);
        let _cluster_guard = lock.lock().await;

        let (db, active_epoch, takeover_mono_ms) = self.guard_active_db()?;
        let now_mono = self.clock.now_mono_ms();
        let now_unix = self.clock.now_unix_ms();

        let raw_key = kv_storage_key(cluster_id, key);
        let existing = read_stored_record(&db, &raw_key)
            .await
            .map_err(|e| self.map_slatedb_error(&e))?;

        let (current_version, current_is_live, current_owner) = match &existing {
            Some(rec) => (
                rec.version,
                rec.is_live(active_epoch, takeover_mono_ms, now_mono, now_unix),
                rec.owner.as_deref(),
            ),
            None => (0, false, None),
        };

        let precondition = build_put_precondition(&req);
        let next_version = match evaluate_cas_precondition(
            current_version,
            current_is_live,
            current_owner,
            &precondition,
        ) {
            DcsCasDecision::Commit { next_version } => next_version,
            DcsCasDecision::Conflict { current_version } => {
                return Err(DcsError::Conflict { current_version });
            }
        };

        let meta_key = cluster_meta_key(cluster_id);
        let next_cluster_index = read_cluster_meta(&db, &meta_key)
            .await
            .map_err(|e| self.map_slatedb_error(&e))?
            .cluster_index
            .saturating_add(1);

        let owner = req.owner.or(req.expected_owner);
        let expires_at_mono_ms = req.ttl_ms.map(|ttl| now_mono.saturating_add(ttl));
        let new_record = StoredKvRecord {
            key: key.to_string(),
            value: req.value,
            version: next_version,
            owner,
            lease_epoch: active_epoch,
            expires_at_mono_ms,
            ttl_ms: req.ttl_ms,
            updated_unix_ms: now_unix,
            deleted: false,
        };

        let rec_bytes =
            serde_json::to_vec(&new_record).map_err(|e| DcsError::Storage(e.to_string()))?;
        let meta_bytes = serde_json::to_vec(&ClusterMetaRecord {
            cluster_index: next_cluster_index,
        })
        .map_err(|e| DcsError::Storage(e.to_string()))?;

        let mut batch = WriteBatch::new();
        batch.put(&raw_key, &rec_bytes);
        batch.put(&meta_key, &meta_bytes);

        let handle = db
            .write_with_options(batch, &WriteOptions::default())
            .await
            .map_err(|e| self.map_slatedb_error(&e))?;
        // Strict RPO = 0: await OSS WAL durability BEFORE notifying watchers or caller!
        handle
            .await_durable()
            .await
            .map_err(|e| self.map_slatedb_error(&e))?;

        self.notify_cluster_committed(cluster_id);
        let view = new_record.to_view(
            active_epoch,
            takeover_mono_ms,
            self.clock.now_mono_ms(),
            self.clock.now_unix_ms(),
        );
        Ok(MutateOutcome {
            cluster_index: next_cluster_index,
            record: view,
        })
    }

    /// Performs a linearizable, group-committed (`await_durable`) conditional
    /// key delete (writing a monotonic tombstone to prevent ABA version reuse).
    ///
    /// # Errors
    ///
    /// Returns [`DcsError::NotFound`] if the key is absent/expired (when no
    /// precondition conflicted), [`DcsError::Conflict`] on precondition failure,
    /// or [`DcsError::NotActive`] / [`DcsError::LeaseExpired`] / [`DcsError::Fenced`].
    pub async fn delete_kv(
        &self,
        cluster_id: &str,
        key: &str,
        req: DeleteKvRequest,
    ) -> Result<DeleteOutcome, DcsError> {
        validate_cluster_id(cluster_id)?;
        validate_key(key)?;

        let _ = self.guard_active_db()?;
        let lock = self.cluster_lock(cluster_id);
        let _cluster_guard = lock.lock().await;

        let (db, active_epoch, takeover_mono_ms) = self.guard_active_db()?;
        let now_mono = self.clock.now_mono_ms();
        let now_unix = self.clock.now_unix_ms();

        let raw_key = kv_storage_key(cluster_id, key);
        let existing = read_stored_record(&db, &raw_key)
            .await
            .map_err(|e| self.map_slatedb_error(&e))?;

        let (current_version, current_is_live, current_owner) = match &existing {
            Some(rec) => (
                rec.version,
                rec.is_live(active_epoch, takeover_mono_ms, now_mono, now_unix),
                rec.owner.as_deref(),
            ),
            None => (0, false, None),
        };

        let precondition = match (req.expected_owner, req.expected_version) {
            (Some(owner), expected_version) => DcsCasPrecondition::ExpectedOwner {
                owner,
                expected_version,
            },
            (None, Some(v)) => DcsCasPrecondition::ExpectedVersion(v),
            (None, None) => {
                if !current_is_live {
                    return Err(DcsError::NotFound(key.to_string()));
                }
                DcsCasPrecondition::Any
            }
        };

        let next_version = match evaluate_cas_precondition(
            current_version,
            current_is_live,
            current_owner,
            &precondition,
        ) {
            DcsCasDecision::Commit { next_version } => next_version,
            DcsCasDecision::Conflict { current_version } => {
                return Err(DcsError::Conflict { current_version });
            }
        };

        let meta_key = cluster_meta_key(cluster_id);
        let next_cluster_index = read_cluster_meta(&db, &meta_key)
            .await
            .map_err(|e| self.map_slatedb_error(&e))?
            .cluster_index
            .saturating_add(1);

        let tombstone = StoredKvRecord {
            key: key.to_string(),
            value: String::new(),
            version: next_version,
            owner: None,
            lease_epoch: active_epoch,
            expires_at_mono_ms: None,
            ttl_ms: None,
            updated_unix_ms: now_unix,
            deleted: true,
        };
        let rec_bytes =
            serde_json::to_vec(&tombstone).map_err(|e| DcsError::Storage(e.to_string()))?;
        let meta_bytes = serde_json::to_vec(&ClusterMetaRecord {
            cluster_index: next_cluster_index,
        })
        .map_err(|e| DcsError::Storage(e.to_string()))?;

        let mut batch = WriteBatch::new();
        batch.put(&raw_key, &rec_bytes);
        batch.put(&meta_key, &meta_bytes);

        let handle = db
            .write_with_options(batch, &WriteOptions::default())
            .await
            .map_err(|e| self.map_slatedb_error(&e))?;
        handle
            .await_durable()
            .await
            .map_err(|e| self.map_slatedb_error(&e))?;

        self.notify_cluster_committed(cluster_id);
        Ok(DeleteOutcome {
            deleted: true,
            cluster_index: next_cluster_index,
        })
    }

    /// Atomically acquires a cluster's `leader` lease if absent or expired.
    ///
    /// # Errors
    ///
    /// Returns [`DcsError::Conflict`] if another live owner holds the leader lease.
    pub async fn acquire_leader(
        &self,
        cluster_id: &str,
        req: AcquireLeaderRequest,
    ) -> Result<MutateOutcome, DcsError> {
        if req.owner.trim().is_empty() {
            return Err(DcsError::InvalidInput(
                "owner must not be empty".to_string(),
            ));
        }
        if req.ttl_ms == 0 {
            return Err(DcsError::InvalidInput("ttl_ms must be > 0".to_string()));
        }
        let value = req.value.unwrap_or_else(|| req.owner.clone());
        self.put_kv(
            cluster_id,
            "leader",
            PutKvRequest {
                value,
                ttl_ms: Some(req.ttl_ms),
                owner: Some(req.owner),
                create_only: true,
                expected_version: None,
                expected_owner: None,
            },
        )
        .await
    }

    /// Atomically renews a cluster's `leader` lease iff still held by `owner`
    /// (and matching `expected_version` when supplied).
    ///
    /// # Errors
    ///
    /// Returns [`DcsError::Conflict`] if the lease expired, was stolen, or
    /// `expected_version` does not match.
    pub async fn renew_leader(
        &self,
        cluster_id: &str,
        req: RenewLeaderRequest,
    ) -> Result<MutateOutcome, DcsError> {
        if req.owner.trim().is_empty() {
            return Err(DcsError::InvalidInput(
                "owner must not be empty".to_string(),
            ));
        }
        if req.ttl_ms == 0 {
            return Err(DcsError::InvalidInput("ttl_ms must be > 0".to_string()));
        }
        let value = req.value.unwrap_or_else(|| req.owner.clone());
        self.put_kv(
            cluster_id,
            "leader",
            PutKvRequest {
                value,
                ttl_ms: Some(req.ttl_ms),
                owner: Some(req.owner.clone()),
                create_only: false,
                expected_version: req.expected_version,
                expected_owner: Some(req.owner),
            },
        )
        .await
    }

    /// Atomically releases a cluster's `leader` lease iff still held by `owner`.
    ///
    /// # Errors
    ///
    /// Returns [`DcsError::Conflict`] if the lease is not currently owned by `owner`.
    pub async fn release_leader(
        &self,
        cluster_id: &str,
        req: ReleaseLeaderRequest,
    ) -> Result<DeleteOutcome, DcsError> {
        if req.owner.trim().is_empty() {
            return Err(DcsError::InvalidInput(
                "owner must not be empty".to_string(),
            ));
        }
        self.delete_kv(
            cluster_id,
            "leader",
            DeleteKvRequest {
                expected_version: req.expected_version,
                expected_owner: Some(req.owner),
            },
        )
        .await
    }

    /// Deletes all keys in a cluster namespace durably (Patroni `delete_cluster`).
    ///
    /// # Errors
    ///
    /// Returns [`DcsError`] if the node is not Active or `SlateDB` fails.
    pub async fn delete_cluster(&self, cluster_id: &str) -> Result<DeleteOutcome, DcsError> {
        validate_cluster_id(cluster_id)?;

        let _ = self.guard_active_db()?;
        let lock = self.cluster_lock(cluster_id);
        let _cluster_guard = lock.lock().await;

        let (db, _, _) = self.guard_active_db()?;
        let prefix = cluster_prefix(cluster_id);
        let mut iter = db
            .scan_prefix_with_options(&prefix, .., &remote_scan_options())
            .await
            .map_err(|e| self.map_slatedb_error(&e))?;

        let mut batch = WriteBatch::new();
        let mut deleted_any = false;
        while let Some(kv) = iter.next().await.map_err(|e| self.map_slatedb_error(&e))? {
            batch.delete(&kv.key);
            deleted_any = true;
        }
        if deleted_any {
            let handle = db
                .write_with_options(batch, &WriteOptions::default())
                .await
                .map_err(|e| self.map_slatedb_error(&e))?;
            handle
                .await_durable()
                .await
                .map_err(|e| self.map_slatedb_error(&e))?;
            self.notify_cluster_committed(cluster_id);
        }

        Ok(DeleteOutcome {
            deleted: deleted_any,
            cluster_index: 0,
        })
    }
}

fn build_put_precondition(req: &PutKvRequest) -> DcsCasPrecondition {
    if req.create_only {
        DcsCasPrecondition::MustNotExist
    } else if let Some(owner) = &req.expected_owner {
        DcsCasPrecondition::ExpectedOwner {
            owner: owner.clone(),
            expected_version: req.expected_version,
        }
    } else if let Some(expected) = req.expected_version {
        DcsCasPrecondition::ExpectedVersion(expected)
    } else {
        DcsCasPrecondition::Any
    }
}

fn remote_read_options() -> ReadOptions {
    ReadOptions {
        durability_filter: DurabilityLevel::Remote,
        ..ReadOptions::default()
    }
}

fn remote_scan_options() -> ScanOptions {
    ScanOptions {
        durability_filter: DurabilityLevel::Remote,
        ..ScanOptions::default()
    }
}

async fn read_stored_record(
    db: &Db,
    raw_key: &str,
) -> Result<Option<StoredKvRecord>, slatedb::Error> {
    let raw = db.get_with_options(raw_key, &remote_read_options()).await?;
    Ok(raw.and_then(|bytes| serde_json::from_slice::<StoredKvRecord>(&bytes).ok()))
}

async fn read_cluster_meta(db: &Db, meta_key: &str) -> Result<ClusterMetaRecord, slatedb::Error> {
    let raw = db
        .get_with_options(meta_key, &remote_read_options())
        .await?;
    Ok(raw
        .and_then(|bytes| serde_json::from_slice::<ClusterMetaRecord>(&bytes).ok())
        .unwrap_or_default())
}

fn cluster_prefix(cluster_id: &str) -> String {
    format!("c/{cluster_id}\0")
}

fn cluster_meta_key(cluster_id: &str) -> String {
    format!("c/{cluster_id}\0meta")
}

fn cluster_kv_prefix(cluster_id: &str) -> String {
    format!("c/{cluster_id}\0k/")
}

fn kv_storage_key(cluster_id: &str, key: &str) -> String {
    format!("c/{cluster_id}\0k/{key}")
}

fn validate_cluster_id(cluster_id: &str) -> Result<(), DcsError> {
    if cluster_id.is_empty()
        || cluster_id.len() > 128
        || cluster_id.contains('\0')
        || cluster_id.contains('/')
        || cluster_id == "."
        || cluster_id == ".."
    {
        return Err(DcsError::InvalidInput(format!(
            "invalid cluster_id `{cluster_id}`"
        )));
    }
    Ok(())
}

fn validate_key(key: &str) -> Result<(), DcsError> {
    if key.is_empty()
        || key.len() > 512
        || key.contains('\0')
        || key.starts_with('/')
        || key.ends_with('/')
        || key
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(DcsError::InvalidInput(format!("invalid key `{key}`")));
    }
    Ok(())
}
