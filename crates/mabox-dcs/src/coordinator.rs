//! Active-Standby OSS takeover coordinator (`INV-S13`, `INV-L5`).
//!
//! Coordinates two or more stateless `mabox-dcs` processes across AZs backed
//! solely by one OSS/S3 bucket:
//! - Strictly monotonic conditional object creation
//!   (`{leader_prefix}/epoch-{N:012}.json` with `If-None-Match: *` /
//!   `x-oss-forbid-overwrite: true`).
//! - All takeover, lease-deadline, and step-down state transitions delegate
//!   strictly to the pure Sans-I/O [`DcsTakeoverFsm`] in `mabox-core`.
//! - Passive Standby NEVER opens `SlateDB` while Active is healthy (zero
//!   fencing storms), and only calls `SlateDb::open()` *after* atomically
//!   winning `epoch-{N+1}` past `lease_until + clock_skew_margin_ms`.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::TryStreamExt;
use mabox_core::fsm::persistence::dcs_fencing::{
    DcsNodePhase, DcsNodeState, DcsTakeoverEffect, DcsTakeoverEvent, DcsTakeoverFsm,
    DcsTimingPolicy, TakeoverEligibility, compute_local_lease_deadline_ms,
    evaluate_standby_takeover, format_epoch_object_key, parse_epoch_object_key,
};
use object_store::path::Path as ObjectPath;
use object_store::{Error as ObjectStoreError, ObjectStore, ObjectStoreExt, PutMode, PutOptions};
use serde::{Deserialize, Serialize};
use slatedb::config::{DurabilityLevel, ScanOptions, Settings};
use slatedb::db_cache::moka::{MokaCache, MokaCacheOptions};
use slatedb::{CloseReason, Db};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tracing::{info, warn};

use crate::clock::DcsClock;
use crate::store::{DcsEngine, DcsError};

/// Default OSS prefix for Active-Standby leader epoch lease objects.
pub const DEFAULT_LEADER_PREFIX: &str = "dcs-leader";
/// Default OSS path prefix for the embedded `SlateDB` database.
pub const DEFAULT_SLATEDB_PREFIX: &str = "dcs-slatedb";
/// Default `SlateDB` group-commit WAL flush interval (20 ms -> ~50 OSS PUTs/s).
pub const DEFAULT_FLUSH_INTERVAL_MS: u64 = 20;
/// Default `SlateDB` in-memory block cache capacity (64 MiB).
pub const DEFAULT_BLOCK_CACHE_BYTES: u64 = 64 * 1024 * 1024;
/// Default Passive Standby polling cadence (1 s).
pub const DEFAULT_STANDBY_POLL_INTERVAL_MS: u64 = 1_000;
/// Number of historical leader-epoch objects retained before best-effort pruning.
const RETAINED_EPOCH_OBJECTS: u64 = 16;

/// JSON payload written to `{leader_prefix}/epoch-{N:012}.json` on OSS.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DcsLeaderLeaseObject {
    pub epoch: u64,
    pub node_id: String,
    pub advertise_url: String,
    pub lease_until_unix_ms: u64,
    pub updated_unix_ms: u64,
}

/// Configuration for a `mabox-dcs` Active-Standby node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DcsCoordinatorConfig {
    /// Unique identifier for this `mabox-dcs` instance (e.g. pod name / AZ ID).
    pub node_id: String,
    /// Reachable HTTP base URL advertised to peers/clients in `X-Mabox-Dcs-Leader`.
    pub advertise_url: String,
    /// OSS prefix storing `epoch-{N:012}.json` conditional lease objects.
    #[serde(default = "default_leader_prefix")]
    pub leader_prefix: String,
    /// OSS prefix storing the `SlateDB` manifest, WAL, and `SSTables`.
    #[serde(default = "default_slatedb_prefix")]
    pub slatedb_prefix: String,
    /// Active-Standby lease timing policy (`lease_ttl`, `renew_interval`, margins).
    #[serde(default)]
    pub timing: DcsTimingPolicy,
    /// `SlateDB` WAL group-commit flush interval in milliseconds (default: 20 ms).
    #[serde(default = "default_flush_interval_ms")]
    pub flush_interval_ms: u64,
    /// `SlateDB` in-memory Moka block cache size in bytes (default: 64 MiB).
    #[serde(default = "default_block_cache_bytes")]
    pub block_cache_bytes: u64,
    /// Passive Standby poll interval in milliseconds (default: 1000 ms).
    #[serde(default = "default_standby_poll_interval_ms")]
    pub standby_poll_interval_ms: u64,
}

fn default_leader_prefix() -> String {
    DEFAULT_LEADER_PREFIX.to_string()
}

fn default_slatedb_prefix() -> String {
    DEFAULT_SLATEDB_PREFIX.to_string()
}

const fn default_flush_interval_ms() -> u64 {
    DEFAULT_FLUSH_INTERVAL_MS
}

const fn default_block_cache_bytes() -> u64 {
    DEFAULT_BLOCK_CACHE_BYTES
}

const fn default_standby_poll_interval_ms() -> u64 {
    DEFAULT_STANDBY_POLL_INTERVAL_MS
}

impl DcsCoordinatorConfig {
    /// Creates a zero-config coordinator configuration with production defaults.
    #[must_use]
    pub fn new(node_id: impl Into<String>, advertise_url: impl Into<String>) -> Self {
        Self {
            node_id: node_id.into(),
            advertise_url: advertise_url.into(),
            leader_prefix: default_leader_prefix(),
            slatedb_prefix: default_slatedb_prefix(),
            timing: DcsTimingPolicy::default(),
            flush_interval_ms: DEFAULT_FLUSH_INTERVAL_MS,
            block_cache_bytes: DEFAULT_BLOCK_CACHE_BYTES,
            standby_poll_interval_ms: DEFAULT_STANDBY_POLL_INTERVAL_MS,
        }
    }

    /// Validates configuration bounds and the underlying [`DcsTimingPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`DcsError::InvalidInput`] if timing margins or identifiers are invalid.
    pub fn validate(&self) -> Result<(), DcsError> {
        if self.node_id.trim().is_empty() {
            return Err(DcsError::InvalidInput(
                "node_id must not be empty".to_string(),
            ));
        }
        if self.advertise_url.trim().is_empty() {
            return Err(DcsError::InvalidInput(
                "advertise_url must not be empty".to_string(),
            ));
        }
        self.timing
            .validate()
            .map_err(|e| DcsError::InvalidInput(format!("invalid timing policy: {e:?}")))?;
        if self.flush_interval_ms == 0 {
            return Err(DcsError::InvalidInput(
                "flush_interval_ms must be > 0".to_string(),
            ));
        }
        if self.standby_poll_interval_ms == 0 {
            return Err(DcsError::InvalidInput(
                "standby_poll_interval_ms must be > 0".to_string(),
            ));
        }
        Ok(())
    }
}

/// Active-Standby OSS takeover coordinator owning the pure [`DcsTakeoverFsm`]
/// state and driving `SlateDB` open/warm/close transitions.
pub struct DcsCoordinator {
    config: DcsCoordinatorConfig,
    object_store: Arc<dyn ObjectStore>,
    engine: Arc<DcsEngine>,
    clock: Arc<dyn DcsClock>,
    fsm: AsyncMutex<DcsNodeState>,
}

impl DcsCoordinator {
    /// Constructs a new coordinator paired with an existing [`DcsEngine`].
    ///
    /// # Errors
    ///
    /// Returns [`DcsError::InvalidInput`] if [`DcsCoordinatorConfig::validate`] fails.
    pub fn new(
        config: DcsCoordinatorConfig,
        object_store: Arc<dyn ObjectStore>,
        engine: Arc<DcsEngine>,
    ) -> Result<Self, DcsError> {
        config.validate()?;
        let clock = Arc::clone(engine.clock());
        Ok(Self {
            config,
            object_store,
            engine,
            clock,
            fsm: AsyncMutex::new(DcsNodeState::default()),
        })
    }

    /// Returns the shared [`DcsEngine`].
    #[must_use]
    pub fn engine(&self) -> &Arc<DcsEngine> {
        &self.engine
    }

    /// Returns the current pure FSM snapshot.
    pub async fn fsm_state(&self) -> DcsNodeState {
        *self.fsm.lock().await
    }

    /// Runs the background Active-Standby takeover & lease-renewal loop until
    /// `shutdown_rx` signals `true`.
    pub async fn run_until_shutdown(self: Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        let step_down_notify = self.engine.step_down_notifier();
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if let Err(err) = self.tick().await {
                warn!(node_id = %self.config.node_id, error = %err, "dcs coordinator tick error");
            }
            let sleep_ms = match self.engine.phase() {
                DcsNodePhase::Active => {
                    let remaining_ms = self
                        .engine
                        .local_lease_deadline_ms()
                        .saturating_sub(self.clock.now_mono_ms());
                    self.config
                        .timing
                        .renew_interval_ms
                        .min(remaining_ms / 2)
                        .max(50)
                }
                _ => self.config.standby_poll_interval_ms,
            };
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = step_down_notify.notified() => {
                    // Immediate step-down reconciliation on lease expiry or fencing.
                }
                () = tokio::time::sleep(Duration::from_millis(sleep_ms)) => {}
            }
        }
        self.shutdown_step_down().await;
    }

    /// Executes a single deterministic coordinator reconciliation step:
    /// - If `Passive`: inspects OSS leader epoch objects; if eligible past
    ///   `lease_until + clock_skew_margin_ms`, atomically claims `epoch-{N+1}`,
    ///   opens `SlateDB` (fencing any zombie Active), warms cache, and promotes to `Active`.
    /// - If `Active`: checks `SlateDB` health and `local_lease_deadline_ms`,
    ///   renews `epoch-{N}`, verifies no `epoch-{N+1}` exists, and advances
    ///   `local_lease_deadline_ms`; steps down immediately on any failure.
    /// - If `SteppingDown`: closes `SlateDB` cleanly and returns to `Passive`.
    ///
    /// # Errors
    ///
    /// Returns [`DcsError`] only on transient storage errors; fencing/loss is
    /// handled cleanly by transitioning the FSM back to `Passive`.
    pub async fn tick(&self) -> Result<DcsNodePhase, DcsError> {
        // Reconcile out-of-band step-downs triggered by `DcsEngine` on lease expiry or fencing.
        if self.engine.phase() == DcsNodePhase::SteppingDown {
            self.complete_step_down(None).await;
            return Ok(DcsNodePhase::Passive);
        }

        let phase = self.fsm.lock().await.phase;
        match phase {
            DcsNodePhase::Passive => self.tick_passive().await,
            DcsNodePhase::Active => self.tick_active().await,
            DcsNodePhase::SteppingDown => {
                self.complete_step_down(None).await;
                Ok(DcsNodePhase::Passive)
            }
            DcsNodePhase::Claiming | DcsNodePhase::OpeningDb => {
                // Only possible if a prior tick was cancelled mid-await: fail closed!
                self.complete_step_down(None).await;
                Ok(DcsNodePhase::Passive)
            }
        }
    }

    /// Forces an immediate graceful step-down and closes `SlateDB` (used during shutdown).
    pub async fn shutdown_step_down(&self) {
        self.complete_step_down(None).await;
    }

    #[allow(clippy::too_many_lines)]
    async fn tick_passive(&self) -> Result<DcsNodePhase, DcsError> {
        let latest = self.read_latest_leader_lease().await?;
        let (observed_epoch, has_existing_leader, lease_until_unix_ms) = if let Some(obj) = &latest
        {
            self.engine
                .set_known_leader_url(Some(obj.advertise_url.clone()));
            self.apply_fsm_event(DcsTakeoverEvent::ObserveRemoteEpoch { epoch: obj.epoch })
                .await;
            (obj.epoch, true, obj.lease_until_unix_ms)
        } else {
            let known = self.fsm.lock().await.known_leader_epoch;
            (known, false, 0)
        };

        let now_unix = self.clock.now_unix_ms();
        let eligibility = evaluate_standby_takeover(
            observed_epoch,
            has_existing_leader,
            now_unix,
            lease_until_unix_ms,
            self.config.timing.clock_skew_margin_ms,
        );

        let TakeoverEligibility::ClaimEpoch { target_epoch } = eligibility else {
            return Ok(DcsNodePhase::Passive);
        };

        // Transition Passive -> Claiming via pure FSM.
        let claim_effects = self
            .apply_fsm_event(DcsTakeoverEvent::BeginClaim { target_epoch })
            .await;
        if !claim_effects
            .iter()
            .any(|e| matches!(e, DcsTakeoverEffect::ConditionalCreateEpoch { .. }))
        {
            return Ok(self.engine.phase());
        }
        self.engine.set_phase_non_serving(DcsNodePhase::Claiming);

        // Capture monotonic & wall timestamps BEFORE issuing the OSS conditional PUT
        // so `local_lease_deadline_ms` is always conservatively earlier than `lease_until`.
        let grant_mono_ms = self.clock.now_mono_ms();
        let grant_unix_ms = self.clock.now_unix_ms();
        let lease_obj = DcsLeaderLeaseObject {
            epoch: target_epoch,
            node_id: self.config.node_id.clone(),
            advertise_url: self.config.advertise_url.clone(),
            lease_until_unix_ms: grant_unix_ms.saturating_add(self.config.timing.lease_ttl_ms),
            updated_unix_ms: grant_unix_ms,
        };
        let payload =
            serde_json::to_vec(&lease_obj).map_err(|e| DcsError::Storage(e.to_string()))?;
        let epoch_key = format_epoch_object_key(&self.config.leader_prefix, target_epoch);
        let put_res = self
            .object_store
            .put_opts(
                &ObjectPath::from(epoch_key.as_str()),
                Bytes::from(payload).into(),
                PutOptions::from(PutMode::Create),
            )
            .await;

        match put_res {
            Ok(_) => {
                let local_deadline =
                    compute_local_lease_deadline_ms(grant_mono_ms, self.config.timing);
                self.apply_fsm_event(DcsTakeoverEvent::ClaimWon {
                    epoch: target_epoch,
                    local_lease_deadline_ms: local_deadline,
                })
                .await;
                self.engine.set_phase_non_serving(DcsNodePhase::OpeningDb);

                match self.open_and_warm_slatedb().await {
                    Ok(db) => {
                        let takeover_mono = self.clock.now_mono_ms();
                        // Verify the local lease window did not already expire while opening SlateDB!
                        if takeover_mono >= local_deadline {
                            warn!(
                                node_id = %self.config.node_id,
                                epoch = target_epoch,
                                "local lease deadline elapsed during SlateDB open; stepping down"
                            );
                            let _ = db.close().await;
                            self.apply_fsm_event(DcsTakeoverEvent::SlateDbOpenFailed {
                                epoch: target_epoch,
                            })
                            .await;
                            self.engine.set_phase_non_serving(DcsNodePhase::Passive);
                            return Ok(DcsNodePhase::Passive);
                        }

                        // Confirm no higher epoch raced past us while opening SlateDB.
                        if let Ok(Some(higher)) = self.find_higher_epoch(target_epoch).await {
                            warn!(
                                node_id = %self.config.node_id,
                                epoch = target_epoch,
                                higher_epoch = higher,
                                "higher OSS epoch appeared during SlateDB open; stepping down"
                            );
                            let _ = db.close().await;
                            self.apply_fsm_event(DcsTakeoverEvent::TriggerStepDown {
                                observed_higher_epoch: Some(higher),
                            })
                            .await;
                            self.apply_fsm_event(DcsTakeoverEvent::SlateDbClosed).await;
                            self.engine.set_phase_non_serving(DcsNodePhase::Passive);
                            return Ok(DcsNodePhase::Passive);
                        }

                        // Refresh the OSS epoch lease immediately after SlateDB finishes
                        // opening (which can take several seconds on real cloud R2/OSS)
                        // so Active begins serving with a full monotonic lease window.
                        let refresh_mono = self.clock.now_mono_ms();
                        let refresh_unix = self.clock.now_unix_ms();
                        let refreshed_lease = DcsLeaderLeaseObject {
                            epoch: target_epoch,
                            node_id: self.config.node_id.clone(),
                            advertise_url: self.config.advertise_url.clone(),
                            lease_until_unix_ms: refresh_unix
                                .saturating_add(self.config.timing.lease_ttl_ms),
                            updated_unix_ms: refresh_unix,
                        };
                        let refreshed_payload = serde_json::to_vec(&refreshed_lease)
                            .map_err(|e| DcsError::Storage(e.to_string()))?;
                        if let Err(err) = self
                            .object_store
                            .put_opts(
                                &ObjectPath::from(epoch_key.as_str()),
                                Bytes::from(refreshed_payload).into(),
                                PutOptions::from(PutMode::Overwrite),
                            )
                            .await
                        {
                            warn!(
                                node_id = %self.config.node_id,
                                epoch = target_epoch,
                                error = %err,
                                "post-open OSS lease refresh failed; stepping down"
                            );
                            let _ = db.close().await;
                            self.apply_fsm_event(DcsTakeoverEvent::SlateDbOpenFailed {
                                epoch: target_epoch,
                            })
                            .await;
                            self.engine.set_phase_non_serving(DcsNodePhase::Passive);
                            return Ok(DcsNodePhase::Passive);
                        }
                        if let Ok(Some(higher)) = self.find_higher_epoch(target_epoch).await {
                            warn!(
                                node_id = %self.config.node_id,
                                epoch = target_epoch,
                                higher_epoch = higher,
                                "higher OSS epoch appeared during post-open refresh; stepping down"
                            );
                            let _ = db.close().await;
                            self.apply_fsm_event(DcsTakeoverEvent::TriggerStepDown {
                                observed_higher_epoch: Some(higher),
                            })
                            .await;
                            self.apply_fsm_event(DcsTakeoverEvent::SlateDbClosed).await;
                            self.engine.set_phase_non_serving(DcsNodePhase::Passive);
                            return Ok(DcsNodePhase::Passive);
                        }
                        let effective_deadline =
                            compute_local_lease_deadline_ms(refresh_mono, self.config.timing);
                        let effective_mono = self.clock.now_mono_ms();
                        if effective_mono >= effective_deadline {
                            warn!(
                                node_id = %self.config.node_id,
                                epoch = target_epoch,
                                "post-open lease deadline already elapsed; stepping down"
                            );
                            let _ = db.close().await;
                            self.apply_fsm_event(DcsTakeoverEvent::SlateDbOpenFailed {
                                epoch: target_epoch,
                            })
                            .await;
                            self.engine.set_phase_non_serving(DcsNodePhase::Passive);
                            return Ok(DcsNodePhase::Passive);
                        }

                        let effects = self
                            .apply_fsm_event(DcsTakeoverEvent::SlateDbOpened {
                                epoch: target_epoch,
                                local_lease_deadline_ms: effective_deadline,
                            })
                            .await;
                        if effects.iter().any(|e| {
                            matches!(e, DcsTakeoverEffect::PublishLocalLeaseDeadline { .. })
                        }) {
                            self.engine.install_active_db(
                                db,
                                target_epoch,
                                effective_mono,
                                effective_deadline,
                                self.config.advertise_url.clone(),
                            );
                            info!(
                                node_id = %self.config.node_id,
                                epoch = target_epoch,
                                local_lease_deadline_ms = effective_deadline,
                                "mabox-dcs promoted to Active"
                            );
                            self.prune_old_epochs(target_epoch).await;
                            Ok(DcsNodePhase::Active)
                        } else {
                            let _ = db.close().await;
                            self.apply_fsm_event(DcsTakeoverEvent::SlateDbClosed).await;
                            self.engine.set_phase_non_serving(DcsNodePhase::Passive);
                            Ok(DcsNodePhase::Passive)
                        }
                    }
                    Err(err) => {
                        warn!(
                            node_id = %self.config.node_id,
                            epoch = target_epoch,
                            error = %err,
                            "SlateDB open failed after epoch claim; returning to Passive"
                        );
                        self.apply_fsm_event(DcsTakeoverEvent::SlateDbOpenFailed {
                            epoch: target_epoch,
                        })
                        .await;
                        self.engine.set_phase_non_serving(DcsNodePhase::Passive);
                        Err(err)
                    }
                }
            }
            Err(ObjectStoreError::AlreadyExists { .. }) => {
                // Another standby won `target_epoch` first — record and return Passive.
                self.apply_fsm_event(DcsTakeoverEvent::ClaimLost {
                    observed_epoch: target_epoch,
                })
                .await;
                self.engine.set_phase_non_serving(DcsNodePhase::Passive);
                if let Ok(Some(winner)) = self.read_latest_leader_lease().await {
                    self.engine.set_known_leader_url(Some(winner.advertise_url));
                }
                Ok(DcsNodePhase::Passive)
            }
            Err(err) => {
                let known = self.fsm.lock().await.known_leader_epoch;
                self.apply_fsm_event(DcsTakeoverEvent::ClaimLost {
                    observed_epoch: known,
                })
                .await;
                self.engine.set_phase_non_serving(DcsNodePhase::Passive);
                Err(DcsError::Storage(err.to_string()))
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn tick_active(&self) -> Result<DcsNodePhase, DcsError> {
        let Some(held_epoch) = self.fsm.lock().await.held_epoch else {
            self.complete_step_down(None).await;
            return Ok(DcsNodePhase::Passive);
        };

        // 1. Check whether SlateDB itself has been fenced or closed.
        if let Some(db) = self.engine.active_db_handle() {
            if let Some(reason) = db.status().close_reason {
                warn!(
                    node_id = %self.config.node_id,
                    epoch = held_epoch,
                    ?reason,
                    "SlateDB writer closed/fenced; stepping down"
                );
                if reason == CloseReason::Fenced {
                    let higher = self.find_higher_epoch(held_epoch).await.ok().flatten();
                    self.complete_step_down(higher).await;
                } else {
                    self.complete_step_down(None).await;
                }
                return Ok(DcsNodePhase::Passive);
            }
        } else {
            self.complete_step_down(None).await;
            return Ok(DcsNodePhase::Passive);
        }

        // 2. Check whether local monotonic lease already expired (e.g., process freeze).
        let now_mono = self.clock.now_mono_ms();
        let current_deadline = self.engine.local_lease_deadline_ms();
        if current_deadline == 0 || now_mono >= current_deadline {
            warn!(
                node_id = %self.config.node_id,
                epoch = held_epoch,
                now_mono,
                current_deadline,
                "Active local_lease_deadline expired; stepping down"
            );
            let higher = self.find_higher_epoch(held_epoch).await.ok().flatten();
            self.complete_step_down(higher).await;
            return Ok(DcsNodePhase::Passive);
        }

        // 3. Check whether a higher epoch already exists in OSS before renewing.
        if let Some(higher) = self.find_higher_epoch(held_epoch).await? {
            warn!(
                node_id = %self.config.node_id,
                epoch = held_epoch,
                higher_epoch = higher,
                "observed higher OSS epoch; stepping down immediately"
            );
            self.complete_step_down(Some(higher)).await;
            return Ok(DcsNodePhase::Passive);
        }

        // 4. Renew epoch-{held_epoch} capturing grant timestamps BEFORE the PUT.
        let renew_mono_ms = self.clock.now_mono_ms();
        let renew_unix_ms = self.clock.now_unix_ms();
        let lease_obj = DcsLeaderLeaseObject {
            epoch: held_epoch,
            node_id: self.config.node_id.clone(),
            advertise_url: self.config.advertise_url.clone(),
            lease_until_unix_ms: renew_unix_ms.saturating_add(self.config.timing.lease_ttl_ms),
            updated_unix_ms: renew_unix_ms,
        };
        let payload =
            serde_json::to_vec(&lease_obj).map_err(|e| DcsError::Storage(e.to_string()))?;
        let epoch_key = format_epoch_object_key(&self.config.leader_prefix, held_epoch);
        if let Err(err) = self
            .object_store
            .put_opts(
                &ObjectPath::from(epoch_key.as_str()),
                Bytes::from(payload).into(),
                PutOptions::from(PutMode::Overwrite),
            )
            .await
        {
            warn!(
                node_id = %self.config.node_id,
                epoch = held_epoch,
                error = %err,
                "OSS lease renewal failed; stepping down"
            );
            self.complete_step_down(None).await;
            return Err(DcsError::Storage(err.to_string()));
        }

        // 5. Re-verify no higher epoch appeared during the renewal PUT and that the
        // new deadline is still in the future.
        if let Some(higher) = self.find_higher_epoch(held_epoch).await? {
            self.complete_step_down(Some(higher)).await;
            return Ok(DcsNodePhase::Passive);
        }
        let new_deadline = compute_local_lease_deadline_ms(renew_mono_ms, self.config.timing);
        if self.clock.now_mono_ms() >= new_deadline {
            self.complete_step_down(None).await;
            return Ok(DcsNodePhase::Passive);
        }

        let effects = self
            .apply_fsm_event(DcsTakeoverEvent::LeaseRenewed {
                epoch: held_epoch,
                new_local_lease_deadline_ms: new_deadline,
            })
            .await;
        if effects
            .iter()
            .any(|e| matches!(e, DcsTakeoverEffect::PublishLocalLeaseDeadline { .. }))
        {
            self.engine.advance_local_lease_deadline(new_deadline);
        }
        Ok(DcsNodePhase::Active)
    }

    async fn complete_step_down(&self, observed_higher_epoch: Option<u64>) {
        self.engine.signal_step_down();
        self.apply_fsm_event(DcsTakeoverEvent::TriggerStepDown {
            observed_higher_epoch,
        })
        .await;

        if let Some(db) = self.engine.take_active_db() {
            let _ = db.close().await;
        }

        let needs_closed = self.fsm.lock().await.phase == DcsNodePhase::SteppingDown;
        if needs_closed {
            self.apply_fsm_event(DcsTakeoverEvent::SlateDbClosed).await;
        }
        self.engine.set_phase_non_serving(DcsNodePhase::Passive);
        if let Ok(Some(latest)) = self.read_latest_leader_lease().await {
            self.engine.set_known_leader_url(Some(latest.advertise_url));
        }
    }

    async fn apply_fsm_event(&self, event: DcsTakeoverEvent) -> Vec<DcsTakeoverEffect> {
        let mut guard = self.fsm.lock().await;
        match DcsTakeoverFsm::transition(&guard, &event) {
            Ok(outcome) => {
                *guard = outcome.state;
                outcome.effects
            }
            Err(_) => Vec::new(),
        }
    }

    async fn open_and_warm_slatedb(&self) -> Result<Arc<Db>, DcsError> {
        let settings = Settings {
            flush_interval: Some(Duration::from_millis(self.config.flush_interval_ms)),
            ..Settings::default()
        };

        let cache = Arc::new(MokaCache::new_with_opts(MokaCacheOptions {
            max_capacity: self.config.block_cache_bytes,
            time_to_live: None,
            time_to_idle: None,
        }));

        let db = Db::builder(
            self.config.slatedb_prefix.as_str(),
            Arc::clone(&self.object_store),
        )
        .with_settings(settings)
        .with_db_cache(cache, 0)
        .build()
        .await
        .map_err(|e| DcsError::Storage(format!("SlateDB open failed: {e}")))?;

        // Warm SlateDB's Moka block cache across the tiny DCS keyspace before serving.
        let scan_opts = ScanOptions {
            durability_filter: DurabilityLevel::Remote,
            cache_blocks: true,
            ..ScanOptions::default()
        };
        let mut iter = db
            .scan_with_options(.., &scan_opts)
            .await
            .map_err(|e| DcsError::Storage(format!("SlateDB cache warm scan failed: {e}")))?;
        while iter
            .next()
            .await
            .map_err(|e| DcsError::Storage(format!("SlateDB cache warm iter failed: {e}")))?
            .is_some()
        {}

        Ok(Arc::new(db))
    }

    async fn read_latest_leader_lease(&self) -> Result<Option<DcsLeaderLeaseObject>, DcsError> {
        let prefix = ObjectPath::from(self.config.leader_prefix.trim_matches('/'));
        let metas: Vec<_> = self
            .object_store
            .list(Some(&prefix))
            .try_collect()
            .await
            .map_err(|e| DcsError::Storage(e.to_string()))?;

        let latest_path = metas
            .into_iter()
            .filter_map(|meta| {
                let epoch = parse_epoch_object_key(meta.location.as_ref())?;
                Some((epoch, meta.location))
            })
            .max_by_key(|(epoch, _)| *epoch);

        let Some((_, location)) = latest_path else {
            return Ok(None);
        };

        let bytes = match self.object_store.get(&location).await {
            Ok(res) => res
                .bytes()
                .await
                .map_err(|e| DcsError::Storage(e.to_string()))?,
            Err(ObjectStoreError::NotFound { .. }) => return Ok(None),
            Err(err) => return Err(DcsError::Storage(err.to_string())),
        };
        let lease: DcsLeaderLeaseObject =
            serde_json::from_slice(&bytes).map_err(|e| DcsError::Storage(e.to_string()))?;
        Ok(Some(lease))
    }

    async fn find_higher_epoch(&self, current_epoch: u64) -> Result<Option<u64>, DcsError> {
        let prefix = ObjectPath::from(self.config.leader_prefix.trim_matches('/'));
        let current_key = ObjectPath::from(
            format_epoch_object_key(&self.config.leader_prefix, current_epoch).as_str(),
        );
        let metas: Vec<_> = self
            .object_store
            .list_with_offset(Some(&prefix), &current_key)
            .try_collect()
            .await
            .map_err(|e| DcsError::Storage(e.to_string()))?;

        Ok(metas
            .into_iter()
            .filter_map(|meta| parse_epoch_object_key(meta.location.as_ref()))
            .filter(|&epoch| epoch > current_epoch)
            .max())
    }

    async fn prune_old_epochs(&self, current_epoch: u64) {
        if current_epoch <= RETAINED_EPOCH_OBJECTS {
            return;
        }
        let cutoff = current_epoch - RETAINED_EPOCH_OBJECTS;
        let prefix = ObjectPath::from(self.config.leader_prefix.trim_matches('/'));
        let Ok(metas) = self
            .object_store
            .list(Some(&prefix))
            .try_collect::<Vec<_>>()
            .await
        else {
            return;
        };
        for meta in metas {
            if let Some(epoch) = parse_epoch_object_key(meta.location.as_ref())
                && epoch < cutoff
            {
                let _ = self.object_store.delete(&meta.location).await;
            }
        }
    }
}
