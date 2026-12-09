//! Authoritative in-Raft per-volume fencing state machine (`RaftStateMachine<WalTypeConfig>`)
//! delegating every decision to [`mabox_core::fsm::persistence::QuorumWalShardFsm`].
//!
//! Stores ONLY:
//! - The tiny authoritative map `vol_id -> (current_epoch, last_vol_lsn)` (~24 B/vol),
//! - Shard-sequential OSS archival/purge watermarks, and
//! - An unarchived committed tail ring (evicted as soon as `purge_log` advances)
//!   for sub-millisecond failover tail replay.

use std::collections::BTreeMap;
use std::io::{self, Cursor};
use std::sync::{Arc, RwLock};

use futures_util::{Stream, StreamExt};
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::persistence::{
    QuorumWalFsmError, QuorumWalShardEffect, QuorumWalShardEvent, QuorumWalShardFsm,
    QuorumWalShardState, VolumeEpochState,
};
use mabox_core::invariant;
use openraft::entry::RaftEntry;
use openraft::impls::EntryPayload;
use openraft::storage::{EntryResponder, RaftSnapshotBuilder, RaftStateMachine, SnapshotMeta};
use openraft::type_config::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf};
use serde::{Deserialize, Serialize};

use crate::raft_types::{CommittedWalEntry, WalCommand, WalResponse, WalTypeConfig};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedSnapshot {
    last_applied: Option<LogIdOf<WalTypeConfig>>,
    last_membership: StoredMembershipOf<WalTypeConfig>,
    fsm: QuorumWalShardState,
    /// Unarchived tail entries included in snapshots so a wiped/rebuilt 3rd node
    /// recovers both fencing metadata and any unarchived WAL tail seamlessly.
    unarchived_tail: Vec<CommittedWalEntry>,
}

#[derive(Default)]
struct StateMachineInner {
    last_applied: Option<LogIdOf<WalTypeConfig>>,
    last_membership: StoredMembershipOf<WalTypeConfig>,
    fsm: QuorumWalShardState,
    /// Unarchived applied WAL batches keyed by Raft log index.
    unarchived_tail: BTreeMap<u64, CommittedWalEntry>,
    snapshot_seq: u64,
    last_snapshot: Option<(SnapshotMetaOf<WalTypeConfig>, Vec<u8>)>,
}

/// Shared handle to a shard's in-Raft [`WalStateMachine`] (cheaply cloneable for
/// `openraft`, RPC query handlers, and the shard-sequential OSS archiver).
#[derive(Clone, Default)]
pub struct WalStateMachine {
    shard_id: u16,
    inner: Arc<RwLock<StateMachineInner>>,
}

impl WalStateMachine {
    /// Creates a new state machine for fixed shard `shard_id`.
    #[must_use]
    pub fn new(shard_id: u16) -> Self {
        Self {
            shard_id,
            inner: Arc::new(RwLock::new(StateMachineInner::default())),
        }
    }

    /// Fixed shard index owned by this state machine.
    #[must_use]
    pub const fn shard_id(&self) -> u16 {
        self.shard_id
    }

    /// Returns a snapshot of the pure [`QuorumWalShardState`].
    #[must_use]
    pub fn shard_fsm_state(&self) -> QuorumWalShardState {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.fsm.clone()
    }

    /// Returns the authoritative `(current_epoch, last_vol_lsn)` for `vol_id`.
    #[must_use]
    pub fn volume_state(&self, vol_id: &str) -> VolumeEpochState {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.fsm.volume_state(vol_id)
    }

    /// Computes the next monotonic takeover fence epoch (`current_epoch + 1`).
    #[must_use]
    pub fn next_fence_epoch(&self, vol_id: &str) -> u64 {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.fsm.next_fence_epoch(vol_id)
    }

    /// Returns committed unarchived entries in Raft-index range `[start_idx..=end_idx]`
    /// for shard-sequential OSS archival.
    #[must_use]
    pub fn unarchived_entries_in_range(
        &self,
        start_idx: u64,
        end_idx: u64,
    ) -> Vec<CommittedWalEntry> {
        if start_idx > end_idx {
            return Vec::new();
        }
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .unarchived_tail
            .range(start_idx..=end_idx)
            .map(|(_, entry)| entry.clone())
            .collect()
    }

    /// Returns all committed unarchived WAL batches for `vol_id` with `vol_lsn > after_lsn`
    /// in strict ascending `vol_lsn` order.
    #[must_use]
    pub fn unarchived_volume_tail(&self, vol_id: &str, after_lsn: u64) -> Vec<CommittedWalEntry> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out: Vec<CommittedWalEntry> = guard
            .unarchived_tail
            .values()
            .filter(|e| e.vol_id == vol_id && e.vol_lsn > after_lsn)
            .cloned()
            .collect();
        out.sort_by_key(|e| e.vol_lsn);
        out
    }

    /// Advances the pure FSM's `archived_segment_end` watermark after a contiguous
    /// shard segment blob has been uploaded to OSS/R2.
    ///
    /// # Errors
    ///
    /// Returns [`QuorumWalFsmError`] if `end_raft_index > committed_raft_index`.
    pub fn record_segment_uploaded(&self, end_raft_index: u64) -> Result<(), QuorumWalFsmError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let outcome = QuorumWalShardFsm::step(
            &guard.fsm,
            &QuorumWalShardEvent::RecordSegmentUploaded { end_raft_index },
        )?;
        invariant!(QuorumWalShardFsm::check_invariants(&outcome.state).is_ok());
        guard.fsm = outcome.state;
        Ok(())
    }

    /// Advances the pure FSM's `manifest_committed_end` watermark after the OSS/R2
    /// shard manifest referencing the uploaded segment commits durably.
    ///
    /// # Errors
    ///
    /// Returns [`QuorumWalFsmError`] if `end_raft_index > archived_segment_end`.
    pub fn record_manifest_committed(&self, end_raft_index: u64) -> Result<(), QuorumWalFsmError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let outcome = QuorumWalShardFsm::step(
            &guard.fsm,
            &QuorumWalShardEvent::RecordManifestCommitted { end_raft_index },
        )?;
        invariant!(QuorumWalShardFsm::check_invariants(&outcome.state).is_ok());
        guard.fsm = outcome.state;
        Ok(())
    }

    /// Validates and records `openraft::purge_log(target_raft_index)` through the
    /// pure FSM (rejecting any attempt to purge past `manifest_committed_end`),
    /// returning `true` if `purge_log` is newly authorized to advance.
    ///
    /// # Errors
    ///
    /// Returns [`QuorumWalFsmError::UnsafePurgeBeyondManifest`] if
    /// `target_raft_index > manifest_committed_end`.
    pub fn authorize_purge_log(&self, target_raft_index: u64) -> Result<bool, QuorumWalFsmError> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let outcome = QuorumWalShardFsm::step(
            &guard.fsm,
            &QuorumWalShardEvent::AdvancePurgeLog { target_raft_index },
        )?;
        invariant!(QuorumWalShardFsm::check_invariants(&outcome.state).is_ok());
        let authorized = outcome
            .effects
            .iter()
            .any(|eff| matches!(eff, QuorumWalShardEffect::PurgeLogAuthorized { .. }));
        guard.fsm = outcome.state;
        if authorized {
            guard
                .unarchived_tail
                .retain(|&raft_idx, _| raft_idx > target_raft_index);
        }
        Ok(authorized)
    }
}

/// Snapshot builder for [`WalStateMachine`].
pub struct WalSnapshotBuilder {
    inner: Arc<RwLock<StateMachineInner>>,
}

#[allow(clippy::unused_async_trait_impl)]
impl RaftSnapshotBuilder<WalTypeConfig> for WalSnapshotBuilder {
    type SnapshotData = Cursor<Vec<u8>>;

    async fn build_snapshot(
        &mut self,
    ) -> Result<SnapshotOf<WalTypeConfig, Cursor<Vec<u8>>>, io::Error> {
        let (meta, bytes) = {
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.snapshot_seq = guard.snapshot_seq.saturating_add(1);
            let snap = PersistedSnapshot {
                last_applied: guard.last_applied,
                last_membership: guard.last_membership.clone(),
                fsm: guard.fsm.clone(),
                unarchived_tail: guard.unarchived_tail.values().cloned().collect(),
            };
            let bytes = serde_json::to_vec(&snap)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            let meta = SnapshotMeta {
                last_log_id: guard.last_applied,
                last_membership: guard.last_membership.clone(),
            };
            guard.last_snapshot = Some((meta.clone(), bytes.clone()));
            (meta, bytes)
        };
        Ok(SnapshotOf::<WalTypeConfig, Cursor<Vec<u8>>> {
            meta,
            snapshot: Cursor::new(bytes),
        })
    }
}

#[allow(clippy::unused_async_trait_impl)]
impl RaftStateMachine<WalTypeConfig> for WalStateMachine {
    type SnapshotData = Cursor<Vec<u8>>;
    type SnapshotBuilder = WalSnapshotBuilder;

    async fn applied_state(
        &mut self,
    ) -> Result<
        (
            Option<LogIdOf<WalTypeConfig>>,
            StoredMembershipOf<WalTypeConfig>,
        ),
        io::Error,
    > {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok((guard.last_applied, guard.last_membership.clone()))
    }

    #[allow(clippy::too_many_lines)]
    async fn apply<Strm>(&mut self, mut entries: Strm) -> Result<(), io::Error>
    where
        Strm: Stream<Item = Result<EntryResponder<WalTypeConfig>, io::Error>> + Unpin + Send,
    {
        while let Some(item) = entries.next().await {
            let (entry, responder) = item?;
            let log_id = entry.log_id();
            let raft_index = log_id.index;

            let response = {
                let mut guard = self
                    .inner
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.last_applied = Some(log_id);
                if raft_index > guard.fsm.committed_raft_index {
                    guard.fsm.committed_raft_index = raft_index;
                }

                match entry.payload {
                    EntryPayload::Blank => WalResponse::Appended {
                        vol_id: String::new(),
                        outcome: mabox_core::fsm::persistence::WalAppendOutcome::AlreadyApplied {
                            epoch: 1,
                            vol_lsn: 0,
                        },
                        raft_index,
                    },
                    EntryPayload::Membership(mem) => {
                        guard.last_membership =
                            StoredMembershipOf::<WalTypeConfig>::new(Some(log_id), mem);
                        WalResponse::Appended {
                            vol_id: String::new(),
                            outcome:
                                mabox_core::fsm::persistence::WalAppendOutcome::AlreadyApplied {
                                    epoch: 1,
                                    vol_lsn: 0,
                                },
                            raft_index,
                        }
                    }
                    EntryPayload::Normal(cmd) => match cmd {
                        WalCommand::FenceVolume { vol_id, new_epoch } => {
                            let event = QuorumWalShardEvent::FenceVolume {
                                vol_id: vol_id.clone(),
                                new_epoch,
                                raft_index,
                            };
                            match QuorumWalShardFsm::step(&guard.fsm, &event) {
                                Ok(outcome) => {
                                    invariant!(
                                        QuorumWalShardFsm::check_invariants(&outcome.state).is_ok()
                                    );
                                    let last_vol_lsn =
                                        outcome.state.volume_state(&vol_id).last_vol_lsn;
                                    guard.fsm = outcome.state;
                                    WalResponse::Fenced {
                                        vol_id,
                                        new_epoch,
                                        last_vol_lsn,
                                        raft_index,
                                    }
                                }
                                Err(err) => WalResponse::Rejected(err),
                            }
                        }
                        WalCommand::AppendBatch {
                            vol_id,
                            epoch,
                            vol_lsn,
                            payload,
                        } => {
                            // Verify end-to-end payload CRC32C before mutating state.
                            if payload.verify_crc().is_err() {
                                WalResponse::Rejected(QuorumWalFsmError::EmptyVolumeId)
                            } else {
                                let event = QuorumWalShardEvent::AppendBatch {
                                    vol_id: vol_id.clone(),
                                    epoch,
                                    vol_lsn,
                                    raft_index,
                                };
                                match QuorumWalShardFsm::step(&guard.fsm, &event) {
                                    Ok(step_out) => {
                                        invariant!(
                                            QuorumWalShardFsm::check_invariants(&step_out.state)
                                                .is_ok()
                                        );
                                        let settled = step_out.effects.into_iter().find_map(
                                            |eff| match eff {
                                                QuorumWalShardEffect::AppendSettled {
                                                    outcome,
                                                    ..
                                                } => Some(outcome),
                                                _ => None,
                                            },
                                        );
                                        let outcome = settled.unwrap_or(
                                            mabox_core::fsm::persistence::WalAppendOutcome::Applied {
                                                epoch,
                                                vol_lsn,
                                            },
                                        );
                                        guard.fsm = step_out.state;
                                        if matches!(
                                            outcome,
                                            mabox_core::fsm::persistence::WalAppendOutcome::Applied { .. }
                                        ) {
                                            guard.unarchived_tail.insert(
                                                raft_index,
                                                CommittedWalEntry {
                                                    raft_index,
                                                    vol_id: vol_id.clone(),
                                                    epoch,
                                                    vol_lsn,
                                                    payload,
                                                },
                                            );
                                        }
                                        WalResponse::Appended {
                                            vol_id,
                                            outcome,
                                            raft_index,
                                        }
                                    }
                                    Err(err) => WalResponse::Rejected(err),
                                }
                            }
                        }
                    },
                }
            };

            if let Some(resp) = responder {
                resp.send(response);
            }
        }
        Ok(())
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        WalSnapshotBuilder {
            inner: Arc::clone(&self.inner),
        }
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMetaOf<WalTypeConfig>,
        snapshot: Self::SnapshotData,
    ) -> Result<(), io::Error> {
        let bytes = snapshot.into_inner();
        let persisted: PersistedSnapshot = serde_json::from_slice(&bytes)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        if let Err(msg) = QuorumWalShardFsm::check_invariants(&persisted.fsm) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("corrupt snapshot FSM state rejected: {msg}"),
            ));
        }

        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.last_applied = persisted.last_applied.or(meta.last_log_id);
        guard.last_membership = persisted.last_membership;
        guard.fsm = persisted.fsm;
        guard.unarchived_tail.clear();
        for entry in persisted.unarchived_tail {
            guard.unarchived_tail.insert(entry.raft_index, entry);
        }
        guard.last_snapshot = Some((meta.clone(), bytes));
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<SnapshotOf<WalTypeConfig, Self::SnapshotData>>, io::Error> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard
            .last_snapshot
            .as_ref()
            .map(
                |(meta, bytes)| SnapshotOf::<WalTypeConfig, Cursor<Vec<u8>>> {
                    meta: meta.clone(),
                    snapshot: Cursor::new(bytes.clone()),
                },
            ))
    }
}
