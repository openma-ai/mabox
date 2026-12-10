//! Pure Sans-I/O Fixed-Shard `openraft` 2-of-3 `NVMe` Quorum WAL FSM
//! (`crates/mabox-wal`, `crates/mabox-ublk`, Issue #121, `INV-S19`, `INV-L6`).
//!
//! Single source of truth for:
//! 1. **In-Raft Per-Volume Fencing (`QuorumWalShardFsm`)**: maintains the compact
//!    authoritative map `vol_id -> (current_epoch, last_vol_lsn)` inside each
//!    fixed `openraft` shard state machine, atomically rejecting stale-epoch
//!    writes (`ErrStaleEpoch`) and LSN gaps (`ErrLsnGap`) while treating exact
//!    duplicate retries (`vol_lsn <= last_vol_lsn`) idempotently.
//! 2. **Shard-Level Sequential Segment Archival & Safe `purge_log`**: guarantees
//!    `purged_raft_index <= manifest_committed_end <= archived_segment_end <= committed_raft_index`,
//!    so `openraft::purge_log` NEVER truncates unarchived shard entries (`RPO = 0`).
//! 3. **Fail-Closed Writer Lifecycle (`QuorumWalWriterFsm`)**: marks the local
//!    `mabox-ublk` writer `NeedsReconcile` *before* submitting any mutating Raft
//!    RPC so `Ambiguous`/`Cancel` outcomes force authoritative Raft state
//!    reconciliation, and latches `FencedOut` permanently on stale-epoch errors.
//! 4. **Deterministic Shard Routing**: cross-platform FNV-1a routing
//!    `route_volume_to_shard(vol_id, num_shards)` without `RandomState`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Default number of fixed `openraft` WAL shards across a 3-node `NVMe` cluster.
pub const DEFAULT_WAL_SHARDS: u16 = 32;

/// Default maximum WAL batch entries per shard archival segment before rolling.
pub const DEFAULT_ARCHIVE_SEGMENT_MAX_ENTRIES: u64 = 1024;

/// Deterministic cross-platform FNV-1a 64-bit shard routing for `vol_id`.
///
/// Guarantees every node in the cluster maps `vol_id` to the exact same
/// fixed `openraft` shard index `0..num_shards` without relying on
/// `RandomState` or external coordination.
#[must_use]
pub fn route_volume_to_shard(vol_id: &str, num_shards: u16) -> u16 {
    if num_shards <= 1 {
        return 0;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in vol_id.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let shard = hash % u64::from(num_shards);
    u16::try_from(shard).unwrap_or(0)
}

/// Per-volume durability mode for `mabox-ublk` block devices.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BlockDurabilityMode {
    /// Standard local `NVMe` overlay with local `fdatasync` only (`RPO > 0` on host loss).
    #[default]
    LocalNvme,
    /// Synchronous `REQ_OP_FLUSH / FUA` replicated to 2-of-3 `mabox-wal` `openraft`
    /// `NVMe` quorum before guest acknowledgment (`< 1 ms`, `RPO = 0`).
    QuorumWal,
}

/// Pareto placement mode for a 3-node `mabox-wal` cluster.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WalPlacementMode {
    /// 2-of-3 across racks/hosts in the same AZ: `$0` cross-AZ transfer fee,
    /// `< 0.5-1 ms` commit latency, `RPO = 0` against host/rack/NVMe failure +
    /// async archival to cross-AZ OSS/R2.
    #[default]
    SameAzSpread,
    /// 2-of-3 across 3 availability zones: `RPO = 0` against full-AZ outage.
    CrossAzQuorum,
}

/// Compact authoritative per-volume fencing entry stored inside each `openraft`
/// shard state machine (`~24 bytes/volume`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct VolumeEpochState {
    /// Strictly monotonic volume ownership epoch (starts at `1`).
    pub current_epoch: u64,
    /// Last contiguous volume LSN durably applied in Raft (`0` before first flush).
    pub last_vol_lsn: u64,
}

impl Default for VolumeEpochState {
    fn default() -> Self {
        Self {
            current_epoch: 1,
            last_vol_lsn: 0,
        }
    }
}

/// Outcome of applying a WAL `AppendBatch` entry inside `openraft::apply()`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum WalAppendOutcome {
    /// Entry was strictly contiguous (`epoch == current_epoch && vol_lsn == last_vol_lsn + 1`)
    /// and advanced `last_vol_lsn`.
    Applied { epoch: u64, vol_lsn: u64 },
    /// Exact duplicate retry (`epoch == current_epoch && vol_lsn <= last_vol_lsn`);
    /// idempotently acknowledged without mutating state.
    AlreadyApplied { epoch: u64, vol_lsn: u64 },
}

/// Declarative effects emitted by [`QuorumWalShardFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum QuorumWalShardEffect {
    /// Confirms an in-Raft append outcome for `(vol_id, epoch, vol_lsn)`.
    AppendSettled {
        vol_id: String,
        outcome: WalAppendOutcome,
    },
    /// Confirms that `vol_id` was fenced to `new_epoch` at `last_vol_lsn`.
    VolumeFenced {
        vol_id: String,
        new_epoch: u64,
        last_vol_lsn: u64,
    },
    /// Authorizes `openraft::purge_log` up to `target_raft_index`.
    PurgeLogAuthorized { target_raft_index: u64 },
}

/// Pure errors returned by [`QuorumWalShardFsm`] and [`QuorumWalWriterFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum QuorumWalFsmError {
    /// Volume identifier was empty.
    EmptyVolumeId,
    /// Provided `epoch` does not match the authoritative `current_epoch` in Raft.
    StaleEpoch {
        current_epoch: u64,
        provided_epoch: u64,
    },
    /// `FenceVolume` requested an epoch that does not strictly advance `current_epoch`.
    NonMonotonicFenceEpoch {
        current_epoch: u64,
        requested_epoch: u64,
    },
    /// `AppendBatch` skipped one or more volume LSNs (`provided_lsn > last_vol_lsn + 1`)
    /// or passed `vol_lsn == 0`.
    LsnGap {
        expected_lsn: u64,
        provided_lsn: u64,
    },
    /// Attempted to apply a Raft index that regresses `committed_raft_index`.
    NonMonotonicRaftIndex {
        committed_raft_index: u64,
        provided_raft_index: u64,
    },
    /// Attempted to record an archived segment beyond `committed_raft_index`.
    SegmentBeyondCommitted {
        committed_raft_index: u64,
        requested_end_index: u64,
    },
    /// Attempted to commit a shard manifest beyond `archived_segment_end`.
    ManifestBeyondUploadedSegment {
        archived_segment_end: u64,
        requested_end_index: u64,
    },
    /// Attempted to call `openraft::purge_log` past `manifest_committed_end` (would violate `RPO = 0`).
    UnsafePurgeBeyondManifest {
        manifest_committed_end: u64,
        requested_purge_index: u64,
    },
    /// Local writer attempted a flush while not in [`WalWriterPhase::Active`].
    WriterNotActive { phase: WalWriterPhase },
    /// Local writer attempted to settle or reconcile when not in [`WalWriterPhase::NeedsReconcile`].
    WriterNotReconciling { phase: WalWriterPhase },
}

impl fmt::Display for QuorumWalFsmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyVolumeId => f.write_str("volume_id must not be empty"),
            Self::StaleEpoch {
                current_epoch,
                provided_epoch,
            } => write!(
                f,
                "stale volume epoch: authoritative={current_epoch}, provided={provided_epoch}"
            ),
            Self::NonMonotonicFenceEpoch {
                current_epoch,
                requested_epoch,
            } => write!(
                f,
                "fence epoch must strictly increase: current={current_epoch}, requested={requested_epoch}"
            ),
            Self::LsnGap {
                expected_lsn,
                provided_lsn,
            } => write!(
                f,
                "volume LSN gap rejected: expected={expected_lsn}, provided={provided_lsn}"
            ),
            Self::NonMonotonicRaftIndex {
                committed_raft_index,
                provided_raft_index,
            } => write!(
                f,
                "non-monotonic raft index: committed={committed_raft_index}, provided={provided_raft_index}"
            ),
            Self::SegmentBeyondCommitted {
                committed_raft_index,
                requested_end_index,
            } => write!(
                f,
                "segment archival end {requested_end_index} exceeds committed raft index {committed_raft_index}"
            ),
            Self::ManifestBeyondUploadedSegment {
                archived_segment_end,
                requested_end_index,
            } => write!(
                f,
                "manifest commit end {requested_end_index} exceeds uploaded segment end {archived_segment_end}"
            ),
            Self::UnsafePurgeBeyondManifest {
                manifest_committed_end,
                requested_purge_index,
            } => write!(
                f,
                "unsafe purge_log({requested_purge_index}) exceeds committed OSS manifest index {manifest_committed_end}"
            ),
            Self::WriterNotActive { phase } => {
                write!(f, "quorum WAL writer is not Active (current={phase:?})")
            }
            Self::WriterNotReconciling { phase } => {
                write!(
                    f,
                    "quorum WAL writer is not NeedsReconcile (current={phase:?})"
                )
            }
        }
    }
}

impl std::error::Error for QuorumWalFsmError {}

/// Canonical state snapshot of one fixed `openraft` WAL shard.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct QuorumWalShardState {
    /// Authoritative in-Raft map: `vol_id -> (current_epoch, last_vol_lsn)`.
    pub volumes: BTreeMap<String, VolumeEpochState>,
    /// Highest Raft log index applied to this shard state machine.
    pub committed_raft_index: u64,
    /// Highest contiguous Raft log index whose shard segment blob was uploaded to OSS/R2.
    pub archived_segment_end: u64,
    /// Highest contiguous Raft log index durably referenced by a committed OSS/R2 shard manifest.
    pub manifest_committed_end: u64,
    /// Highest Raft log index passed to `openraft::purge_log`.
    pub purged_raft_index: u64,
}

impl QuorumWalShardState {
    /// Returns the authoritative `(current_epoch, last_vol_lsn)` for `vol_id`,
    /// defaulting to `(1, 0)` if never seen before.
    #[must_use]
    pub fn volume_state(&self, vol_id: &str) -> VolumeEpochState {
        self.volumes.get(vol_id).copied().unwrap_or_default()
    }

    /// Computes the next monotonic fence epoch for takeover of `vol_id`.
    #[must_use]
    pub fn next_fence_epoch(&self, vol_id: &str) -> u64 {
        self.volume_state(vol_id).current_epoch.saturating_add(1)
    }

    /// Returns the unarchived committed Raft range `(start_index, end_index)` if any
    /// entries await shard-sequential OSS segment archival.
    #[must_use]
    pub const fn pending_archive_range(&self) -> Option<(u64, u64)> {
        if self.committed_raft_index > self.archived_segment_end {
            Some((
                self.archived_segment_end.saturating_add(1),
                self.committed_raft_index,
            ))
        } else {
            None
        }
    }

    /// Returns the maximum Raft index currently safe to pass to `openraft::purge_log`.
    #[must_use]
    pub const fn safe_purge_watermark(&self) -> Option<u64> {
        if self.manifest_committed_end > self.purged_raft_index {
            Some(self.manifest_committed_end)
        } else {
            None
        }
    }
}

/// Inputs accepted by [`QuorumWalShardFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum QuorumWalShardEvent {
    /// Applies a replicated `FenceVolume(vol_id, new_epoch)` Raft log entry.
    FenceVolume {
        vol_id: String,
        new_epoch: u64,
        raft_index: u64,
    },
    /// Applies a replicated `Append(vol_id, epoch, vol_lsn, delta)` Raft log entry.
    AppendBatch {
        vol_id: String,
        epoch: u64,
        vol_lsn: u64,
        raft_index: u64,
    },
    /// Advances `archived_segment_end` after an immutable contiguous shard segment
    /// blob finishes uploading to OSS/R2.
    RecordSegmentUploaded { end_raft_index: u64 },
    /// Advances `manifest_committed_end` after the shard manifest referencing the
    /// uploaded segment commits durably to OSS/R2.
    RecordManifestCommitted { end_raft_index: u64 },
    /// Requests advancing `openraft::purge_log(target_raft_index)`.
    AdvancePurgeLog { target_raft_index: u64 },
}

/// Pure Sans-I/O state machine governing one fixed `openraft` WAL shard.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuorumWalShardFsm;

impl PureStateMachine for QuorumWalShardFsm {
    type State = QuorumWalShardState;
    type Event = QuorumWalShardEvent;
    type Effect = QuorumWalShardEffect;
    type Error = QuorumWalFsmError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match event {
            QuorumWalShardEvent::FenceVolume {
                vol_id,
                new_epoch,
                raft_index,
            } => {
                if vol_id.trim().is_empty() {
                    return Err(QuorumWalFsmError::EmptyVolumeId);
                }
                if *raft_index < state.committed_raft_index {
                    return Err(QuorumWalFsmError::NonMonotonicRaftIndex {
                        committed_raft_index: state.committed_raft_index,
                        provided_raft_index: *raft_index,
                    });
                }
                let current = state.volume_state(vol_id);
                if *new_epoch <= current.current_epoch {
                    return Err(QuorumWalFsmError::NonMonotonicFenceEpoch {
                        current_epoch: current.current_epoch,
                        requested_epoch: *new_epoch,
                    });
                }
                let updated = VolumeEpochState {
                    current_epoch: *new_epoch,
                    last_vol_lsn: current.last_vol_lsn,
                };
                next.volumes.insert(vol_id.clone(), updated);
                next.committed_raft_index = *raft_index;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![QuorumWalShardEffect::VolumeFenced {
                        vol_id: vol_id.clone(),
                        new_epoch: *new_epoch,
                        last_vol_lsn: current.last_vol_lsn,
                    }],
                })
            }
            QuorumWalShardEvent::AppendBatch {
                vol_id,
                epoch,
                vol_lsn,
                raft_index,
            } => {
                if vol_id.trim().is_empty() {
                    return Err(QuorumWalFsmError::EmptyVolumeId);
                }
                if *raft_index < state.committed_raft_index {
                    return Err(QuorumWalFsmError::NonMonotonicRaftIndex {
                        committed_raft_index: state.committed_raft_index,
                        provided_raft_index: *raft_index,
                    });
                }
                let current = state.volume_state(vol_id);
                if *epoch != current.current_epoch {
                    return Err(QuorumWalFsmError::StaleEpoch {
                        current_epoch: current.current_epoch,
                        provided_epoch: *epoch,
                    });
                }
                if *vol_lsn == 0 || *vol_lsn > current.last_vol_lsn.saturating_add(1) {
                    return Err(QuorumWalFsmError::LsnGap {
                        expected_lsn: current.last_vol_lsn.saturating_add(1),
                        provided_lsn: *vol_lsn,
                    });
                }
                next.committed_raft_index = *raft_index;
                if *vol_lsn <= current.last_vol_lsn {
                    // Exact duplicate retry after Ambiguous/Cancel: idempotent no-op.
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![QuorumWalShardEffect::AppendSettled {
                            vol_id: vol_id.clone(),
                            outcome: WalAppendOutcome::AlreadyApplied {
                                epoch: current.current_epoch,
                                vol_lsn: current.last_vol_lsn,
                            },
                        }],
                    });
                }
                let updated = VolumeEpochState {
                    current_epoch: current.current_epoch,
                    last_vol_lsn: *vol_lsn,
                };
                next.volumes.insert(vol_id.clone(), updated);
                Ok(StepOutcome {
                    state: next,
                    effects: vec![QuorumWalShardEffect::AppendSettled {
                        vol_id: vol_id.clone(),
                        outcome: WalAppendOutcome::Applied {
                            epoch: updated.current_epoch,
                            vol_lsn: updated.last_vol_lsn,
                        },
                    }],
                })
            }
            QuorumWalShardEvent::RecordSegmentUploaded { end_raft_index } => {
                if *end_raft_index > state.committed_raft_index {
                    return Err(QuorumWalFsmError::SegmentBeyondCommitted {
                        committed_raft_index: state.committed_raft_index,
                        requested_end_index: *end_raft_index,
                    });
                }
                if *end_raft_index > next.archived_segment_end {
                    next.archived_segment_end = *end_raft_index;
                }
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            QuorumWalShardEvent::RecordManifestCommitted { end_raft_index } => {
                if *end_raft_index > state.archived_segment_end {
                    return Err(QuorumWalFsmError::ManifestBeyondUploadedSegment {
                        archived_segment_end: state.archived_segment_end,
                        requested_end_index: *end_raft_index,
                    });
                }
                if *end_raft_index > next.manifest_committed_end {
                    next.manifest_committed_end = *end_raft_index;
                }
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            QuorumWalShardEvent::AdvancePurgeLog { target_raft_index } => {
                if *target_raft_index > state.manifest_committed_end {
                    return Err(QuorumWalFsmError::UnsafePurgeBeyondManifest {
                        manifest_committed_end: state.manifest_committed_end,
                        requested_purge_index: *target_raft_index,
                    });
                }
                if *target_raft_index > next.purged_raft_index {
                    next.purged_raft_index = *target_raft_index;
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![QuorumWalShardEffect::PurgeLogAuthorized {
                            target_raft_index: *target_raft_index,
                        }],
                    });
                }
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.purged_raft_index > state.manifest_committed_end {
            return Err("INV-S19: purged_raft_index exceeds manifest_committed_end");
        }
        if state.manifest_committed_end > state.archived_segment_end {
            return Err("INV-S19: manifest_committed_end exceeds archived_segment_end");
        }
        if state.archived_segment_end > state.committed_raft_index {
            return Err("INV-S19: archived_segment_end exceeds committed_raft_index");
        }
        for (vol_id, st) in &state.volumes {
            if vol_id.trim().is_empty() {
                return Err("INV-S19: empty volume_id in shard map");
            }
            if st.current_epoch == 0 {
                return Err("INV-S19: volume has zero epoch");
            }
            if st.last_vol_lsn > state.committed_raft_index {
                return Err("INV-S19: volume last_vol_lsn exceeds committed_raft_index");
            }
        }
        Ok(())
    }
}

/// Lifecycle phase of a host-side `mabox-ublk` Quorum WAL writer.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum WalWriterPhase {
    /// Writer holds a valid epoch and may submit the next contiguous batch.
    #[default]
    Active,
    /// A mutating Raft RPC is in flight or terminated with `Ambiguous`/`Rejected`;
    /// writer MUST reconcile authoritative `(raft_epoch, raft_vol_lsn)` before
    /// issuing any new LSN.
    NeedsReconcile,
    /// Authoritative Raft epoch advanced beyond `writer_epoch`; writer is
    /// permanently fenced fail-closed and MUST reject further guest flushes.
    FencedOut,
}

/// Canonical state snapshot of a host-side `mabox-ublk` Quorum WAL writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct QuorumWalWriterState {
    /// Epoch owned by this writer instance.
    pub epoch: u64,
    /// Last volume LSN durably confirmed committed by 2-of-3 Raft quorum.
    pub durable_lsn: u64,
    /// Current writer phase (`Active | NeedsReconcile | FencedOut`).
    pub phase: WalWriterPhase,
    /// In-flight LSN when `phase == NeedsReconcile` (`None` once settled).
    pub in_flight_lsn: Option<u64>,
}

impl QuorumWalWriterState {
    /// Creates a new active writer starting at `(epoch, durable_lsn)`.
    #[must_use]
    pub const fn new(epoch: u64, durable_lsn: u64) -> Self {
        Self {
            epoch: if epoch == 0 { 1 } else { epoch },
            durable_lsn,
            phase: WalWriterPhase::Active,
            in_flight_lsn: None,
        }
    }
}

/// Inputs to [`QuorumWalWriterFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum QuorumWalWriterEvent {
    /// Begins a `REQ_OP_FLUSH` / `FUA` batch commit; marks `NeedsReconcile`
    /// *before* sending the mutating RPC.
    BeginFlush,
    /// The Raft append RPC returned `Ok(Applied | AlreadyApplied)` for `lsn`.
    AppendCommitted { lsn: u64 },
    /// The Raft append RPC returned `ErrStaleEpoch`.
    AppendFenced,
    /// The Raft append RPC failed transiently or timed out (`Ambiguous` / cancelled).
    AppendAmbiguousOrFailed,
    /// Authoritative read from Raft completed during reconciliation.
    ReconcileObserved { raft_epoch: u64, raft_vol_lsn: u64 },
}

/// Declarative effects emitted by [`QuorumWalWriterFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum QuorumWalWriterEffect {
    /// Submit `AppendBatch(epoch, next_lsn)` to the volume's `openraft` shard.
    SubmitAppend { epoch: u64, next_lsn: u64 },
    /// Acknowledge the guest `REQ_OP_FLUSH` / `FUA` at `durable_lsn`.
    AckGuestFlush { durable_lsn: u64 },
    /// Query authoritative `(current_epoch, last_vol_lsn)` from the shard leader.
    QueryAuthoritativeState,
    /// Fail-closed latch: reject guest flush with `-EIO`/`-EROFS`.
    RejectFencedGuestFlush,
}

/// Pure Sans-I/O client-side writer FSM used by `mabox-ublk` (`INV-S19`, `INV-L6`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuorumWalWriterFsm;

impl PureStateMachine for QuorumWalWriterFsm {
    type State = QuorumWalWriterState;
    type Event = QuorumWalWriterEvent;
    type Effect = QuorumWalWriterEffect;
    type Error = QuorumWalFsmError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        match *event {
            QuorumWalWriterEvent::BeginFlush => {
                if state.phase != WalWriterPhase::Active {
                    return Err(QuorumWalFsmError::WriterNotActive { phase: state.phase });
                }
                let next_lsn = state.durable_lsn.saturating_add(1);
                next.phase = WalWriterPhase::NeedsReconcile;
                next.in_flight_lsn = Some(next_lsn);
                Ok(StepOutcome {
                    state: next,
                    effects: vec![QuorumWalWriterEffect::SubmitAppend {
                        epoch: state.epoch,
                        next_lsn,
                    }],
                })
            }
            QuorumWalWriterEvent::AppendCommitted { lsn } => {
                if state.phase != WalWriterPhase::NeedsReconcile {
                    return Err(QuorumWalFsmError::WriterNotReconciling { phase: state.phase });
                }
                let expected = state
                    .in_flight_lsn
                    .unwrap_or(state.durable_lsn.saturating_add(1));
                if lsn != expected {
                    return Err(QuorumWalFsmError::LsnGap {
                        expected_lsn: expected,
                        provided_lsn: lsn,
                    });
                }
                next.durable_lsn = lsn;
                next.phase = WalWriterPhase::Active;
                next.in_flight_lsn = None;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![QuorumWalWriterEffect::AckGuestFlush { durable_lsn: lsn }],
                })
            }
            QuorumWalWriterEvent::AppendFenced => {
                if state.phase == WalWriterPhase::FencedOut {
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![QuorumWalWriterEffect::RejectFencedGuestFlush],
                    });
                }
                next.phase = WalWriterPhase::FencedOut;
                next.in_flight_lsn = None;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![QuorumWalWriterEffect::RejectFencedGuestFlush],
                })
            }
            QuorumWalWriterEvent::AppendAmbiguousOrFailed => {
                if state.phase != WalWriterPhase::NeedsReconcile {
                    return Err(QuorumWalFsmError::WriterNotReconciling { phase: state.phase });
                }
                // Keep `NeedsReconcile` so the next step MUST refresh authoritative Raft state.
                next.in_flight_lsn = None;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![QuorumWalWriterEffect::QueryAuthoritativeState],
                })
            }
            QuorumWalWriterEvent::ReconcileObserved {
                raft_epoch,
                raft_vol_lsn,
            } => {
                if state.phase != WalWriterPhase::NeedsReconcile {
                    return Err(QuorumWalFsmError::WriterNotReconciling { phase: state.phase });
                }
                next.in_flight_lsn = None;
                if raft_epoch != state.epoch {
                    next.phase = WalWriterPhase::FencedOut;
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![QuorumWalWriterEffect::RejectFencedGuestFlush],
                    });
                }
                if raft_vol_lsn > next.durable_lsn {
                    next.durable_lsn = raft_vol_lsn;
                }
                next.phase = WalWriterPhase::Active;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.epoch == 0 {
            return Err("INV-S19: writer epoch must be >= 1");
        }
        if state.phase != WalWriterPhase::NeedsReconcile && state.in_flight_lsn.is_some() {
            return Err("INV-S19: in_flight_lsn set while not NeedsReconcile");
        }
        if let Some(lsn) = state.in_flight_lsn
            && lsn != state.durable_lsn.saturating_add(1)
        {
            return Err("INV-S19: in_flight_lsn != durable_lsn + 1");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn route_volume_to_shard_is_deterministic_and_bounded() {
        let s1 = route_volume_to_shard("vol-alpha", 32);
        let s2 = route_volume_to_shard("vol-alpha", 32);
        assert_eq!(s1, s2);
        assert!(s1 < 32);
        assert_eq!(route_volume_to_shard("vol-alpha", 1), 0);
        assert_eq!(route_volume_to_shard("vol-alpha", 0), 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_quorum_wal_shard_fsm_invariants_and_anti_vacuity() {
        let report = bfs_verify::<QuorumWalShardFsm, _>(
            QuorumWalShardState::default(),
            |state| {
                let mut events = Vec::new();
                let next_idx = state.committed_raft_index.saturating_add(1);
                if next_idx <= 4 {
                    for vol in ["v1", "v2"] {
                        let st = state.volume_state(vol);
                        // Contiguous append at current epoch
                        events.push(QuorumWalShardEvent::AppendBatch {
                            vol_id: vol.to_owned(),
                            epoch: st.current_epoch,
                            vol_lsn: st.last_vol_lsn + 1,
                            raft_index: next_idx,
                        });
                        // Idempotent duplicate retry of last committed LSN
                        if st.last_vol_lsn >= 1 {
                            events.push(QuorumWalShardEvent::AppendBatch {
                                vol_id: vol.to_owned(),
                                epoch: st.current_epoch,
                                vol_lsn: st.last_vol_lsn,
                                raft_index: next_idx,
                            });
                        }
                        // Stale epoch attack (must be rejected)
                        if st.current_epoch > 1 {
                            events.push(QuorumWalShardEvent::AppendBatch {
                                vol_id: vol.to_owned(),
                                epoch: st.current_epoch - 1,
                                vol_lsn: st.last_vol_lsn + 1,
                                raft_index: next_idx,
                            });
                        }
                        // LSN gap attack (must be rejected)
                        events.push(QuorumWalShardEvent::AppendBatch {
                            vol_id: vol.to_owned(),
                            epoch: st.current_epoch,
                            vol_lsn: st.last_vol_lsn + 2,
                            raft_index: next_idx,
                        });
                        // Takeover fence (bounded to epoch <= 2)
                        if st.current_epoch < 2 {
                            events.push(QuorumWalShardEvent::FenceVolume {
                                vol_id: vol.to_owned(),
                                new_epoch: st.current_epoch + 1,
                                raft_index: next_idx,
                            });
                        }
                    }
                }
                // Archival & purge transitions (including invalid premature attempts)
                for target in 1..=state.committed_raft_index.saturating_add(1).min(4) {
                    events.push(QuorumWalShardEvent::RecordSegmentUploaded {
                        end_raft_index: target,
                    });
                    events.push(QuorumWalShardEvent::RecordManifestCommitted {
                        end_raft_index: target,
                    });
                    events.push(QuorumWalShardEvent::AdvancePurgeLog {
                        target_raft_index: target,
                    });
                }
                events
            },
            20_000,
        )
        .expect("QuorumWalShardFsm BFS must satisfy all INV-S19 invariants");
        assert!(report.states_explored > 50);

        // Negative anti-vacuity: corrupted purge > manifest MUST fail check_invariants!
        let mut corrupt_purge = QuorumWalShardState {
            committed_raft_index: 3,
            archived_segment_end: 2,
            manifest_committed_end: 1,
            purged_raft_index: 2,
            ..QuorumWalShardState::default()
        };
        assert!(QuorumWalShardFsm::check_invariants(&corrupt_purge).is_err());

        // Negative anti-vacuity: manifest > segment MUST fail check_invariants!
        corrupt_purge.purged_raft_index = 1;
        corrupt_purge.manifest_committed_end = 3;
        assert!(QuorumWalShardFsm::check_invariants(&corrupt_purge).is_err());

        // Direct guard checks: stale epoch & unsafe purge rejected fail-closed.
        let fenced = QuorumWalShardFsm::step(
            &QuorumWalShardState::default(),
            &QuorumWalShardEvent::FenceVolume {
                vol_id: "v1".to_owned(),
                new_epoch: 2,
                raft_index: 1,
            },
        )
        .expect("fence v1 to epoch 2")
        .state;
        assert_eq!(
            QuorumWalShardFsm::step(
                &fenced,
                &QuorumWalShardEvent::AppendBatch {
                    vol_id: "v1".to_owned(),
                    epoch: 1,
                    vol_lsn: 1,
                    raft_index: 2,
                },
            ),
            Err(QuorumWalFsmError::StaleEpoch {
                current_epoch: 2,
                provided_epoch: 1,
            })
        );
        assert_eq!(
            QuorumWalShardFsm::step(
                &fenced,
                &QuorumWalShardEvent::AdvancePurgeLog {
                    target_raft_index: 1,
                },
            ),
            Err(QuorumWalFsmError::UnsafePurgeBeyondManifest {
                manifest_committed_end: 0,
                requested_purge_index: 1,
            })
        );
    }

    #[test]
    fn exhaustive_bfs_quorum_wal_writer_fsm_and_anti_vacuity() {
        let report = bfs_verify::<QuorumWalWriterFsm, _>(
            QuorumWalWriterState::new(1, 0),
            |state| {
                let mut events = vec![
                    QuorumWalWriterEvent::BeginFlush,
                    QuorumWalWriterEvent::AppendAmbiguousOrFailed,
                    QuorumWalWriterEvent::AppendFenced,
                ];
                if state.durable_lsn < 3 {
                    events.push(QuorumWalWriterEvent::AppendCommitted {
                        lsn: state.durable_lsn + 1,
                    });
                    events.push(QuorumWalWriterEvent::ReconcileObserved {
                        raft_epoch: 1,
                        raft_vol_lsn: state.durable_lsn,
                    });
                    events.push(QuorumWalWriterEvent::ReconcileObserved {
                        raft_epoch: 1,
                        raft_vol_lsn: state.durable_lsn + 1,
                    });
                    events.push(QuorumWalWriterEvent::ReconcileObserved {
                        raft_epoch: 2,
                        raft_vol_lsn: state.durable_lsn,
                    });
                }
                events
            },
            2_000,
        )
        .expect("QuorumWalWriterFsm BFS must satisfy all invariants");
        assert!(report.states_explored >= 10);

        // Negative anti-vacuity: Active with dangling in_flight_lsn MUST fail.
        let corrupt = QuorumWalWriterState {
            epoch: 1,
            durable_lsn: 1,
            phase: WalWriterPhase::Active,
            in_flight_lsn: Some(2),
        };
        assert!(QuorumWalWriterFsm::check_invariants(&corrupt).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ilvm_fvdd_generated_core_matches_shard_and_writer_fsm_lockstep() {
        use super::super::quorum_wal_v1::{
            self as gen_wal, Effect, EffectOutcome, Input, Machine, QuorumWalFsm, QuorumWalFsmPort,
            WriterPhase as GenWriterPhase, drive_with_port,
        };

        // Bridge port that executes every generated ILVM effect against BOTH
        // the generated state's remote model AND our production `QuorumWalShardFsm`.
        struct LockstepPort {
            shard: QuorumWalShardState,
            next_raft_idx: u64,
        }

        impl QuorumWalFsmPort for LockstepPort {
            fn execute(&mut self, effect: Effect, state: &mut QuorumWalFsm) -> EffectOutcome {
                match effect {
                    Effect::RaftAppendQuorum { req_epoch, req_lsn } => {
                        let raft_index = self.next_raft_idx;
                        self.next_raft_idx += 1;
                        let out = QuorumWalShardFsm::step(
                            &self.shard,
                            &QuorumWalShardEvent::AppendBatch {
                                vol_id: "v1".to_owned(),
                                epoch: req_epoch,
                                vol_lsn: req_lsn,
                                raft_index,
                            },
                        )
                        .expect("shard append");
                        self.shard = out.state;
                        state.raft_vol_lsn = req_lsn;
                        state.raft_committed_idx = raft_index;
                        EffectOutcome::RaftAppendQuorumOk
                    }
                    Effect::RaftFenceVolume { new_epoch } => {
                        let raft_index = self.next_raft_idx;
                        self.next_raft_idx += 1;
                        let out = QuorumWalShardFsm::step(
                            &self.shard,
                            &QuorumWalShardEvent::FenceVolume {
                                vol_id: "v1".to_owned(),
                                new_epoch,
                                raft_index,
                            },
                        )
                        .expect("shard fence");
                        self.shard = out.state;
                        state.raft_epoch = new_epoch;
                        EffectOutcome::RaftFenceVolumeOk
                    }
                    Effect::RaftReadAuthoritativeState { cur_epoch } => {
                        assert_eq!(cur_epoch, self.shard.volume_state("v1").current_epoch);
                        EffectOutcome::RaftReadAuthoritativeStateOk(cur_epoch)
                    }
                    Effect::OssUploadShardSegment { target_idx } => {
                        self.shard = QuorumWalShardFsm::step(
                            &self.shard,
                            &QuorumWalShardEvent::RecordSegmentUploaded {
                                end_raft_index: target_idx,
                            },
                        )
                        .expect("segment upload")
                        .state;
                        state.segment_uploaded_idx = target_idx;
                        EffectOutcome::OssUploadShardSegmentOk
                    }
                    Effect::OssCommitShardManifest { target_idx } => {
                        self.shard = QuorumWalShardFsm::step(
                            &self.shard,
                            &QuorumWalShardEvent::RecordManifestCommitted {
                                end_raft_index: target_idx,
                            },
                        )
                        .expect("manifest commit")
                        .state;
                        state.manifest_committed_idx = target_idx;
                        EffectOutcome::OssCommitShardManifestOk
                    }
                    Effect::RaftPurgeLog { target_idx } => {
                        self.shard = QuorumWalShardFsm::step(
                            &self.shard,
                            &QuorumWalShardEvent::AdvancePurgeLog {
                                target_raft_index: target_idx,
                            },
                        )
                        .expect("purge log")
                        .state;
                        state.raft_purged_idx = target_idx;
                        EffectOutcome::RaftPurgeLogOk
                    }
                }
            }
        }

        let mut machine = Machine::new();
        let mut port = LockstepPort {
            shard: QuorumWalShardState::default(),
            next_raft_idx: 1,
        };

        // 1. Two primary flushes -> archive segment -> commit manifest -> purge log -> failover fence.
        for start in [
            Input::StartPrimaryFlushBatch,
            Input::StartPrimaryFlushBatch,
            Input::StartArchiveUploadSegment,
            Input::StartArchiveCommitManifest,
            Input::StartArchivePurgeRaftLog,
            Input::StartFailoverFenceAndReplay,
        ] {
            let fin = drive_with_port(&mut machine, start, &mut port, 16)
                .expect("generated ILVM machine step must succeed");
            assert_eq!(fin, Some(Ok(())));
            machine
                .state
                .check_invariants()
                .expect("generated ILVM invariants must hold");
            QuorumWalShardFsm::check_invariants(&port.shard)
                .expect("production QuorumWalShardFsm invariants must hold");
        }

        assert_eq!(machine.state.raft_vol_lsn, 2);
        assert_eq!(machine.state.raft_purged_idx, 2);
        assert_eq!(machine.state.raft_epoch, 2);
        assert_eq!(machine.state.writer_phase, GenWriterPhase::Active);
        assert_eq!(port.shard.volume_state("v1").current_epoch, 2);
        assert_eq!(port.shard.volume_state("v1").last_vol_lsn, 2);
        assert_eq!(port.shard.purged_raft_index, 2);

        // Verify negative anti-vacuity on the generated FVDD invariants as well.
        let mut corrupt = machine.state;
        corrupt.raft_purged_idx = corrupt.manifest_committed_idx + 1;
        assert!(gen_wal::check_state_invariants(&corrupt).is_err());
    }

    #[test]
    fn shard_helpers_and_error_display_enforce_boundaries() {
        assert_eq!(route_volume_to_shard("vol-a", 0), 0);
        assert_eq!(route_volume_to_shard("vol-a", 1), 0);
        assert!(route_volume_to_shard("vol-a", 32) < 32);

        let mut shard = QuorumWalShardState::default();
        assert_eq!(shard.next_fence_epoch("v1"), 2);
        assert_eq!(shard.pending_archive_range(), None);
        assert_eq!(shard.safe_purge_watermark(), None);

        shard.committed_raft_index = 5;
        shard.archived_segment_end = 2;
        assert_eq!(shard.pending_archive_range(), Some((3, 5)));
        shard.archived_segment_end = 5;
        assert_eq!(shard.pending_archive_range(), None);

        shard.manifest_committed_end = 4;
        shard.purged_raft_index = 2;
        assert_eq!(shard.safe_purge_watermark(), Some(4));
        shard.purged_raft_index = 4;
        assert_eq!(shard.safe_purge_watermark(), None);

        let stale = QuorumWalFsmError::StaleEpoch {
            provided_epoch: 1,
            current_epoch: 2,
        };
        assert!(stale.to_string().contains("stale volume epoch"));
    }
}
