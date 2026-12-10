//! Pure Sans-I/O Tier-2 Immutable Striped Write-Back `LoadingCache` FSM (`INV-S20`, `INV-L7`,
//! `formal/ilvm/tier2_writeback.ilvm`, ADR-023).
//!
//! Enforces:
//! - Dirty-pin non-eviction (`RPO = 0` — unarchived dirty chunks pinned in Tier-2 `NVMe` are NEVER
//!   evicted by cache-pressure LRU).
//! - Chained quorum commit before ack (`R = 1` default or `R = 2/3` `[N1 -> N2 -> N3]` pipelined
//!   write with verified SHA-256 and atomic `temp -> committed` rename on all chain replicas).
//! - Zero corrupt publish and per-nonce `.tmp.<nonce>` orphan TTL cleanup (stale sweep retries
//!   targeting an older nonce are harmless `ENOENT` no-ops and never race active writers).
//! - Post-OSS extra-replica pruning strictly AFTER Layer-0 OSS/R2 archival confirmation, reducing
//!   `R = 2/3` durable copies back down to `1` hot `NVMe` read replica.

use crate::fsm::{PureStateMachine, StepOutcome};

/// Replication policy for Tier-2 immutable chunk write-back (ADR-023).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WriteBackReplication {
    /// Single HRW-primary Tier-2 `NVMe` copy (`R = 1`, default for Ephemeral / Scratch / Spot burst
    /// where maximum ingress throughput matters and OSS async upload completes rapidly).
    #[default]
    Single,
    /// Chained synchronous pipeline (`R = 2` or `R = 3`, `[N1 -> N2 -> N3]`) for durable
    /// cross-node write-back tolerating `R - 1` simultaneous Tier-2 node failures (`RPO = 0`).
    Chained { replicas: u8 },
}

impl WriteBackReplication {
    /// Returns the effective target replica count (`1` for `Single`, clamped to `2..=3` for
    /// `Chained`).
    #[must_use]
    pub const fn target_replicas(self) -> u8 {
        match self {
            Self::Single => 1,
            Self::Chained { replicas } => {
                if replicas < 2 {
                    2
                } else if replicas > 3 {
                    3
                } else {
                    replicas
                }
            }
        }
    }
}

/// Lifecycle phase of an immutable content-addressed chunk on Tier-2 `NVMe`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Tier2ChunkPhase {
    /// Chunk is not present on Tier-2 `NVMe`.
    #[default]
    Absent,
    /// Chunk is being streamed into `.tmp.<nonce>` (never visible to readers).
    TempWriting,
    /// Chunk SHA-256 is verified, atomically renamed, and pinned dirty (`RPO = 0`, non-evictable).
    DirtyPinned,
    /// Chunk is confirmed archived in Layer-0 OSS/R2 and now serves as an evictable hot read cache.
    CleanCached,
}

/// Pure Sans-I/O state of a Tier-2 immutable write-back chunk.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[allow(clippy::struct_excessive_bools)]
pub struct Tier2WriteBackState {
    pub replication: WriteBackReplication,
    pub phase: Tier2ChunkPhase,
    pub replicas_committed: u8,
    pub chunk_bytes: u64,
    pub dirty_pinned_bytes: u64,
    pub temp_bytes: u64,
    pub active_temp_gen: u64,
    pub writer_active: bool,
    pub temp_ttl_expired: bool,
    pub oss_archived: bool,
    pub write_acked: bool,
    pub single_node_killed: bool,
}

impl Tier2WriteBackState {
    /// Creates an initial `Absent` chunk state for the requested replication factor.
    #[must_use]
    pub const fn new(replication: WriteBackReplication) -> Self {
        Self {
            replication,
            phase: Tier2ChunkPhase::Absent,
            replicas_committed: 0,
            chunk_bytes: 0,
            dirty_pinned_bytes: 0,
            temp_bytes: 0,
            active_temp_gen: 0,
            writer_active: false,
            temp_ttl_expired: false,
            oss_archived: false,
            write_acked: false,
            single_node_killed: false,
        }
    }
}

impl Default for Tier2WriteBackState {
    fn default() -> Self {
        Self::new(WriteBackReplication::Single)
    }
}

/// Input events driving [`Tier2WriteBackFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Tier2WriteBackEvent {
    /// Begin streaming an immutable chunk into `.tmp.<nonce>` on the chain head.
    StageTemp { bytes: u64 },
    /// Writer aborted or encountered SHA-256 mismatch / network failure before quorum commit.
    AbortTempWrite,
    /// All target chain replicas verified SHA-256 and atomically renamed `.tmp -> committed`.
    CommitVerified {
        bytes: u64,
        replicas_committed: u8,
        digest_verified: bool,
    },
    /// Background Tier-2 archiver confirmed durable upload to Layer-0 OSS/R2.
    ConfirmOssArchived,
    /// Post-OSS pruner deleted extra chain replicas down to 1 hot cache copy.
    CompleteReplicaPrune,
    /// One Tier-2 node holding a replica crashed (`kill -9`) before archival finished.
    NodeFailed,
    /// Cache-pressure LRU requests eviction of this chunk from Tier-2 `NVMe`.
    RequestLruEvict,
    /// Physical TTL clock expired an abandoned (non-active) `.tmp.<nonce>` file.
    ExpireTempTtl,
    /// TTL sweeper attempts to unlink `.tmp.<target_gen>`.
    SweepOrphanTemp { target_gen: u64 },
}

/// Deterministic side effects emitted by [`Tier2WriteBackFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Tier2WriteBackEffect {
    /// Create `.tmp.<nonce_gen>` staging blob.
    CreateTempBlob { nonce_gen: u64 },
    /// Persist crash-safe dirty-pin WAL entry (`writeback-pins.jsonl`) and publish hot read blob.
    PersistDirtyPinWal { bytes: u64, replicas: u8 },
    /// Mark chunk clean in dirty-pin WAL (now eligible for cache-pressure LRU).
    MarkCleanInWal,
    /// Trigger async `DELETE /v1/peer/writeback/replicas/{digest}` on secondary chain peers.
    PruneExtraChainReplicas { keep_replicas: u8 },
    /// Unlink clean cached blob during LRU eviction.
    UnlinkCachedBlob,
    /// Unlink expired orphan `.tmp.<nonce_gen>` blob.
    UnlinkOrphanTemp { nonce_gen: u64 },
}

/// Evaluates whether a Tier-2 chunk may be evicted by cache-pressure LRU.
///
/// Unarchived dirty-pinned chunks MUST NEVER be evicted (`INV-S20`, `RPO = 0`).
///
/// # Errors
///
/// Returns an error if the chunk is still dirty-pinned or not yet archived to Layer-0 OSS.
pub const fn evaluate_writeback_eviction_guard(
    is_dirty_pinned: bool,
    oss_archived: bool,
) -> Result<(), &'static str> {
    if is_dirty_pinned || !oss_archived {
        return Err("dirty_pinned_chunk_cannot_be_evicted");
    }
    Ok(())
}

/// Evaluates whether extra chain replicas may be pruned down to `1` hot read copy.
///
/// Returns `Ok(true)` if pruning should proceed, `Ok(false)` if already at `<= 1` replica,
/// or `Err(...)` if Layer-0 OSS archival has NOT yet been confirmed (`INV-S20`).
///
/// # Errors
///
/// Returns an error if Layer-0 OSS archival has not yet been confirmed.
pub const fn evaluate_replica_prune_guard(
    oss_archived: bool,
    replicas_committed: u8,
) -> Result<bool, &'static str> {
    if !oss_archived {
        return Err("cannot_prune_replica_before_oss_archival");
    }
    Ok(replicas_committed > 1)
}

/// Evaluates whether a Tier-2 write-back request has reached verified quorum and may acknowledge.
///
/// # Errors
///
/// Returns an error if SHA-256 verification did not succeed or fewer than the target chain
/// replicas committed.
pub const fn evaluate_chain_quorum_ack(
    replication: WriteBackReplication,
    replicas_committed: u8,
    digest_verified: bool,
) -> Result<(), &'static str> {
    if !digest_verified {
        return Err("chunk_digest_not_verified");
    }
    if replicas_committed < replication.target_replicas() {
        return Err("chain_quorum_not_reached");
    }
    Ok(())
}

/// Pure eligibility predicate for `.tmp.<nonce>` orphan TTL cleanup.
#[must_use]
pub const fn is_orphan_temp_sweep_eligible(age_ms: u64, ttl_ms: u64, writer_active: bool) -> bool {
    !writer_active && age_ms >= ttl_ms
}

/// Pure Sans-I/O FSM governing Tier-2 immutable striped write-back, dirty-pin non-eviction,
/// chained replication quorum, post-OSS pruning, and orphan temp cleanup.
pub struct Tier2WriteBackFsm;

impl PureStateMachine for Tier2WriteBackFsm {
    type State = Tier2WriteBackState;
    type Event = Tier2WriteBackEvent;
    type Effect = Tier2WriteBackEffect;
    type Error = &'static str;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();

        match *event {
            Tier2WriteBackEvent::StageTemp { bytes } => {
                if state.phase != Tier2ChunkPhase::Absent || state.writer_active {
                    return Err("chunk_not_absent_for_stage");
                }
                if bytes == 0 {
                    return Err("zero_byte_chunk_rejected");
                }
                let next_gen = state.active_temp_gen.saturating_add(1);
                next.phase = Tier2ChunkPhase::TempWriting;
                next.temp_bytes = bytes;
                next.active_temp_gen = next_gen;
                next.writer_active = true;
                next.temp_ttl_expired = false;
                effects.push(Tier2WriteBackEffect::CreateTempBlob {
                    nonce_gen: next_gen,
                });
            }
            Tier2WriteBackEvent::AbortTempWrite => {
                if state.phase != Tier2ChunkPhase::TempWriting || !state.writer_active {
                    return Err("no_active_temp_writer_to_abort");
                }
                next.writer_active = false;
            }
            Tier2WriteBackEvent::CommitVerified {
                bytes,
                replicas_committed,
                digest_verified,
            } => {
                if state.phase != Tier2ChunkPhase::TempWriting || !state.writer_active {
                    return Err("commit_requires_active_temp_write");
                }
                if bytes == 0 || bytes != state.temp_bytes {
                    return Err("commit_byte_length_mismatch");
                }
                evaluate_chain_quorum_ack(state.replication, replicas_committed, digest_verified)?;
                let target = state.replication.target_replicas();
                if replicas_committed > target {
                    return Err("replicas_exceed_configured_chain");
                }
                next.phase = Tier2ChunkPhase::DirtyPinned;
                next.replicas_committed = replicas_committed;
                next.chunk_bytes = bytes;
                next.dirty_pinned_bytes = bytes;
                next.temp_bytes = 0;
                next.writer_active = false;
                next.temp_ttl_expired = false;
                next.write_acked = true;
                effects.push(Tier2WriteBackEffect::PersistDirtyPinWal {
                    bytes,
                    replicas: replicas_committed,
                });
            }
            Tier2WriteBackEvent::ConfirmOssArchived => {
                if state.phase != Tier2ChunkPhase::DirtyPinned || state.replicas_committed == 0 {
                    return Err("oss_archive_requires_dirty_pinned_replica");
                }
                next.oss_archived = true;
                next.phase = Tier2ChunkPhase::CleanCached;
                next.dirty_pinned_bytes = 0;
                effects.push(Tier2WriteBackEffect::MarkCleanInWal);
                if state.replicas_committed > 1 {
                    effects
                        .push(Tier2WriteBackEffect::PruneExtraChainReplicas { keep_replicas: 1 });
                }
            }
            Tier2WriteBackEvent::CompleteReplicaPrune => {
                if !evaluate_replica_prune_guard(state.oss_archived, state.replicas_committed)? {
                    return Err("no_extra_replicas_to_prune");
                }
                next.replicas_committed = 1;
            }
            Tier2WriteBackEvent::NodeFailed => {
                if state.single_node_killed {
                    return Err("single_node_fault_already_recorded");
                }
                if state.phase != Tier2ChunkPhase::DirtyPinned || state.replicas_committed < 2 {
                    return Err("node_kill_requires_multi_replica_dirty_chunk");
                }
                next.single_node_killed = true;
                next.replicas_committed = state.replicas_committed - 1;
            }
            Tier2WriteBackEvent::RequestLruEvict => {
                evaluate_writeback_eviction_guard(
                    state.phase == Tier2ChunkPhase::DirtyPinned || state.dirty_pinned_bytes > 0,
                    state.oss_archived,
                )?;
                if state.phase != Tier2ChunkPhase::CleanCached || state.replicas_committed > 1 {
                    return Err("chunk_not_ready_for_clean_lru_evict");
                }
                next.phase = Tier2ChunkPhase::Absent;
                next.replicas_committed = 0;
                next.chunk_bytes = 0;
                effects.push(Tier2WriteBackEffect::UnlinkCachedBlob);
            }
            Tier2WriteBackEvent::ExpireTempTtl => {
                if state.phase != Tier2ChunkPhase::TempWriting
                    || state.writer_active
                    || state.temp_ttl_expired
                {
                    return Err("temp_blob_not_eligible_for_ttl_expiry");
                }
                next.temp_ttl_expired = true;
            }
            Tier2WriteBackEvent::SweepOrphanTemp { target_gen } => {
                // Stale retry targeting an older `.tmp.<nonce>` is a harmless POSIX ENOENT no-op.
                if target_gen != state.active_temp_gen {
                    return Ok(StepOutcome {
                        state: next,
                        effects,
                    });
                }
                if state.writer_active {
                    return Err("active_temp_writer_cannot_be_swept");
                }
                if state.phase != Tier2ChunkPhase::TempWriting || !state.temp_ttl_expired {
                    return Err("temp_blob_not_expired_for_sweep");
                }
                next.phase = Tier2ChunkPhase::Absent;
                next.temp_bytes = 0;
                next.temp_ttl_expired = false;
                effects.push(Tier2WriteBackEffect::UnlinkOrphanTemp {
                    nonce_gen: target_gen,
                });
            }
        }

        Self::check_invariants(&next)?;
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        let target = state.replication.target_replicas();
        if state.replicas_committed > target {
            return Err("INV-S20 violated: replicas_committed exceeds target replication");
        }
        match state.phase {
            Tier2ChunkPhase::Absent => {
                if state.replicas_committed != 0
                    || state.dirty_pinned_bytes != 0
                    || state.temp_bytes != 0
                    || state.writer_active
                    || state.temp_ttl_expired
                {
                    return Err("INV-S20 violated: Absent phase holds residual state");
                }
            }
            Tier2ChunkPhase::TempWriting => {
                if state.replicas_committed != 0
                    || state.dirty_pinned_bytes != 0
                    || state.temp_bytes == 0
                    || state.write_acked
                    || state.oss_archived
                {
                    return Err("INV-S20 violated: TempWriting published or lost temp bytes");
                }
                if state.writer_active && state.temp_ttl_expired {
                    return Err("INV-S20 violated: active temp writer marked TTL-expired");
                }
            }
            Tier2ChunkPhase::DirtyPinned => {
                if state.oss_archived
                    || state.replicas_committed == 0
                    || state.dirty_pinned_bytes == 0
                    || state.dirty_pinned_bytes != state.chunk_bytes
                    || state.temp_bytes != 0
                    || state.writer_active
                {
                    return Err("INV-S20 violated: DirtyPinned state inconsistent");
                }
                if state.write_acked
                    && !state.single_node_killed
                    && state.replicas_committed < target
                {
                    return Err("INV-S20 violated: write_acked before reaching chain quorum");
                }
            }
            Tier2ChunkPhase::CleanCached => {
                if !state.oss_archived
                    || state.dirty_pinned_bytes != 0
                    || state.replicas_committed == 0
                    || state.temp_bytes != 0
                    || state.writer_active
                {
                    return Err("INV-S20 violated: CleanCached state inconsistent");
                }
            }
        }
        if state.write_acked
            && !state.oss_archived
            && (state.phase != Tier2ChunkPhase::DirtyPinned || state.replicas_committed == 0)
        {
            return Err("INV-S20 violated: unarchived acked chunk lost dirty pin (RPO > 0)");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::checkpoint::tier2_writeback_v1;
    use crate::fsm::{PureStateMachine, bfs_verify};

    #[test]
    fn exhaustive_bfs_tier2_writeback_single_and_chained_r2() {
        for replication in [
            WriteBackReplication::Single,
            WriteBackReplication::Chained { replicas: 2 },
            WriteBackReplication::Chained { replicas: 3 },
        ] {
            let target = replication.target_replicas();
            let report = bfs_verify::<Tier2WriteBackFsm, _>(
                Tier2WriteBackState::new(replication),
                move |s| {
                    let mut events = vec![
                        Tier2WriteBackEvent::AbortTempWrite,
                        Tier2WriteBackEvent::CommitVerified {
                            bytes: 4096,
                            replicas_committed: target,
                            digest_verified: true,
                        },
                        Tier2WriteBackEvent::CommitVerified {
                            bytes: 4096,
                            replicas_committed: target.saturating_sub(1),
                            digest_verified: true,
                        },
                        Tier2WriteBackEvent::CommitVerified {
                            bytes: 4096,
                            replicas_committed: target,
                            digest_verified: false,
                        },
                        Tier2WriteBackEvent::ConfirmOssArchived,
                        Tier2WriteBackEvent::CompleteReplicaPrune,
                        Tier2WriteBackEvent::NodeFailed,
                        Tier2WriteBackEvent::RequestLruEvict,
                        Tier2WriteBackEvent::ExpireTempTtl,
                        Tier2WriteBackEvent::SweepOrphanTemp {
                            target_gen: s.active_temp_gen,
                        },
                        Tier2WriteBackEvent::SweepOrphanTemp {
                            target_gen: s.active_temp_gen.saturating_sub(1),
                        },
                    ];
                    if s.active_temp_gen < 2 {
                        events.push(Tier2WriteBackEvent::StageTemp { bytes: 4096 });
                    }
                    events
                },
                512,
            )
            .expect("Tier2WriteBackFsm must preserve all INV-S20 invariants");
            assert!(!report.truncated);
            assert!(report.states_explored >= 6);
        }
    }

    #[test]
    fn negative_anti_vacuity_rejects_corrupted_tier2_states() {
        // DirtyPinned evicted while unarchived must be rejected by both step and check_invariants.
        let mut dirty = Tier2WriteBackState::new(WriteBackReplication::Chained { replicas: 2 });
        dirty.phase = Tier2ChunkPhase::DirtyPinned;
        dirty.replicas_committed = 2;
        dirty.chunk_bytes = 4096;
        dirty.dirty_pinned_bytes = 4096;
        dirty.write_acked = true;
        assert!(Tier2WriteBackFsm::check_invariants(&dirty).is_ok());
        assert_eq!(
            Tier2WriteBackFsm::step(&dirty, &Tier2WriteBackEvent::RequestLruEvict).unwrap_err(),
            "dirty_pinned_chunk_cannot_be_evicted"
        );
        assert_eq!(
            Tier2WriteBackFsm::step(&dirty, &Tier2WriteBackEvent::CompleteReplicaPrune)
                .unwrap_err(),
            "cannot_prune_replica_before_oss_archival"
        );

        // Corrupt state: write_acked with only 1 replica before single_node_killed on R=2.
        let mut bad_quorum = dirty;
        bad_quorum.replicas_committed = 1;
        assert!(Tier2WriteBackFsm::check_invariants(&bad_quorum).is_err());

        // Corrupt state: CleanCached without oss_archived.
        let mut bad_clean = dirty;
        bad_clean.phase = Tier2ChunkPhase::CleanCached;
        bad_clean.dirty_pinned_bytes = 0;
        bad_clean.oss_archived = false;
        assert!(Tier2WriteBackFsm::check_invariants(&bad_clean).is_err());

        // Corrupt state: unarchived acked chunk turned Absent (RPO > 0).
        let mut lost_dirty = Tier2WriteBackState::new(WriteBackReplication::Single);
        lost_dirty.write_acked = true;
        lost_dirty.oss_archived = false;
        assert!(Tier2WriteBackFsm::check_invariants(&lost_dirty).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lockstep_equivalence_with_ilvm_generated_tier2_writeback_v1() {
        use tier2_writeback_v1::{
            ChunkPhase as GenPhase, Effect, EffectOutcome, Input, Machine,
            Tier2WriteBackFsm as GenState, Tier2WriteBackFsmPort, drive_with_port,
        };

        struct ReferenceWriteBackPort;

        impl Tier2WriteBackFsmPort for ReferenceWriteBackPort {
            fn execute(&mut self, effect: Effect, state: &mut GenState) -> EffectOutcome {
                match effect {
                    Effect::ChainStageTempN1 => {
                        if state.phase == GenPhase::Absent {
                            state.phase = GenPhase::TempWriting;
                            state.temp_blobs = 1;
                            state.temp_gen += 1;
                            state.temp_ttl_expired = false;
                        }
                        EffectOutcome::ChainStageTempN1Ok
                    }
                    Effect::ChainVerifyAndCommitQuorum => {
                        if state.phase == GenPhase::TempWriting && state.temp_blobs == 1 {
                            state.temp_blobs = 0;
                            state.temp_ttl_expired = false;
                            state.replicas_committed = 2;
                            state.phase = GenPhase::DirtyPinned;
                        }
                        EffectOutcome::ChainVerifyAndCommitQuorumOk
                    }
                    Effect::OssPutChunk => {
                        if state.replicas_committed >= 1 && state.phase == GenPhase::DirtyPinned {
                            state.oss_archived = true;
                            state.phase = GenPhase::CleanCached;
                        }
                        EffectOutcome::OssPutChunkOk
                    }
                    Effect::PruneExtraReplica => {
                        if !state.oss_archived {
                            state.pruned_before_oss = true;
                        } else if state.replicas_committed > 1 {
                            state.replicas_committed = 1;
                        }
                        EffectOutcome::PruneExtraReplicaOk
                    }
                    Effect::LruEvictCleanChunk => {
                        if state.phase == GenPhase::DirtyPinned || !state.oss_archived {
                            state.evicted_dirty = true;
                        } else if state.phase == GenPhase::CleanCached
                            && state.replicas_committed == 1
                        {
                            state.replicas_committed = 0;
                            state.phase = GenPhase::Absent;
                            if state.evictions_done < 1 {
                                state.evictions_done += 1;
                            }
                        }
                        EffectOutcome::LruEvictCleanChunkOk
                    }
                    Effect::SweepOrphanTempBlob { target_gen } => {
                        if target_gen == state.temp_gen && state.temp_blobs > 0 {
                            if state.writer_active {
                                state.swept_active_temp = true;
                            } else if state.phase == GenPhase::TempWriting && state.temp_ttl_expired
                            {
                                state.temp_blobs = 0;
                                state.temp_ttl_expired = false;
                                state.phase = GenPhase::Absent;
                                if state.temp_sweeps_done < 1 {
                                    state.temp_sweeps_done += 1;
                                }
                            }
                        }
                        EffectOutcome::SweepOrphanTempBlobOk
                    }
                }
            }
        }

        // Scenario 1: R=2 write -> single node kill -> OSS archive -> LRU evict.
        let mut gen_m = Machine::new();
        let mut port = ReferenceWriteBackPort;
        let mut prod = Tier2WriteBackState::new(WriteBackReplication::Chained { replicas: 2 });

        let fin = drive_with_port(&mut gen_m, Input::StartChainedWriteR2, &mut port, 8).unwrap();
        assert_eq!(fin, Some(Ok(())));
        prod = Tier2WriteBackFsm::step(&prod, &Tier2WriteBackEvent::StageTemp { bytes: 8192 })
            .unwrap()
            .state;
        prod = Tier2WriteBackFsm::step(
            &prod,
            &Tier2WriteBackEvent::CommitVerified {
                bytes: 8192,
                replicas_committed: 2,
                digest_verified: true,
            },
        )
        .unwrap()
        .state;
        assert_eq!(gen_m.state.phase, GenPhase::DirtyPinned);
        assert_eq!(prod.phase, Tier2ChunkPhase::DirtyPinned);
        assert_eq!(gen_m.state.replicas_committed, 2);
        assert_eq!(prod.replicas_committed, 2);
        assert!(gen_m.check_invariants().is_ok());

        // Kill 1 Tier-2 node before OSS archival: RPO = 0 preserved!
        let fin = drive_with_port(&mut gen_m, Input::StartFaultKillOneNode, &mut port, 4).unwrap();
        assert_eq!(fin, Some(Ok(())));
        prod = Tier2WriteBackFsm::step(&prod, &Tier2WriteBackEvent::NodeFailed)
            .unwrap()
            .state;
        assert_eq!(gen_m.state.replicas_committed, 1);
        assert_eq!(prod.replicas_committed, 1);
        assert_eq!(gen_m.state.phase, GenPhase::DirtyPinned);
        assert_eq!(prod.phase, Tier2ChunkPhase::DirtyPinned);

        // Archive surviving replica to OSS.
        let fin = drive_with_port(&mut gen_m, Input::StartArchiveDirtyToOss, &mut port, 4).unwrap();
        assert_eq!(fin, Some(Ok(())));
        prod = Tier2WriteBackFsm::step(&prod, &Tier2WriteBackEvent::ConfirmOssArchived)
            .unwrap()
            .state;
        assert_eq!(gen_m.state.phase, GenPhase::CleanCached);
        assert_eq!(prod.phase, Tier2ChunkPhase::CleanCached);
        assert!(gen_m.state.oss_archived && prod.oss_archived);

        // Now clean LRU eviction is permitted.
        let fin =
            drive_with_port(&mut gen_m, Input::StartLruEvictUnderPressure, &mut port, 4).unwrap();
        assert_eq!(fin, Some(Ok(())));
        prod = Tier2WriteBackFsm::step(&prod, &Tier2WriteBackEvent::RequestLruEvict)
            .unwrap()
            .state;
        assert_eq!(gen_m.state.phase, GenPhase::Absent);
        assert_eq!(prod.phase, Tier2ChunkPhase::Absent);
        assert!(gen_m.check_invariants().is_ok());

        // Scenario 2: R=2 write -> OSS archive -> post-OSS prune (2 -> 1) -> LRU evict.
        let mut gen_m2 = Machine::new();
        let mut prod2 = Tier2WriteBackState::new(WriteBackReplication::Chained { replicas: 2 });
        assert_eq!(
            drive_with_port(&mut gen_m2, Input::StartChainedWriteR2, &mut port, 8).unwrap(),
            Some(Ok(()))
        );
        assert_eq!(
            drive_with_port(&mut gen_m2, Input::StartArchiveDirtyToOss, &mut port, 4).unwrap(),
            Some(Ok(()))
        );
        assert_eq!(
            drive_with_port(&mut gen_m2, Input::StartPruneAfterOss, &mut port, 4).unwrap(),
            Some(Ok(()))
        );
        prod2 = Tier2WriteBackFsm::step(&prod2, &Tier2WriteBackEvent::StageTemp { bytes: 8192 })
            .unwrap()
            .state;
        prod2 = Tier2WriteBackFsm::step(
            &prod2,
            &Tier2WriteBackEvent::CommitVerified {
                bytes: 8192,
                replicas_committed: 2,
                digest_verified: true,
            },
        )
        .unwrap()
        .state;
        let archived =
            Tier2WriteBackFsm::step(&prod2, &Tier2WriteBackEvent::ConfirmOssArchived).unwrap();
        assert!(
            archived
                .effects
                .contains(&Tier2WriteBackEffect::PruneExtraChainReplicas { keep_replicas: 1 })
        );
        prod2 =
            Tier2WriteBackFsm::step(&archived.state, &Tier2WriteBackEvent::CompleteReplicaPrune)
                .unwrap()
                .state;
        assert_eq!(gen_m2.state.replicas_committed, 1);
        assert_eq!(prod2.replicas_committed, 1);
        assert!(gen_m2.check_invariants().is_ok());

        // Scenario 3: Abandoned write -> TTL expiry -> sweep -> retry + stale sweep non-aliasing.
        let mut p3 = Tier2WriteBackState::new(WriteBackReplication::Chained { replicas: 2 });
        p3 = Tier2WriteBackFsm::step(&p3, &Tier2WriteBackEvent::StageTemp { bytes: 4096 })
            .unwrap()
            .state;
        let gen1 = p3.active_temp_gen;
        p3 = Tier2WriteBackFsm::step(&p3, &Tier2WriteBackEvent::AbortTempWrite)
            .unwrap()
            .state;
        p3 = Tier2WriteBackFsm::step(&p3, &Tier2WriteBackEvent::ExpireTempTtl)
            .unwrap()
            .state;
        let swept = Tier2WriteBackFsm::step(
            &p3,
            &Tier2WriteBackEvent::SweepOrphanTemp { target_gen: gen1 },
        )
        .unwrap();
        assert_eq!(swept.state.phase, Tier2ChunkPhase::Absent);
        assert_eq!(
            swept.effects,
            vec![Tier2WriteBackEffect::UnlinkOrphanTemp { nonce_gen: gen1 }]
        );
        // Start retry gen2 and verify stale sweep for gen1 is a clean no-op!
        let gen2_state = Tier2WriteBackFsm::step(
            &swept.state,
            &Tier2WriteBackEvent::StageTemp { bytes: 4096 },
        )
        .unwrap()
        .state;
        let stale = Tier2WriteBackFsm::step(
            &gen2_state,
            &Tier2WriteBackEvent::SweepOrphanTemp { target_gen: gen1 },
        )
        .unwrap();
        assert_eq!(stale.state, gen2_state);
        assert_eq!(stale.effects, Vec::new());
    }

    #[test]
    fn guard_helpers_enforce_exact_boundaries() {
        assert_eq!(WriteBackReplication::Single.target_replicas(), 1);
        assert_eq!(
            WriteBackReplication::Chained { replicas: 0 }.target_replicas(),
            2
        );
        assert_eq!(
            WriteBackReplication::Chained { replicas: 1 }.target_replicas(),
            2
        );
        assert_eq!(
            WriteBackReplication::Chained { replicas: 2 }.target_replicas(),
            2
        );
        assert_eq!(
            WriteBackReplication::Chained { replicas: 3 }.target_replicas(),
            3
        );
        assert_eq!(
            WriteBackReplication::Chained { replicas: 9 }.target_replicas(),
            3
        );

        assert!(evaluate_writeback_eviction_guard(false, true).is_ok());
        assert!(evaluate_writeback_eviction_guard(true, true).is_err());
        assert!(evaluate_writeback_eviction_guard(false, false).is_err());

        assert_eq!(evaluate_replica_prune_guard(true, 2), Ok(true));
        assert_eq!(evaluate_replica_prune_guard(true, 1), Ok(false));
        assert!(evaluate_replica_prune_guard(false, 2).is_err());

        assert!(evaluate_chain_quorum_ack(WriteBackReplication::Single, 1, true).is_ok());
        assert!(evaluate_chain_quorum_ack(WriteBackReplication::Single, 1, false).is_err());
        assert!(
            evaluate_chain_quorum_ack(WriteBackReplication::Chained { replicas: 2 }, 1, true)
                .is_err()
        );
        assert!(
            evaluate_chain_quorum_ack(WriteBackReplication::Chained { replicas: 2 }, 2, true)
                .is_ok()
        );

        assert!(is_orphan_temp_sweep_eligible(100, 100, false));
        assert!(is_orphan_temp_sweep_eligible(101, 100, false));
        assert!(!is_orphan_temp_sweep_eligible(99, 100, false));
        assert!(!is_orphan_temp_sweep_eligible(100, 100, true));
    }
}
