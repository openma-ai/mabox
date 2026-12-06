//! Pure Sans-I/O Host-Managed VFS Sync-Barrier & Monotonic Fencing FSM
//! (mirrors `VfsSyncFencePipeline.tla`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// Pure error returned by VFS fencing and sync-barrier transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VfsFsmError {
    StaleFence { expected: u64, actual: u64 },
    FencedOut { expected: u64 },
    NothingStaged,
}

/// Validates a monotonic fence-token update (`incoming >= active`).
///
/// Regressive fence tokens are rejected so delayed control-plane replays can
/// never downgrade a mount's active fence or clear `fenced_out`.
///
/// # Errors
///
/// Returns [`VfsFsmError::StaleFence`] if `incoming < active`.
pub const fn validate_vfs_fence_update(active: u64, incoming: u64) -> Result<u64, VfsFsmError> {
    if incoming < active {
        return Err(VfsFsmError::StaleFence {
            expected: active,
            actual: incoming,
        });
    }
    Ok(incoming)
}

/// Validates whether a mutating VFS operation (write, flush, unlink, rename,
/// mkdir, rmdir) is permitted under the mount's current fence state.
///
/// # Errors
///
/// Returns [`VfsFsmError::FencedOut`] if the mount is fenced out, or
/// [`VfsFsmError::StaleFence`] if `incoming_fence != active_fence`.
pub const fn validate_vfs_mutation(
    fenced_out: bool,
    active_fence: u64,
    incoming_fence: u64,
) -> Result<(), VfsFsmError> {
    if fenced_out {
        return Err(VfsFsmError::FencedOut {
            expected: active_fence,
        });
    }
    if incoming_fence != active_fence {
        return Err(VfsFsmError::StaleFence {
            expected: active_fence,
            actual: incoming_fence,
        });
    }
    Ok(())
}

/// Returns `true` iff a staged `BarrierSync` entry whose sequence number was
/// `captured_seq` when snapshot-captured for upload may safely be cleared
/// after the upload finishes (only if no concurrent write bumped `current_seq`).
#[must_use]
pub const fn should_clear_staged_entry_after_flush(captured_seq: u64, current_seq: u64) -> bool {
    captured_seq == current_seq
}

/// Canonical pure state modeling `BarrierSync` staged writes, concurrent v2
/// writes during an in-flight flush, and monotonic fencing.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct VfsBarrierState {
    pub active_fence: u64,
    pub max_seen_fence: u64,
    pub fenced_out: bool,
    /// Staged value and monotonic sequence per file key.
    pub staged: BTreeMap<u8, (u8, u64)>,
    /// Remote committed value per file key.
    pub remote: BTreeMap<u8, u8>,
    /// Expected latest committed-or-staged value per file key (ghost variable
    /// verifying no staged v2 write is ever silently dropped by a v1 flush).
    pub expected_latest: BTreeMap<u8, u8>,
    /// In-flight flush snapshot: `(file_key, value, captured_seq, fence_at_start)`.
    pub inflight_flush: Option<(u8, u8, u64, u64)>,
    pub next_seq: u64,
}

/// Events accepted by [`VfsFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VfsEvent {
    StageWrite { file_key: u8, value: u8, fence: u64 },
    StartFlush { file_key: u8, fence: u64 },
    CommitInflightFlush,
    UpdateFence { new_fence: u64 },
    FenceOut,
    MutateMetadata { file_key: u8, fence: u64 },
}

/// Side effects emitted by [`VfsFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VfsEffect {
    PutRemoteObject { file_key: u8, value: u8 },
    DeleteRemoteObject { file_key: u8 },
}

/// Authoritative pure Sans-I/O VFS Sync-Barrier & Fencing FSM.
pub struct VfsFsm;

impl PureStateMachine for VfsFsm {
    type State = VfsBarrierState;
    type Event = VfsEvent;
    type Effect = VfsEffect;
    type Error = VfsFsmError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match *event {
            VfsEvent::StageWrite {
                file_key,
                value,
                fence,
            } => {
                validate_vfs_mutation(next.fenced_out, next.active_fence, fence)?;
                next.next_seq = next.next_seq.saturating_add(1);
                next.staged.insert(file_key, (value, next.next_seq));
                next.expected_latest.insert(file_key, value);
            }
            VfsEvent::StartFlush { file_key, fence } => {
                validate_vfs_mutation(next.fenced_out, next.active_fence, fence)?;
                if next.inflight_flush.is_some() {
                    return Err(VfsFsmError::NothingStaged);
                }
                let Some(&(value, seq)) = next.staged.get(&file_key) else {
                    return Err(VfsFsmError::NothingStaged);
                };
                next.inflight_flush = Some((file_key, value, seq, fence));
            }
            VfsEvent::CommitInflightFlush => {
                let Some((file_key, value, captured_seq, fence_at_start)) =
                    next.inflight_flush.take()
                else {
                    return Err(VfsFsmError::NothingStaged);
                };
                // Re-check fence BEFORE mutating remote store (prevents fenced flush write).
                validate_vfs_mutation(next.fenced_out, next.active_fence, fence_at_start)?;
                next.remote.insert(file_key, value);
                effects.push(VfsEffect::PutRemoteObject { file_key, value });
                // Only clear staged entry if NO concurrent v2 write bumped the seq!
                if let Some(&(_, current_seq)) = next.staged.get(&file_key)
                    && should_clear_staged_entry_after_flush(captured_seq, current_seq)
                {
                    next.staged.remove(&file_key);
                }
            }
            VfsEvent::UpdateFence { new_fence } => {
                let updated = validate_vfs_fence_update(next.active_fence, new_fence)?;
                next.active_fence = updated;
                if updated > next.max_seen_fence {
                    next.max_seen_fence = updated;
                }
                if updated > state.active_fence {
                    next.fenced_out = false;
                }
            }
            VfsEvent::FenceOut => {
                next.fenced_out = true;
            }
            VfsEvent::MutateMetadata { file_key, fence } => {
                validate_vfs_mutation(next.fenced_out, next.active_fence, fence)?;
                next.staged.remove(&file_key);
                next.remote.remove(&file_key);
                next.expected_latest.remove(&file_key);
                effects.push(VfsEffect::DeleteRemoteObject { file_key });
            }
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        // 1. Fence monotonicity: active_fence must never drop below max_seen_fence.
        if state.active_fence < state.max_seen_fence {
            return Err("FenceTokenMonotonic");
        }
        // 2. Sequence-checked BarrierSync flush: an in-flight flush's captured_seq
        //    never exceeds `next_seq`.
        if let Some((_, _, captured_seq, _)) = state.inflight_flush
            && captured_seq > state.next_seq
        {
            return Err("InflightSeqBounded");
        }
        // 3. NoBarrierFlushClobbersV2: for every live key, either the latest
        //    written value is still safely staged OR it has reached remote!
        for (&k, &expected) in &state.expected_latest {
            let visible = state
                .staged
                .get(&k)
                .map(|(v, _)| *v)
                .or_else(|| state.remote.get(&k).copied());
            if visible != Some(expected) {
                return Err("NoBarrierFlushClobbersV2");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        VfsBarrierState, VfsEvent, VfsFsm, VfsFsmError, should_clear_staged_entry_after_flush,
        validate_vfs_fence_update,
    };
    use crate::fsm::{PureStateMachine, bfs_verify};

    #[test]
    fn exhaustive_bfs_proves_vfs_barrier_flush_and_monotonic_fencing() {
        let init = VfsBarrierState {
            active_fence: 1,
            max_seen_fence: 1,
            ..VfsBarrierState::default()
        };

        let report = bfs_verify::<VfsFsm, _>(
            init,
            |s| {
                let mut acts = vec![
                    VfsEvent::StageWrite {
                        file_key: 1,
                        value: 1,
                        fence: s.active_fence,
                    },
                    VfsEvent::StageWrite {
                        file_key: 1,
                        value: 2,
                        fence: s.active_fence,
                    },
                    VfsEvent::StartFlush {
                        file_key: 1,
                        fence: s.active_fence,
                    },
                    VfsEvent::CommitInflightFlush,
                    VfsEvent::FenceOut,
                    VfsEvent::MutateMetadata {
                        file_key: 1,
                        fence: s.active_fence,
                    },
                    // Attempt stale fence downgrade (must always be rejected).
                    VfsEvent::UpdateFence {
                        new_fence: s.active_fence.saturating_sub(1),
                    },
                ];
                if s.active_fence < 2 {
                    acts.push(VfsEvent::UpdateFence {
                        new_fence: s.active_fence + 1,
                    });
                }
                acts
            },
            2_500,
        )
        .expect("VfsFsm must preserve barrier-flush and fence invariants");

        assert!(report.states_explored >= 100);
        assert!(report.transitions_checked >= 500);
    }

    #[test]
    fn concurrent_v2_write_during_flush_survives_v1_commit_and_fence_blocks_stale_flush() {
        let s0 = VfsBarrierState {
            active_fence: 5,
            max_seen_fence: 5,
            ..VfsBarrierState::default()
        };
        let s1 = VfsFsm::step(
            &s0,
            &VfsEvent::StageWrite {
                file_key: 1,
                value: 10,
                fence: 5,
            },
        )
        .expect("stage v1")
        .state;
        let s2 = VfsFsm::step(
            &s1,
            &VfsEvent::StartFlush {
                file_key: 1,
                fence: 5,
            },
        )
        .expect("start flush v1")
        .state;
        // Concurrent v2 write arrives while v1 is uploading!
        let s3 = VfsFsm::step(
            &s2,
            &VfsEvent::StageWrite {
                file_key: 1,
                value: 20,
                fence: 5,
            },
        )
        .expect("stage v2")
        .state;
        let s4 = VfsFsm::step(&s3, &VfsEvent::CommitInflightFlush)
            .expect("commit v1")
            .state;
        assert_eq!(s4.remote.get(&1), Some(&10));
        // v2 MUST still remain staged!
        assert_eq!(s4.staged.get(&1).map(|(v, _)| *v), Some(20));

        // Fenced-out mount MUST reject in-flight flush commit and regressive fence update.
        let s5 = VfsFsm::step(
            &s4,
            &VfsEvent::StartFlush {
                file_key: 1,
                fence: 5,
            },
        )
        .expect("start flush v2")
        .state;
        let s6 = VfsFsm::step(&s5, &VfsEvent::FenceOut)
            .expect("fence out")
            .state;
        assert_eq!(
            VfsFsm::step(&s6, &VfsEvent::CommitInflightFlush),
            Err(VfsFsmError::FencedOut { expected: 5 })
        );
        assert_eq!(
            validate_vfs_fence_update(5, 4),
            Err(VfsFsmError::StaleFence {
                expected: 5,
                actual: 4,
            })
        );
        assert!(should_clear_staged_entry_after_flush(3, 3));
        assert!(!should_clear_staged_entry_after_flush(3, 4));
    }
}
