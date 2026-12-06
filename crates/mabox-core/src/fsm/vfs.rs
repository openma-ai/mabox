//! Pure Sans-I/O Host-Managed VFS Sync-Barrier & Monotonic Fencing FSM
//! (mirrors `VfsSyncFencePipeline.tla`).
//!
//! Directly embedded by `crates/mabox-vfs/src/engine.rs` (`VfsFenceFsm` +
//! `validate_vfs_mutation` + `should_clear_staged_entry_after_flush`).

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

// ---------------------------------------------------------------------------
// Production-Embedded VFS Mount Fence FSM (`MaboxVfsEngine`)
// ---------------------------------------------------------------------------

/// Pure mount-level monotonic fence state embedded directly inside
/// `mabox-vfs/src/engine.rs`'s `EngineState` (`INV-S7`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub struct VfsFenceState {
    pub active_fence_token: u64,
    pub max_seen_fence_token: u64,
    pub fenced_out: bool,
}

impl VfsFenceState {
    /// Creates an active (un-fenced) mount fence initialized at `active_fence_token`.
    #[must_use]
    pub const fn new(active_fence_token: u64) -> Self {
        Self {
            active_fence_token,
            max_seen_fence_token: active_fence_token,
            fenced_out: false,
        }
    }

    /// Validates that the mount is not currently fenced out.
    ///
    /// # Errors
    ///
    /// Returns [`VfsFsmError::FencedOut`] when fenced out.
    pub const fn check_active(&self) -> Result<(), VfsFsmError> {
        validate_vfs_mutation(
            self.fenced_out,
            self.active_fence_token,
            self.active_fence_token,
        )
    }

    /// Validates that the mount is not fenced out and matches `incoming_fence`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsFsmError::FencedOut`] or [`VfsFsmError::StaleFence`].
    pub const fn check_token(&self, incoming_fence: u64) -> Result<(), VfsFsmError> {
        validate_vfs_mutation(self.fenced_out, self.active_fence_token, incoming_fence)
    }
}

/// Events driving [`VfsFenceFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum VfsFenceEvent {
    UpdateFence { new_fence: u64 },
    FenceOut,
}

/// Pure Sans-I/O mount fence FSM embedded by `mabox-vfs` (`INV-S7`).
pub struct VfsFenceFsm;

impl PureStateMachine for VfsFenceFsm {
    type State = VfsFenceState;
    type Event = VfsFenceEvent;
    type Effect = ();
    type Error = VfsFsmError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        match *event {
            VfsFenceEvent::UpdateFence { new_fence } => {
                let updated = validate_vfs_fence_update(next.active_fence_token, new_fence)?;
                if next.fenced_out {
                    if updated <= next.active_fence_token {
                        return Err(VfsFsmError::FencedOut {
                            expected: next.active_fence_token,
                        });
                    }
                    next.fenced_out = false;
                }
                next.active_fence_token = updated;
                next.max_seen_fence_token = next.max_seen_fence_token.max(updated);
            }
            VfsFenceEvent::FenceOut => {
                next.fenced_out = true;
            }
        }
        Ok(StepOutcome {
            state: next,
            effects: Vec::new(),
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.active_fence_token < state.max_seen_fence_token {
            return Err("FenceTokenMonotonic");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Full BarrierSync Flush & Fence Verification FSM
// ---------------------------------------------------------------------------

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
                let cur_fence = VfsFenceState {
                    active_fence_token: next.active_fence,
                    max_seen_fence_token: next.max_seen_fence,
                    fenced_out: next.fenced_out,
                };
                let updated =
                    VfsFenceFsm::step(&cur_fence, &VfsFenceEvent::UpdateFence { new_fence })?.state;
                next.active_fence = updated.active_fence_token;
                next.max_seen_fence = updated.max_seen_fence_token;
                next.fenced_out = updated.fenced_out;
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
        VfsBarrierState, VfsEffect, VfsEvent, VfsFenceEvent, VfsFenceFsm, VfsFenceState, VfsFsm,
        VfsFsmError, should_clear_staged_entry_after_flush, validate_vfs_fence_update,
        validate_vfs_mutation,
    };
    use crate::fsm::{PureStateMachine, bfs_verify};

    #[test]
    fn exhaustive_bfs_vfs_fence_fsm_preserves_monotonicity() {
        let report = bfs_verify::<VfsFenceFsm, _>(
            VfsFenceState::new(1),
            |s| {
                let mut acts = vec![
                    VfsFenceEvent::FenceOut,
                    VfsFenceEvent::UpdateFence {
                        new_fence: s.active_fence_token.saturating_sub(1),
                    },
                    VfsFenceEvent::UpdateFence {
                        new_fence: s.active_fence_token,
                    },
                ];
                if s.active_fence_token < 3 {
                    acts.push(VfsFenceEvent::UpdateFence {
                        new_fence: s.active_fence_token + 1,
                    });
                }
                acts
            },
            128,
        )
        .expect("VfsFenceFsm must preserve FenceTokenMonotonic");
        assert!(!report.truncated);
        assert_eq!(report.states_explored, 6);
    }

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
    #[allow(clippy::too_many_lines)]
    fn concurrent_v2_write_during_flush_survives_v1_commit_and_fence_blocks_stale_flush() {
        // Direct VfsFenceState / VfsFenceFsm boundaries and anti-vacuity.
        let f0 = VfsFenceState::new(5);
        assert_eq!(f0.check_active(), Ok(()));
        assert_eq!(f0.check_token(5), Ok(()));
        assert_eq!(
            f0.check_token(4),
            Err(VfsFsmError::StaleFence {
                expected: 5,
                actual: 4,
            })
        );
        // Same token while active succeeds without lowering max_seen.
        let f_same = VfsFenceFsm::step(&f0, &VfsFenceEvent::UpdateFence { new_fence: 5 })
            .unwrap()
            .state;
        assert_eq!(f_same.active_fence_token, 5);
        assert_eq!(f_same.max_seen_fence_token, 5);
        // Advancing while active updates both active and max_seen.
        let f_adv = VfsFenceFsm::step(&f0, &VfsFenceEvent::UpdateFence { new_fence: 6 })
            .unwrap()
            .state;
        assert_eq!(f_adv.active_fence_token, 6);
        assert_eq!(f_adv.max_seen_fence_token, 6);
        // FenceOut rejects active/token checks and same-token unfence; strictly newer token unfences.
        let f_out = VfsFenceFsm::step(&f_adv, &VfsFenceEvent::FenceOut)
            .unwrap()
            .state;
        assert_eq!(
            f_out.check_active(),
            Err(VfsFsmError::FencedOut { expected: 6 })
        );
        assert_eq!(
            f_out.check_token(6),
            Err(VfsFsmError::FencedOut { expected: 6 })
        );
        assert_eq!(
            VfsFenceFsm::step(&f_out, &VfsFenceEvent::UpdateFence { new_fence: 6 }),
            Err(VfsFsmError::FencedOut { expected: 6 })
        );
        assert_eq!(
            VfsFenceFsm::step(&f_out, &VfsFenceEvent::UpdateFence { new_fence: 5 }),
            Err(VfsFsmError::StaleFence {
                expected: 6,
                actual: 5,
            })
        );
        let f_unfenced = VfsFenceFsm::step(&f_out, &VfsFenceEvent::UpdateFence { new_fence: 7 })
            .unwrap()
            .state;
        assert!(!f_unfenced.fenced_out);
        assert_eq!(f_unfenced.active_fence_token, 7);
        assert_eq!(f_unfenced.max_seen_fence_token, 7);
        assert!(VfsFenceFsm::check_invariants(&f_unfenced).is_ok());
        let mut bad_fence = f_unfenced;
        bad_fence.active_fence_token = 6;
        assert!(VfsFenceFsm::check_invariants(&bad_fence).is_err());

        // Direct validate_vfs_mutation & validate_vfs_fence_update boundary tests.
        assert_eq!(validate_vfs_fence_update(5, 5), Ok(5));
        assert_eq!(
            validate_vfs_fence_update(5, 4),
            Err(VfsFsmError::StaleFence {
                expected: 5,
                actual: 4,
            })
        );
        assert_eq!(validate_vfs_mutation(false, 5, 5), Ok(()));
        assert_eq!(
            validate_vfs_mutation(false, 5, 4),
            Err(VfsFsmError::StaleFence {
                expected: 5,
                actual: 4,
            })
        );
        assert_eq!(
            validate_vfs_mutation(true, 5, 5),
            Err(VfsFsmError::FencedOut { expected: 5 })
        );
        assert!(should_clear_staged_entry_after_flush(3, 3));
        assert!(!should_clear_staged_entry_after_flush(3, 4));

        // VfsFsm barrier flush + v2 survival + metadata delete + anti-vacuity invariants.
        let s0 = VfsBarrierState {
            active_fence: 5,
            max_seen_fence: 5,
            ..VfsBarrierState::default()
        };
        assert_eq!(
            VfsFsm::step(
                &s0,
                &VfsEvent::StartFlush {
                    file_key: 1,
                    fence: 5
                }
            ),
            Err(VfsFsmError::NothingStaged)
        );
        assert_eq!(
            VfsFsm::step(&s0, &VfsEvent::CommitInflightFlush),
            Err(VfsFsmError::NothingStaged)
        );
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
        // Starting a second overlapping flush while one is in flight is rejected.
        assert_eq!(
            VfsFsm::step(
                &s2,
                &VfsEvent::StartFlush {
                    file_key: 1,
                    fence: 5
                }
            ),
            Err(VfsFsmError::NothingStaged)
        );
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
        let s4_out = VfsFsm::step(&s3, &VfsEvent::CommitInflightFlush).expect("commit v1");
        assert_eq!(
            s4_out.effects,
            vec![VfsEffect::PutRemoteObject {
                file_key: 1,
                value: 10,
            }]
        );
        let s4 = s4_out.state;
        assert_eq!(s4.remote.get(&1), Some(&10));
        // v2 MUST still remain staged!
        assert_eq!(s4.staged.get(&1).map(|(v, _)| *v), Some(20));

        // Clean flush with no concurrent write clears staged entry.
        let s4_flush = VfsFsm::step(
            &s4,
            &VfsEvent::StartFlush {
                file_key: 1,
                fence: 5,
            },
        )
        .unwrap()
        .state;
        let s4_committed = VfsFsm::step(&s4_flush, &VfsEvent::CommitInflightFlush)
            .unwrap()
            .state;
        assert!(s4_committed.staged.is_empty());
        assert_eq!(s4_committed.remote.get(&1), Some(&20));

        // MutateMetadata deletes key and emits DeleteRemoteObject.
        let del_out = VfsFsm::step(
            &s4_committed,
            &VfsEvent::MutateMetadata {
                file_key: 1,
                fence: 5,
            },
        )
        .unwrap();
        assert_eq!(
            del_out.effects,
            vec![VfsEffect::DeleteRemoteObject { file_key: 1 }]
        );
        assert!(del_out.state.remote.is_empty());
        assert!(del_out.state.expected_latest.is_empty());

        // Fenced-out mount MUST reject in-flight flush commit and regressive/same fence update.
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
        let s7 = VfsFsm::step(&s6, &VfsEvent::UpdateFence { new_fence: 6 })
            .expect("unfence on newer token")
            .state;
        assert!(!s7.fenced_out);
        assert_eq!(s7.active_fence, 6);
        assert_eq!(s7.max_seen_fence, 6);

        // Anti-vacuity checks on VfsFsm::check_invariants.
        assert!(VfsFsm::check_invariants(&s4).is_ok());

        let mut bad_mono = s4.clone();
        bad_mono.active_fence = 4;
        assert!(VfsFsm::check_invariants(&bad_mono).is_err());

        let mut bad_seq = s5;
        bad_seq.inflight_flush = Some((1, 20, bad_seq.next_seq + 1, 5));
        assert!(VfsFsm::check_invariants(&bad_seq).is_err());

        let mut bad_clobber = s4;
        bad_clobber.staged.remove(&1);
        assert!(VfsFsm::check_invariants(&bad_clobber).is_err());
    }
}
