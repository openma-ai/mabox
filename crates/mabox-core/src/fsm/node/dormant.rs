//! Pure Sans-I/O Node-Local Dormant Rootfs & Wake/Quiesce Lifecycle FSM
//! (`crates/mabox-node/src/dormant_fs.rs`, ADR-014 Decision 4, `INV-S1`, `INV-S2`).

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Pure node-local lifecycle state of a tracked dormant-capable sandbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PureDormantState {
    Dormant,
    Waking,
    Running,
    Paused,
    Stopped,
}

/// Pure backing kind determining wake flush strategy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PureDormantBacking {
    Directory,
    Ext4Image,
}

/// Deterministic wake strategy selected when transitioning `Dormant -> Waking`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PureWakeStrategy {
    DirectoryDirectFlush,
    GoldenSnapshotPlusFlush,
    CleanColdBootPlusFlush,
}

/// Deterministic rejection reason returned by [`DormantLifecycleState`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DormantLifecycleError {
    StaleFence {
        expected: u64,
        actual: u64,
    },
    WakingInProgress,
    NotDormant {
        state: PureDormantState,
    },
    BackgroundProcessesActive,
    PausedCannotDirectlyDormant,
    InvalidTransition {
        from: PureDormantState,
        to: PureDormantState,
    },
}

/// Pure Sans-I/O node-local dormant/wake/quiesce state embedded inside
/// `mabox-node/src/dormant_fs.rs` (`DormantEntry`).
///
/// Guarantees by construction:
/// 1. Monotonic `fence_token >= max_seen_fence_token` across `finish_wake`,
///    `mark_resumed`, and `enter_dormant_from_running`.
/// 2. Exclusive `Waking` barrier rejects concurrent dormant file RPCs and
///    overlapping wakes (`WakingInProgress`).
/// 3. Direct `Paused -> Dormant` is strictly forbidden (`PausedCannotDirectlyDormant`)
///    and active background processes block `Running -> Dormant`.
/// 4. `Ext4Image` backings select `GoldenSnapshotPlusFlush` on first wake and
///    `CleanColdBootPlusFlush` on every subsequent wake after live execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct DormantLifecycleState {
    pub state: PureDormantState,
    pub backing: PureDormantBacking,
    pub fence_token: u64,
    pub max_seen_fence_token: u64,
    pub dirty_since_last_wake: bool,
}

impl DormantLifecycleState {
    /// Creates an initial tracked entry in [`PureDormantState::Dormant`].
    #[must_use]
    pub const fn new_dormant(backing: PureDormantBacking, fence_token: u64) -> Self {
        Self {
            state: PureDormantState::Dormant,
            backing,
            fence_token,
            max_seen_fence_token: fence_token,
            dirty_since_last_wake: false,
        }
    }

    /// Validates that a dormant file RPC or wake request targets a `Dormant`
    /// entry with the exact active `fence_token`.
    ///
    /// # Errors
    ///
    /// Returns [`DormantLifecycleError::WakingInProgress`],
    /// [`DormantLifecycleError::NotDormant`], or [`DormantLifecycleError::StaleFence`].
    pub const fn check_dormant_access(
        &self,
        fence_token: u64,
    ) -> Result<(), DormantLifecycleError> {
        if matches!(self.state, PureDormantState::Waking) {
            return Err(DormantLifecycleError::WakingInProgress);
        }
        if !matches!(self.state, PureDormantState::Dormant) {
            return Err(DormantLifecycleError::NotDormant { state: self.state });
        }
        if self.fence_token != fence_token {
            return Err(DormantLifecycleError::StaleFence {
                expected: self.fence_token,
                actual: fence_token,
            });
        }
        Ok(())
    }

    /// Selects the deterministic [`PureWakeStrategy`] for this entry's backing
    /// and dirty history.
    #[must_use]
    pub const fn select_wake_strategy(&self) -> PureWakeStrategy {
        match self.backing {
            PureDormantBacking::Directory => PureWakeStrategy::DirectoryDirectFlush,
            PureDormantBacking::Ext4Image => {
                if self.dirty_since_last_wake {
                    PureWakeStrategy::CleanColdBootPlusFlush
                } else {
                    PureWakeStrategy::GoldenSnapshotPlusFlush
                }
            }
        }
    }

    /// Acquires the exclusive `Waking` barrier (`Dormant -> Waking`).
    ///
    /// # Errors
    ///
    /// Returns [`DormantLifecycleError`] if not `Dormant` or fence mismatched.
    pub fn begin_wake(
        &mut self,
        expected_fence_token: u64,
    ) -> Result<PureWakeStrategy, DormantLifecycleError> {
        self.check_dormant_access(expected_fence_token)?;
        let strategy = self.select_wake_strategy();
        self.state = PureDormantState::Waking;
        Ok(strategy)
    }

    /// Verifies the entry is currently in [`PureDormantState::Waking`] before
    /// flushing `dormant_upper/` onto a directory rootfs.
    ///
    /// # Errors
    ///
    /// Returns [`DormantLifecycleError::InvalidTransition`] if not `Waking`.
    pub const fn verify_waking(&self) -> Result<(), DormantLifecycleError> {
        if !matches!(self.state, PureDormantState::Waking) {
            return Err(DormantLifecycleError::InvalidTransition {
                from: self.state,
                to: PureDormantState::Waking,
            });
        }
        Ok(())
    }

    /// Completes a wake (`Waking -> Running`), advancing `fence_token`
    /// monotonically and marking `Ext4Image` backings dirty.
    ///
    /// # Errors
    ///
    /// Returns [`DormantLifecycleError::InvalidTransition`] or
    /// [`DormantLifecycleError::StaleFence`].
    pub fn finish_wake(&mut self, new_fence_token: u64) -> Result<(), DormantLifecycleError> {
        if !matches!(self.state, PureDormantState::Waking) {
            return Err(DormantLifecycleError::InvalidTransition {
                from: self.state,
                to: PureDormantState::Running,
            });
        }
        if new_fence_token < self.fence_token {
            return Err(DormantLifecycleError::StaleFence {
                expected: self.fence_token,
                actual: new_fence_token,
            });
        }
        if matches!(self.backing, PureDormantBacking::Ext4Image) {
            self.dirty_since_last_wake = true;
        }
        self.fence_token = new_fence_token;
        self.max_seen_fence_token = self.max_seen_fence_token.max(new_fence_token);
        self.state = PureDormantState::Running;
        Ok(())
    }

    /// Rolls back a failed wake (`Waking -> Dormant`).
    ///
    /// # Errors
    ///
    /// Returns [`DormantLifecycleError::InvalidTransition`] if not `Waking`.
    pub fn abort_wake(&mut self) -> Result<(), DormantLifecycleError> {
        if !matches!(self.state, PureDormantState::Waking) {
            return Err(DormantLifecycleError::InvalidTransition {
                from: self.state,
                to: PureDormantState::Dormant,
            });
        }
        self.state = PureDormantState::Dormant;
        Ok(())
    }

    /// Marks a `Running` sandbox `Paused`.
    ///
    /// # Errors
    ///
    /// Returns [`DormantLifecycleError::InvalidTransition`] if not `Running`.
    pub fn mark_paused(&mut self) -> Result<(), DormantLifecycleError> {
        if !matches!(self.state, PureDormantState::Running) {
            return Err(DormantLifecycleError::InvalidTransition {
                from: self.state,
                to: PureDormantState::Paused,
            });
        }
        self.state = PureDormantState::Paused;
        Ok(())
    }

    /// Resumes a `Paused` sandbox to `Running` with monotonic `new_fence_token`.
    ///
    /// # Errors
    ///
    /// Returns [`DormantLifecycleError::InvalidTransition`] or
    /// [`DormantLifecycleError::StaleFence`].
    pub fn mark_resumed(&mut self, new_fence_token: u64) -> Result<(), DormantLifecycleError> {
        if !matches!(self.state, PureDormantState::Paused) {
            return Err(DormantLifecycleError::InvalidTransition {
                from: self.state,
                to: PureDormantState::Running,
            });
        }
        if new_fence_token < self.fence_token {
            return Err(DormantLifecycleError::StaleFence {
                expected: self.fence_token,
                actual: new_fence_token,
            });
        }
        self.fence_token = new_fence_token;
        self.max_seen_fence_token = self.max_seen_fence_token.max(new_fence_token);
        self.state = PureDormantState::Running;
        Ok(())
    }

    /// Quiesces a `Running` sandbox back to `Dormant`, enforcing:
    /// - `Paused -> Dormant` forbidden (`PausedCannotDirectlyDormant`)
    /// - active background processes forbidden (`BackgroundProcessesActive`)
    /// - monotonic `new_fence_token >= fence_token` (`StaleFence`).
    ///
    /// # Errors
    ///
    /// Returns [`DormantLifecycleError`] when any invariant would be violated.
    pub fn enter_dormant_from_running(
        &mut self,
        new_fence_token: u64,
        has_background_processes: bool,
    ) -> Result<(), DormantLifecycleError> {
        if matches!(self.state, PureDormantState::Paused) {
            return Err(DormantLifecycleError::PausedCannotDirectlyDormant);
        }
        if !matches!(self.state, PureDormantState::Running) {
            return Err(DormantLifecycleError::InvalidTransition {
                from: self.state,
                to: PureDormantState::Dormant,
            });
        }
        if has_background_processes {
            return Err(DormantLifecycleError::BackgroundProcessesActive);
        }
        if new_fence_token < self.fence_token {
            return Err(DormantLifecycleError::StaleFence {
                expected: self.fence_token,
                actual: new_fence_token,
            });
        }
        self.fence_token = new_fence_token;
        self.max_seen_fence_token = self.max_seen_fence_token.max(new_fence_token);
        self.state = PureDormantState::Dormant;
        Ok(())
    }

    /// Verifies fence monotonicity and backing-specific dirty flag consistency.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name on state corruption.
    pub const fn check_invariants(&self) -> Result<(), &'static str> {
        if self.fence_token < self.max_seen_fence_token {
            return Err("DormantFenceMonotonic");
        }
        if matches!(self.backing, PureDormantBacking::Directory) && self.dirty_since_last_wake {
            return Err("DirectoryBackingNeverMarkedExt4Dirty");
        }
        Ok(())
    }
}

/// Input events driving [`DormantLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DormantLifecycleEvent {
    CheckAccess {
        fence_token: u64,
    },
    BeginWake {
        expected_fence_token: u64,
    },
    FinishWake {
        new_fence_token: u64,
    },
    AbortWake,
    MarkPaused,
    MarkResumed {
        new_fence_token: u64,
    },
    EnterDormant {
        new_fence_token: u64,
        has_background_processes: bool,
    },
}

/// Declarative side-effects emitted by [`DormantLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DormantLifecycleEffect {
    ExecuteWakeStrategy(PureWakeStrategy),
}

/// Pure Sans-I/O node-local dormant/wake lifecycle state machine (`INV-S1`, `INV-S2`).
pub struct DormantLifecycleFsm;

impl PureStateMachine for DormantLifecycleFsm {
    type State = DormantLifecycleState;
    type Event = DormantLifecycleEvent;
    type Effect = DormantLifecycleEffect;
    type Error = DormantLifecycleError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            DormantLifecycleEvent::CheckAccess { fence_token } => {
                next.check_dormant_access(fence_token)?;
            }
            DormantLifecycleEvent::BeginWake {
                expected_fence_token,
            } => {
                let strategy = next.begin_wake(expected_fence_token)?;
                effects.push(DormantLifecycleEffect::ExecuteWakeStrategy(strategy));
            }
            DormantLifecycleEvent::FinishWake { new_fence_token } => {
                next.finish_wake(new_fence_token)?;
            }
            DormantLifecycleEvent::AbortWake => {
                next.abort_wake()?;
            }
            DormantLifecycleEvent::MarkPaused => {
                next.mark_paused()?;
            }
            DormantLifecycleEvent::MarkResumed { new_fence_token } => {
                next.mark_resumed(new_fence_token)?;
            }
            DormantLifecycleEvent::EnterDormant {
                new_fence_token,
                has_background_processes,
            } => {
                next.enter_dormant_from_running(new_fence_token, has_background_processes)?;
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        state.check_invariants()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dormant_lifecycle_fsm_exhaustive_bfs_and_all_guard_boundaries() {
        for backing in [PureDormantBacking::Directory, PureDormantBacking::Ext4Image] {
            let init = DormantLifecycleState::new_dormant(backing, 1);
            let report = bfs_verify::<DormantLifecycleFsm, _>(
                init,
                |s| {
                    let mut evs = vec![
                        DormantLifecycleEvent::CheckAccess {
                            fence_token: s.fence_token,
                        },
                        DormantLifecycleEvent::CheckAccess {
                            fence_token: s.fence_token.saturating_sub(1),
                        },
                        DormantLifecycleEvent::BeginWake {
                            expected_fence_token: s.fence_token,
                        },
                        DormantLifecycleEvent::AbortWake,
                        DormantLifecycleEvent::MarkPaused,
                        DormantLifecycleEvent::FinishWake {
                            new_fence_token: s.fence_token.saturating_sub(1),
                        },
                        DormantLifecycleEvent::MarkResumed {
                            new_fence_token: s.fence_token.saturating_sub(1),
                        },
                        DormantLifecycleEvent::EnterDormant {
                            new_fence_token: s.fence_token.saturating_sub(1),
                            has_background_processes: false,
                        },
                        DormantLifecycleEvent::EnterDormant {
                            new_fence_token: s.fence_token,
                            has_background_processes: true,
                        },
                    ];
                    if s.fence_token < 3 {
                        let next_f = s.fence_token + 1;
                        evs.push(DormantLifecycleEvent::FinishWake {
                            new_fence_token: next_f,
                        });
                        evs.push(DormantLifecycleEvent::MarkResumed {
                            new_fence_token: next_f,
                        });
                        evs.push(DormantLifecycleEvent::EnterDormant {
                            new_fence_token: next_f,
                            has_background_processes: false,
                        });
                    }
                    evs
                },
                512,
            )
            .expect("DormantLifecycleFsm must uphold monotonicity and lifecycle invariants");
            assert!(!report.truncated);
            assert!(report.states_explored >= 8);
        }

        // Directory backing strategy and abort/finish wake transitions.
        let mut dir = DormantLifecycleState::new_dormant(PureDormantBacking::Directory, 5);
        assert_eq!(dir.check_dormant_access(5), Ok(()));
        assert_eq!(
            dir.check_dormant_access(4),
            Err(DormantLifecycleError::StaleFence {
                expected: 5,
                actual: 4,
            })
        );
        assert_eq!(
            dir.verify_waking(),
            Err(DormantLifecycleError::InvalidTransition {
                from: PureDormantState::Dormant,
                to: PureDormantState::Waking,
            })
        );
        assert_eq!(
            dir.begin_wake(5),
            Ok(PureWakeStrategy::DirectoryDirectFlush)
        );
        assert_eq!(dir.verify_waking(), Ok(()));
        assert_eq!(
            dir.check_dormant_access(5),
            Err(DormantLifecycleError::WakingInProgress)
        );
        assert_eq!(dir.abort_wake(), Ok(()));
        assert_eq!(
            dir.abort_wake(),
            Err(DormantLifecycleError::InvalidTransition {
                from: PureDormantState::Dormant,
                to: PureDormantState::Dormant,
            })
        );
        assert_eq!(
            dir.finish_wake(6),
            Err(DormantLifecycleError::InvalidTransition {
                from: PureDormantState::Dormant,
                to: PureDormantState::Running,
            })
        );
        assert_eq!(
            dir.begin_wake(5),
            Ok(PureWakeStrategy::DirectoryDirectFlush)
        );
        assert_eq!(
            dir.finish_wake(4),
            Err(DormantLifecycleError::StaleFence {
                expected: 5,
                actual: 4,
            })
        );
        assert_eq!(dir.finish_wake(5), Ok(()));
        assert!(!dir.dirty_since_last_wake);
        assert_eq!(
            dir.check_dormant_access(5),
            Err(DormantLifecycleError::NotDormant {
                state: PureDormantState::Running,
            })
        );

        // Ext4 backing: 1st wake GoldenSnapshotPlusFlush, 2nd wake CleanColdBootPlusFlush,
        // Paused -> Dormant forbidden, background processes blocked, stale fence on EnterDormant blocked.
        let mut ext4 = DormantLifecycleState::new_dormant(PureDormantBacking::Ext4Image, 1);
        let wake1 = DormantLifecycleFsm::step(
            &ext4,
            &DormantLifecycleEvent::BeginWake {
                expected_fence_token: 1,
            },
        )
        .unwrap();
        assert_eq!(
            wake1.effects,
            vec![DormantLifecycleEffect::ExecuteWakeStrategy(
                PureWakeStrategy::GoldenSnapshotPlusFlush
            )]
        );
        ext4 = DormantLifecycleFsm::step(
            &wake1.state,
            &DormantLifecycleEvent::FinishWake { new_fence_token: 2 },
        )
        .unwrap()
        .state;
        assert!(ext4.dirty_since_last_wake);
        assert_eq!(
            ext4.enter_dormant_from_running(2, true),
            Err(DormantLifecycleError::BackgroundProcessesActive)
        );
        assert_eq!(
            ext4.enter_dormant_from_running(1, false),
            Err(DormantLifecycleError::StaleFence {
                expected: 2,
                actual: 1,
            })
        );
        assert_eq!(ext4.mark_paused(), Ok(()));
        assert_eq!(
            ext4.mark_paused(),
            Err(DormantLifecycleError::InvalidTransition {
                from: PureDormantState::Paused,
                to: PureDormantState::Paused,
            })
        );
        assert_eq!(
            ext4.enter_dormant_from_running(3, false),
            Err(DormantLifecycleError::PausedCannotDirectlyDormant)
        );
        assert_eq!(
            ext4.mark_resumed(1),
            Err(DormantLifecycleError::StaleFence {
                expected: 2,
                actual: 1,
            })
        );
        assert_eq!(ext4.mark_resumed(2), Ok(()));
        assert_eq!(
            ext4.mark_resumed(3),
            Err(DormantLifecycleError::InvalidTransition {
                from: PureDormantState::Running,
                to: PureDormantState::Running,
            })
        );
        // Equal fence_token on enter_dormant_from_running MUST be accepted (`<`, not `<=`).
        assert_eq!(ext4.enter_dormant_from_running(2, false), Ok(()));
        assert_eq!(
            ext4.enter_dormant_from_running(4, false),
            Err(DormantLifecycleError::InvalidTransition {
                from: PureDormantState::Dormant,
                to: PureDormantState::Dormant,
            })
        );
        assert_eq!(
            ext4.begin_wake(2),
            Ok(PureWakeStrategy::CleanColdBootPlusFlush)
        );

        // Anti-vacuity checks on both invariants via DormantLifecycleFsm.
        let mut bad_fence = ext4;
        bad_fence.fence_token = 0;
        assert_eq!(
            DormantLifecycleFsm::check_invariants(&bad_fence),
            Err("DormantFenceMonotonic")
        );

        let mut bad_dir = dir;
        bad_dir.dirty_since_last_wake = true;
        assert_eq!(
            DormantLifecycleFsm::check_invariants(&bad_dir),
            Err("DirectoryBackingNeverMarkedExt4Dirty")
        );
    }
}
