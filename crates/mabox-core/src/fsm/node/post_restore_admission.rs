//! Pure Sans-I/O Post-Restore Entropy & Clock Admission Barrier FSM
//! (`formal/ilvm/post_restore_admission.ilvm`, Issue `#104`, `INV-S31`, `INV-S32`, `INV-S33`).
//!
//! Guarantees by construction that no microVM restored from a snapshot, cloned
//! across sibling forks, or resumed from a paused snapshot admits user `exec`
//! traffic until:
//! 1. The host supplies a fresh, non-reused `>= 32`-byte (256-bit) OS CSPRNG
//!    entropy seed and valid wall-clock timestamp for the current monotonic
//!    `instance_epoch`.
//! 2. The guest completes `Payload::PostRestoreHandshake` (mixing the host seed
//!    into `/dev/urandom`, issuing `RNDRESEEDCRNG`, and syncing `CLOCK_REALTIME`)
//!    and returns `Payload::PostRestoreAck { entropy_mixed: true, .. }` matching
//!    the active `instance_epoch`.
//! 3. Any handshake transport error, timeout, stale-epoch acknowledgment, or
//!    unmixed-entropy reply fails closed into [`PostRestoreAdmissionPhase::Quarantined`].

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Minimum host CSPRNG entropy seed length in bytes (256 bits) required before
/// admitting a restored or forked microVM (`INV-S31`).
pub const MIN_POST_RESTORE_ENTROPY_BYTES: usize = 32;

/// Admission phase for one microVM instance across cold boot, snapshot restore,
/// sibling fork, and pause/resume boundaries.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum PostRestoreAdmissionPhase {
    /// Fresh cold-booted microVM (never restored from a snapshot).
    #[default]
    FreshBoot,
    /// Restored, forked, or resumed microVM awaiting synchronous
    /// `PostRestoreHandshake` before any user `exec` may run.
    RestoredPending,
    /// Host has dispatched a valid `PostRestoreHandshake` for `instance_epoch`
    /// and is awaiting the matching `PostRestoreAck`.
    HandshakeInFlight,
    /// Guest confirmed fresh entropy mix + clock sync for `instance_epoch`;
    /// user `exec` admission is permitted.
    Admitted,
    /// Handshake failed, timed out, returned `entropy_mixed == false`, or
    /// mismatched `instance_epoch`. Fail-closed: `exec` is rejected until an
    /// explicit fresh restore/resume handshake succeeds or the VM is destroyed.
    Quarantined,
}

/// Pure rejection error returned by [`PostRestoreAdmissionFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PostRestoreAdmissionError {
    /// `begin_handshake` was called outside `RestoredPending`.
    InvalidPhaseForHandshake(PostRestoreAdmissionPhase),
    /// `complete_handshake` was called outside `HandshakeInFlight`.
    NoHandshakeInFlight(PostRestoreAdmissionPhase),
    /// Host supplied fewer than [`MIN_POST_RESTORE_ENTROPY_BYTES`] bytes.
    InsufficientEntropySeed { provided_bytes: usize },
    /// Host supplied a zero or previously used seed fingerprint for this instance.
    DuplicateOrZeroEntropySeed,
    /// Host supplied a non-positive wall-clock timestamp.
    InvalidClockTimestamp,
    /// Guest acknowledged a different `instance_epoch` than expected.
    StaleEpochAck { expected: u64, received: u64 },
    /// Guest failed to confirm `entropy_mixed == true` (or clock sync when required).
    HandshakeRejectedByGuest {
        clock_synced: bool,
        entropy_mixed: bool,
    },
    /// User `exec` attempted while replica is unreseeded or quarantined.
    ExecBlocked { phase: PostRestoreAdmissionPhase },
}

/// Pure dispatch plan returned when [`PostRestoreAdmissionFsm::begin_handshake`]
/// accepts a fresh seed and transitions to `HandshakeInFlight`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PostRestoreHandshakePlan {
    pub instance_epoch: u64,
    pub is_fork_or_clone: bool,
    pub seed_bytes: usize,
    pub seed_fingerprint: u64,
    pub clock_unix_ms: u64,
}

/// Pure Sans-I/O state machine enforcing the post-restore entropy and clock
/// admission barrier (`INV-S31`, `INV-S32`, `INV-S33`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PostRestoreAdmissionFsm {
    phase: PostRestoreAdmissionPhase,
    instance_epoch: u64,
    is_fork_or_clone: bool,
    require_clock_sync: bool,
    last_seed_fingerprint: Option<u64>,
    last_entropy_bytes: usize,
    last_clock_synced: bool,
    last_entropy_mixed: bool,
}

impl Default for PostRestoreAdmissionFsm {
    fn default() -> Self {
        Self::new_fresh_boot()
    }
}

impl PostRestoreAdmissionFsm {
    /// Creates an admission FSM for a cold-booted microVM (immediately admitted).
    #[must_use]
    pub const fn new_fresh_boot() -> Self {
        Self {
            phase: PostRestoreAdmissionPhase::FreshBoot,
            instance_epoch: 0,
            is_fork_or_clone: false,
            require_clock_sync: false,
            last_seed_fingerprint: None,
            last_entropy_bytes: 0,
            last_clock_synced: false,
            last_entropy_mixed: false,
        }
    }

    /// Creates an admission FSM for a microVM restored or forked from a memory
    /// snapshot (`RestoredPending`: user `exec` blocked until reseed completes).
    #[must_use]
    pub const fn new_restored(
        is_fork_or_clone: bool,
        initial_epoch: u64,
        require_clock_sync: bool,
    ) -> Self {
        Self {
            phase: PostRestoreAdmissionPhase::RestoredPending,
            instance_epoch: if initial_epoch == 0 { 1 } else { initial_epoch },
            is_fork_or_clone,
            require_clock_sync,
            last_seed_fingerprint: None,
            last_entropy_bytes: 0,
            last_clock_synced: false,
            last_entropy_mixed: false,
        }
    }

    /// Current admission phase.
    #[must_use]
    pub const fn phase(&self) -> PostRestoreAdmissionPhase {
        self.phase
    }

    /// Current monotonic restore/resume epoch.
    #[must_use]
    pub const fn instance_epoch(&self) -> u64 {
        self.instance_epoch
    }

    /// Returns `true` iff this instance was restored/forked across a snapshot boundary.
    #[must_use]
    pub const fn is_fork_or_clone(&self) -> bool {
        self.is_fork_or_clone
    }

    /// Returns `true` iff user `exec` / workload admission is currently allowed (`INV-S31`).
    #[must_use]
    pub const fn can_admit_exec(&self) -> bool {
        matches!(
            self.phase,
            PostRestoreAdmissionPhase::FreshBoot | PostRestoreAdmissionPhase::Admitted
        )
    }

    /// Checks whether user `exec` may proceed, returning `Err(ExecBlocked)` if
    /// the microVM is awaiting reseed or quarantined (`INV-S31`, `INV-S33`).
    ///
    /// # Errors
    ///
    /// Returns [`PostRestoreAdmissionError::ExecBlocked`] when `phase` is not
    /// `FreshBoot` or `Admitted`.
    pub const fn check_exec_admission(&self) -> Result<(), PostRestoreAdmissionError> {
        if self.can_admit_exec() {
            Ok(())
        } else {
            Err(PostRestoreAdmissionError::ExecBlocked { phase: self.phase })
        }
    }

    /// Marks the start of a new resume or re-restore epoch, re-arming the
    /// barrier into `RestoredPending` so fresh entropy and clock sync MUST
    /// succeed before the next user `exec`.
    pub const fn enter_pending_reseed(&mut self, is_fork_or_clone: bool, require_clock_sync: bool) {
        self.instance_epoch = self.instance_epoch.saturating_add(1);
        self.is_fork_or_clone = is_fork_or_clone;
        self.require_clock_sync = require_clock_sync;
        self.last_clock_synced = false;
        self.last_entropy_mixed = false;
        self.phase = PostRestoreAdmissionPhase::RestoredPending;
    }

    /// Validates a host-generated CSPRNG seed and wall clock, transitioning
    /// `RestoredPending` -> `HandshakeInFlight` (`INV-S31`, `INV-S32`).
    ///
    /// # Errors
    ///
    /// Returns an error if the FSM is not in `RestoredPending`, the seed has
    /// fewer than 32 bytes, the fingerprint is zero or collides with the prior
    /// seed, or `clock_unix_ms == 0`.
    pub fn begin_handshake(
        &mut self,
        seed_bytes: usize,
        seed_fingerprint: u64,
        clock_unix_ms: u64,
    ) -> Result<PostRestoreHandshakePlan, PostRestoreAdmissionError> {
        if self.phase != PostRestoreAdmissionPhase::RestoredPending {
            return Err(PostRestoreAdmissionError::InvalidPhaseForHandshake(
                self.phase,
            ));
        }
        if seed_bytes < MIN_POST_RESTORE_ENTROPY_BYTES {
            return Err(PostRestoreAdmissionError::InsufficientEntropySeed {
                provided_bytes: seed_bytes,
            });
        }
        if seed_fingerprint == 0 || self.last_seed_fingerprint == Some(seed_fingerprint) {
            return Err(PostRestoreAdmissionError::DuplicateOrZeroEntropySeed);
        }
        if clock_unix_ms == 0 {
            return Err(PostRestoreAdmissionError::InvalidClockTimestamp);
        }

        self.phase = PostRestoreAdmissionPhase::HandshakeInFlight;
        self.last_seed_fingerprint = Some(seed_fingerprint);
        self.last_entropy_bytes = seed_bytes;
        Ok(PostRestoreHandshakePlan {
            instance_epoch: self.instance_epoch,
            is_fork_or_clone: self.is_fork_or_clone,
            seed_bytes,
            seed_fingerprint,
            clock_unix_ms,
        })
    }

    /// Completes an in-flight `PostRestoreHandshake` using the guest's
    /// `PostRestoreAck` (`INV-S31`, `INV-S33`).
    ///
    /// Fails closed to `Quarantined` if the epoch mismatches, `entropy_mixed`
    /// is `false`, or required clock sync failed.
    ///
    /// # Errors
    ///
    /// Returns [`PostRestoreAdmissionError`] when no handshake is in flight,
    /// the epoch is stale, or the guest did not confirm entropy mixing / clock sync.
    pub fn complete_handshake(
        &mut self,
        ack_epoch: u64,
        clock_synced: bool,
        entropy_mixed: bool,
    ) -> Result<PostRestoreAdmissionPhase, PostRestoreAdmissionError> {
        if self.phase != PostRestoreAdmissionPhase::HandshakeInFlight {
            return Err(PostRestoreAdmissionError::NoHandshakeInFlight(self.phase));
        }
        if ack_epoch != self.instance_epoch {
            self.phase = PostRestoreAdmissionPhase::Quarantined;
            return Err(PostRestoreAdmissionError::StaleEpochAck {
                expected: self.instance_epoch,
                received: ack_epoch,
            });
        }
        self.last_clock_synced = clock_synced;
        self.last_entropy_mixed = entropy_mixed;

        let clock_ok = !self.require_clock_sync || clock_synced;
        if entropy_mixed && clock_ok && self.last_entropy_bytes >= MIN_POST_RESTORE_ENTROPY_BYTES {
            self.phase = PostRestoreAdmissionPhase::Admitted;
            Ok(self.phase)
        } else {
            self.phase = PostRestoreAdmissionPhase::Quarantined;
            Err(PostRestoreAdmissionError::HandshakeRejectedByGuest {
                clock_synced,
                entropy_mixed,
            })
        }
    }

    /// Fails closed into `Quarantined` when transport, timeout, or protocol
    /// errors prevent confirming post-restore entropy reseed (`INV-S33`).
    pub const fn fail_handshake(&mut self) {
        self.last_clock_synced = false;
        self.last_entropy_mixed = false;
        self.phase = PostRestoreAdmissionPhase::Quarantined;
    }

    /// Verifies all universal safety invariants on this state (`INV-S31`..`INV-S33`).
    ///
    /// # Errors
    ///
    /// Returns the violated invariant label when any invariant does not hold.
    pub const fn check_invariants(&self) -> Result<(), &'static str> {
        if matches!(self.phase, PostRestoreAdmissionPhase::Admitted) {
            if !self.last_entropy_mixed {
                return Err("INV-S31: admitted without confirmed entropy_mixed");
            }
            if self.last_entropy_bytes < MIN_POST_RESTORE_ENTROPY_BYTES {
                return Err("INV-S31: admitted with under-sized entropy seed");
            }
            if self.require_clock_sync && !self.last_clock_synced {
                return Err("INV-S31: admitted without required guest clock sync");
            }
            if self.last_seed_fingerprint.is_none() {
                return Err("INV-S32: admitted without recorded seed fingerprint");
            }
        }
        Ok(())
    }
}

/// Command event for [`PureStateMachine`] exhaustive BFS verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PostRestoreAdmissionEvent {
    EnterPendingReseed {
        is_fork_or_clone: bool,
        require_clock_sync: bool,
    },
    BeginHandshake {
        seed_bytes: usize,
        seed_fingerprint: u64,
        clock_unix_ms: u64,
    },
    CompleteHandshake {
        ack_epoch: u64,
        clock_synced: bool,
        entropy_mixed: bool,
    },
    FailHandshake,
    CheckExec,
}

/// Pure side-effect intent emitted by [`PostRestoreAdmissionMachine::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PostRestoreAdmissionEffect {
    PendingReseed { epoch: u64 },
    HandshakeDispatched(PostRestoreHandshakePlan),
    Admitted { epoch: u64 },
    Quarantined { epoch: u64 },
    ExecAllowed,
}

/// Zero-sized [`PureStateMachine`] adapter for [`PostRestoreAdmissionFsm`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PostRestoreAdmissionMachine;

impl PureStateMachine for PostRestoreAdmissionMachine {
    type State = PostRestoreAdmissionFsm;
    type Event = PostRestoreAdmissionEvent;
    type Effect = PostRestoreAdmissionEffect;
    type Error = PostRestoreAdmissionError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        match *event {
            PostRestoreAdmissionEvent::EnterPendingReseed {
                is_fork_or_clone,
                require_clock_sync,
            } => {
                next.enter_pending_reseed(is_fork_or_clone, require_clock_sync);
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PostRestoreAdmissionEffect::PendingReseed {
                        epoch: next.instance_epoch(),
                    }],
                })
            }
            PostRestoreAdmissionEvent::BeginHandshake {
                seed_bytes,
                seed_fingerprint,
                clock_unix_ms,
            } => {
                let plan = next.begin_handshake(seed_bytes, seed_fingerprint, clock_unix_ms)?;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PostRestoreAdmissionEffect::HandshakeDispatched(plan)],
                })
            }
            PostRestoreAdmissionEvent::CompleteHandshake {
                ack_epoch,
                clock_synced,
                entropy_mixed,
            } => {
                next.complete_handshake(ack_epoch, clock_synced, entropy_mixed)?;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PostRestoreAdmissionEffect::Admitted {
                        epoch: next.instance_epoch(),
                    }],
                })
            }
            PostRestoreAdmissionEvent::FailHandshake => {
                next.fail_handshake();
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PostRestoreAdmissionEffect::Quarantined {
                        epoch: next.instance_epoch(),
                    }],
                })
            }
            PostRestoreAdmissionEvent::CheckExec => {
                next.check_exec_admission()?;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PostRestoreAdmissionEffect::ExecAllowed],
                })
            }
        }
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
    fn fresh_boot_admits_exec_and_rearms_on_pause_resume() {
        let mut fsm = PostRestoreAdmissionFsm::default();
        assert_eq!(fsm.phase(), PostRestoreAdmissionPhase::FreshBoot);
        assert_eq!(fsm.instance_epoch(), 0);
        assert!(!fsm.is_fork_or_clone());
        assert!(fsm.can_admit_exec());
        assert_eq!(fsm.check_exec_admission(), Ok(()));
        assert_eq!(fsm.check_invariants(), Ok(()));

        fsm.enter_pending_reseed(false, true);
        assert_eq!(fsm.phase(), PostRestoreAdmissionPhase::RestoredPending);
        assert_eq!(fsm.instance_epoch(), 1);
        assert!(!fsm.can_admit_exec());
        assert_eq!(
            fsm.check_exec_admission(),
            Err(PostRestoreAdmissionError::ExecBlocked {
                phase: PostRestoreAdmissionPhase::RestoredPending
            })
        );
    }

    #[test]
    fn restored_replica_requires_valid_32_byte_seed_and_matching_epoch_ack() {
        let mut fsm = PostRestoreAdmissionFsm::new_restored(true, 0, true);
        assert_eq!(fsm.instance_epoch(), 1);
        assert!(fsm.is_fork_or_clone());
        assert!(!fsm.can_admit_exec());

        assert_eq!(
            fsm.begin_handshake(31, 0x1111, 1_700_000_000_000),
            Err(PostRestoreAdmissionError::InsufficientEntropySeed { provided_bytes: 31 })
        );
        assert_eq!(
            fsm.begin_handshake(32, 0, 1_700_000_000_000),
            Err(PostRestoreAdmissionError::DuplicateOrZeroEntropySeed)
        );
        assert_eq!(
            fsm.begin_handshake(32, 0x1111, 0),
            Err(PostRestoreAdmissionError::InvalidClockTimestamp)
        );
        assert_eq!(
            fsm.complete_handshake(1, true, true),
            Err(PostRestoreAdmissionError::NoHandshakeInFlight(
                PostRestoreAdmissionPhase::RestoredPending
            ))
        );

        let plan = fsm
            .begin_handshake(32, 0x1111, 1_700_000_000_000)
            .expect("32-byte seed should dispatch");
        assert_eq!(plan.instance_epoch, 1);
        assert!(plan.is_fork_or_clone);
        assert_eq!(plan.seed_bytes, 32);
        assert_eq!(plan.seed_fingerprint, 0x1111);
        assert_eq!(plan.clock_unix_ms, 1_700_000_000_000);
        assert_eq!(fsm.phase(), PostRestoreAdmissionPhase::HandshakeInFlight);
        assert!(!fsm.can_admit_exec());

        assert_eq!(
            fsm.begin_handshake(32, 0x2222, 1_700_000_000_001),
            Err(PostRestoreAdmissionError::InvalidPhaseForHandshake(
                PostRestoreAdmissionPhase::HandshakeInFlight
            ))
        );

        let phase = fsm
            .complete_handshake(1, true, true)
            .expect("matching ack should admit");
        assert_eq!(phase, PostRestoreAdmissionPhase::Admitted);
        assert!(fsm.can_admit_exec());
        assert_eq!(fsm.check_exec_admission(), Ok(()));
        assert_eq!(fsm.check_invariants(), Ok(()));

        // Next resume epoch rejects duplicate seed fingerprint (INV-S32).
        fsm.enter_pending_reseed(false, false);
        assert_eq!(fsm.instance_epoch(), 2);
        assert_eq!(
            fsm.begin_handshake(32, 0x1111, 1_700_000_000_100),
            Err(PostRestoreAdmissionError::DuplicateOrZeroEntropySeed)
        );
        let plan2 = fsm
            .begin_handshake(64, 0x2222, 1_700_000_000_100)
            .expect("distinct seed should succeed");
        assert_eq!(plan2.instance_epoch, 2);
        assert_eq!(
            fsm.complete_handshake(2, false, true),
            Ok(PostRestoreAdmissionPhase::Admitted)
        );
        assert_eq!(fsm.check_invariants(), Ok(()));
    }

    #[test]
    fn handshake_failures_and_stale_epochs_fail_closed_to_quarantined() {
        let mut stale = PostRestoreAdmissionFsm::new_restored(true, 5, true);
        assert_eq!(stale.instance_epoch(), 5);
        stale.begin_handshake(32, 0xaaaa, 100).unwrap();
        assert_eq!(
            stale.complete_handshake(4, true, true),
            Err(PostRestoreAdmissionError::StaleEpochAck {
                expected: 5,
                received: 4
            })
        );
        assert_eq!(stale.phase(), PostRestoreAdmissionPhase::Quarantined);
        assert!(!stale.can_admit_exec());

        let mut no_entropy = PostRestoreAdmissionFsm::new_restored(true, 2, false);
        no_entropy.begin_handshake(32, 0xbbbb, 100).unwrap();
        assert_eq!(
            no_entropy.complete_handshake(2, true, false),
            Err(PostRestoreAdmissionError::HandshakeRejectedByGuest {
                clock_synced: true,
                entropy_mixed: false
            })
        );
        assert_eq!(no_entropy.phase(), PostRestoreAdmissionPhase::Quarantined);
        assert!(!no_entropy.can_admit_exec());

        let mut no_clock = PostRestoreAdmissionFsm::new_restored(false, 3, true);
        no_clock.begin_handshake(32, 0xcccc, 100).unwrap();
        assert_eq!(
            no_clock.complete_handshake(3, false, true),
            Err(PostRestoreAdmissionError::HandshakeRejectedByGuest {
                clock_synced: false,
                entropy_mixed: true
            })
        );
        assert_eq!(no_clock.phase(), PostRestoreAdmissionPhase::Quarantined);

        let mut err_fsm = PostRestoreAdmissionFsm::new_restored(true, 1, true);
        err_fsm.begin_handshake(32, 0xdddd, 100).unwrap();
        err_fsm.fail_handshake();
        assert_eq!(err_fsm.phase(), PostRestoreAdmissionPhase::Quarantined);
        assert_eq!(
            err_fsm.check_exec_admission(),
            Err(PostRestoreAdmissionError::ExecBlocked {
                phase: PostRestoreAdmissionPhase::Quarantined
            })
        );
    }

    #[test]
    fn bfs_exhaustively_verifies_post_restore_admission_invariants() {
        let init = PostRestoreAdmissionFsm::new_restored(true, 1, true);
        let events = vec![
            PostRestoreAdmissionEvent::CheckExec,
            PostRestoreAdmissionEvent::BeginHandshake {
                seed_bytes: 16,
                seed_fingerprint: 1,
                clock_unix_ms: 1000,
            },
            PostRestoreAdmissionEvent::BeginHandshake {
                seed_bytes: 32,
                seed_fingerprint: 0,
                clock_unix_ms: 1000,
            },
            PostRestoreAdmissionEvent::BeginHandshake {
                seed_bytes: 32,
                seed_fingerprint: 1,
                clock_unix_ms: 0,
            },
            PostRestoreAdmissionEvent::BeginHandshake {
                seed_bytes: 32,
                seed_fingerprint: 1,
                clock_unix_ms: 1000,
            },
            PostRestoreAdmissionEvent::BeginHandshake {
                seed_bytes: 32,
                seed_fingerprint: 2,
                clock_unix_ms: 2000,
            },
            PostRestoreAdmissionEvent::CompleteHandshake {
                ack_epoch: 1,
                clock_synced: true,
                entropy_mixed: true,
            },
            PostRestoreAdmissionEvent::CompleteHandshake {
                ack_epoch: 1,
                clock_synced: false,
                entropy_mixed: true,
            },
            PostRestoreAdmissionEvent::CompleteHandshake {
                ack_epoch: 1,
                clock_synced: true,
                entropy_mixed: false,
            },
            PostRestoreAdmissionEvent::CompleteHandshake {
                ack_epoch: 2,
                clock_synced: true,
                entropy_mixed: true,
            },
            PostRestoreAdmissionEvent::FailHandshake,
            PostRestoreAdmissionEvent::EnterPendingReseed {
                is_fork_or_clone: false,
                require_clock_sync: false,
            },
        ];

        let report = bfs_verify::<PostRestoreAdmissionMachine, _>(
            init,
            |state| {
                let mut list = events.clone();
                if state.instance_epoch() >= 3 {
                    list.retain(|ev| {
                        !matches!(ev, PostRestoreAdmissionEvent::EnterPendingReseed { .. })
                    });
                }
                list
            },
            2_000,
        )
        .expect("all safety invariants must hold across BFS state space");
        assert!(report.states_explored >= 10);
        assert!(report.transitions_checked >= 50);
        assert!(report.rejected_transitions >= 20);
        assert!(!report.truncated);
    }

    #[test]
    fn check_invariants_rejects_corrupted_admitted_states() {
        let mut base = PostRestoreAdmissionFsm::new_restored(true, 1, true);
        base.begin_handshake(32, 0xfeed, 1_700_000_000_000)
            .expect("begin handshake");
        base.complete_handshake(1, true, true)
            .expect("complete handshake");
        assert_eq!(base.check_invariants(), Ok(()));
        assert_eq!(PostRestoreAdmissionMachine::check_invariants(&base), Ok(()));

        let mut no_entropy = base;
        no_entropy.last_entropy_mixed = false;
        assert!(no_entropy.check_invariants().is_err());
        assert!(PostRestoreAdmissionMachine::check_invariants(&no_entropy).is_err());

        let mut small_seed = base;
        small_seed.last_entropy_bytes = MIN_POST_RESTORE_ENTROPY_BYTES - 1;
        assert!(small_seed.check_invariants().is_err());
        assert!(PostRestoreAdmissionMachine::check_invariants(&small_seed).is_err());

        let mut no_clock = base;
        no_clock.last_clock_synced = false;
        assert!(no_clock.check_invariants().is_err());
        assert!(PostRestoreAdmissionMachine::check_invariants(&no_clock).is_err());

        let mut no_fp = base;
        no_fp.last_seed_fingerprint = None;
        assert!(no_fp.check_invariants().is_err());
        assert!(PostRestoreAdmissionMachine::check_invariants(&no_fp).is_err());
    }
}
