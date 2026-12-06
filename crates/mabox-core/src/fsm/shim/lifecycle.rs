//! Pure Sans-I/O `mabox-vm-shim` Per-Sandbox Lifecycle & Monotonic Fence FSM
//! (`crates/mabox-vm-shim/src/lib.rs`, `INV-S1`, `INV-S7`, ADR-012 Track A).

use serde::{Deserialize, Serialize};

use crate::fsm::{FenceStamp, PureStateMachine, StepOutcome};

/// Pure lifecycle state persisted in `ShimStateDescriptor`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PureShimState {
    Running,
    Paused,
    Stopped,
}

/// Deterministic rejection reasons for `mabox-vm-shim` control RPCs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ShimLifecycleError {
    SandboxMismatch,
    StaleFence {
        current_generation: u64,
        current_fence_token: u64,
    },
    AlreadyStopped,
}

/// Pure Sans-I/O lifecycle & monotonic fencing state for one `mabox-vm-shim`
/// process (`INV-S1`, `INV-S7`).
///
/// Guarantees by construction:
/// 1. `(generation, fence_token)` is component-wise monotonic (`UpdateFence`
///    rejects any regressive generation or fence token).
/// 2. `Stopped` is strictly absorbing: once destroyed, `UpdateFence`, `Pause`,
///    `Resume`, and `Detach` are rejected cleanly without resurrecting state.
/// 3. `Detach` records handover detachment without altering `Running`/`Paused`
///    VM state (0 ms pause hot upgrade).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct ShimLifecycleState {
    pub phase: PureShimState,
    pub fence: FenceStamp,
    pub max_seen_fence: FenceStamp,
    pub detached: bool,
}

impl ShimLifecycleState {
    /// Creates an initial shim lifecycle state at `(phase, fence)`.
    #[must_use]
    pub const fn new(phase: PureShimState, fence: FenceStamp) -> Self {
        Self {
            phase,
            fence,
            max_seen_fence: fence,
            detached: false,
        }
    }

    /// Verifies a `mabox-node-agent` startup reattach `Handshake` against
    /// sandbox identity and exact `(generation, fence_token)`.
    ///
    /// # Errors
    ///
    /// Returns [`ShimLifecycleError::SandboxMismatch`] or
    /// [`ShimLifecycleError::StaleFence`].
    pub fn handshake(
        &mut self,
        sandbox_matches: bool,
        expected_generation: u64,
        expected_fence_token: u64,
    ) -> Result<(), ShimLifecycleError> {
        if !sandbox_matches {
            return Err(ShimLifecycleError::SandboxMismatch);
        }
        if self.fence.generation != expected_generation
            || self.fence.fence_token != expected_fence_token
        {
            return Err(ShimLifecycleError::StaleFence {
                current_generation: self.fence.generation,
                current_fence_token: self.fence.fence_token,
            });
        }
        self.detached = false;
        Ok(())
    }

    /// Applies a monotonic `UpdateFence` transition.
    ///
    /// # Errors
    ///
    /// Returns [`ShimLifecycleError::AlreadyStopped`] or
    /// [`ShimLifecycleError::StaleFence`].
    pub fn update_fence(
        &mut self,
        generation: u64,
        fence_token: u64,
        next_phase: PureShimState,
    ) -> Result<(), ShimLifecycleError> {
        if matches!(self.phase, PureShimState::Stopped) {
            return Err(ShimLifecycleError::AlreadyStopped);
        }
        if generation < self.fence.generation || fence_token < self.fence.fence_token {
            return Err(ShimLifecycleError::StaleFence {
                current_generation: self.fence.generation,
                current_fence_token: self.fence.fence_token,
            });
        }
        self.fence = FenceStamp::new(generation, fence_token);
        self.max_seen_fence = FenceStamp::new(
            self.max_seen_fence.generation.max(generation),
            self.max_seen_fence.fence_token.max(fence_token),
        );
        self.phase = next_phase;
        if matches!(next_phase, PureShimState::Stopped) {
            self.detached = false;
        }
        Ok(())
    }

    /// Transitions an active shim into [`PureShimState::Paused`].
    ///
    /// # Errors
    ///
    /// Returns [`ShimLifecycleError::AlreadyStopped`] if already destroyed.
    pub fn pause(&mut self) -> Result<(), ShimLifecycleError> {
        if matches!(self.phase, PureShimState::Stopped) {
            return Err(ShimLifecycleError::AlreadyStopped);
        }
        self.phase = PureShimState::Paused;
        Ok(())
    }

    /// Transitions an active shim into [`PureShimState::Running`].
    ///
    /// # Errors
    ///
    /// Returns [`ShimLifecycleError::AlreadyStopped`] if already destroyed.
    pub fn resume(&mut self) -> Result<(), ShimLifecycleError> {
        if matches!(self.phase, PureShimState::Stopped) {
            return Err(ShimLifecycleError::AlreadyStopped);
        }
        self.phase = PureShimState::Running;
        Ok(())
    }

    /// Marks the shim detached during zero-pause agent upgrade handover without
    /// altering VM execution state.
    ///
    /// # Errors
    ///
    /// Returns [`ShimLifecycleError::AlreadyStopped`] if already destroyed.
    pub fn detach(&mut self) -> Result<(), ShimLifecycleError> {
        if matches!(self.phase, PureShimState::Stopped) {
            return Err(ShimLifecycleError::AlreadyStopped);
        }
        self.detached = true;
        Ok(())
    }

    /// Terminates the shim permanently (`Stopped` is absorbing).
    pub const fn destroy(&mut self) {
        self.phase = PureShimState::Stopped;
        self.detached = false;
    }

    /// Pure fail-closed discovery predicate used by `discover_verified_shims`.
    #[must_use]
    pub const fn is_discoverable(
        phase: PureShimState,
        has_firecracker_pid: bool,
        firecracker_alive: bool,
    ) -> bool {
        !matches!(phase, PureShimState::Stopped) && (!has_firecracker_pid || firecracker_alive)
    }

    /// Verifies monotonic fencing and terminal `Stopped` hygiene.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name on state corruption.
    pub const fn check_invariants(&self) -> Result<(), &'static str> {
        if self.fence.generation < self.max_seen_fence.generation
            || self.fence.fence_token < self.max_seen_fence.fence_token
        {
            return Err("MonotonicShimFence");
        }
        if matches!(self.phase, PureShimState::Stopped) && self.detached {
            return Err("StoppedShimNeverDetached");
        }
        Ok(())
    }
}

/// Input events driving [`ShimLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ShimLifecycleEvent {
    Handshake {
        sandbox_matches: bool,
        expected_generation: u64,
        expected_fence_token: u64,
    },
    UpdateFence {
        generation: u64,
        fence_token: u64,
        next_phase: PureShimState,
    },
    Pause,
    Resume,
    Detach,
    Destroy,
}

/// Declarative side-effects emitted by [`ShimLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShimLifecycleEffect {
    PersistDescriptor,
    TerminateAndExit,
}

/// Pure Sans-I/O `mabox-vm-shim` lifecycle state machine (`INV-S1`, `INV-S7`).
pub struct ShimLifecycleFsm;

impl PureStateMachine for ShimLifecycleFsm {
    type State = ShimLifecycleState;
    type Event = ShimLifecycleEvent;
    type Effect = ShimLifecycleEffect;
    type Error = ShimLifecycleError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            ShimLifecycleEvent::Handshake {
                sandbox_matches,
                expected_generation,
                expected_fence_token,
            } => {
                next.handshake(sandbox_matches, expected_generation, expected_fence_token)?;
            }
            ShimLifecycleEvent::UpdateFence {
                generation,
                fence_token,
                next_phase,
            } => {
                next.update_fence(generation, fence_token, next_phase)?;
                effects.push(ShimLifecycleEffect::PersistDescriptor);
            }
            ShimLifecycleEvent::Pause => {
                next.pause()?;
                effects.push(ShimLifecycleEffect::PersistDescriptor);
            }
            ShimLifecycleEvent::Resume => {
                next.resume()?;
                effects.push(ShimLifecycleEffect::PersistDescriptor);
            }
            ShimLifecycleEvent::Detach => {
                next.detach()?;
            }
            ShimLifecycleEvent::Destroy => {
                next.destroy();
                effects.push(ShimLifecycleEffect::TerminateAndExit);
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
    fn shim_lifecycle_fsm_exhaustive_bfs_and_all_guard_boundaries() {
        let init = ShimLifecycleState::new(PureShimState::Running, FenceStamp::new(1, 1));
        let report = bfs_verify::<ShimLifecycleFsm, _>(
            init,
            |s| {
                let mut evs = vec![
                    ShimLifecycleEvent::Handshake {
                        sandbox_matches: true,
                        expected_generation: s.fence.generation,
                        expected_fence_token: s.fence.fence_token,
                    },
                    ShimLifecycleEvent::Handshake {
                        sandbox_matches: false,
                        expected_generation: s.fence.generation,
                        expected_fence_token: s.fence.fence_token,
                    },
                    ShimLifecycleEvent::Handshake {
                        sandbox_matches: true,
                        expected_generation: s.fence.generation,
                        expected_fence_token: s.fence.fence_token + 1,
                    },
                    ShimLifecycleEvent::UpdateFence {
                        generation: s.fence.generation.saturating_sub(1),
                        fence_token: s.fence.fence_token,
                        next_phase: PureShimState::Running,
                    },
                    ShimLifecycleEvent::Pause,
                    ShimLifecycleEvent::Resume,
                    ShimLifecycleEvent::Detach,
                    ShimLifecycleEvent::Destroy,
                ];
                if s.fence.generation < 2 {
                    evs.push(ShimLifecycleEvent::UpdateFence {
                        generation: s.fence.generation + 1,
                        fence_token: s.fence.fence_token + 1,
                        next_phase: PureShimState::Paused,
                    });
                    evs.push(ShimLifecycleEvent::UpdateFence {
                        generation: s.fence.generation + 1,
                        fence_token: s.fence.fence_token + 1,
                        next_phase: PureShimState::Stopped,
                    });
                }
                evs
            },
            256,
        )
        .expect("ShimLifecycleFsm must uphold monotonic fence and absorbing Stopped state");
        assert!(!report.truncated);
        assert!(report.states_explored >= 6);

        // Detailed guard & effect checks.
        let mut s = ShimLifecycleState::new(PureShimState::Running, FenceStamp::new(3, 9));
        assert_eq!(
            s.handshake(false, 3, 9),
            Err(ShimLifecycleError::SandboxMismatch)
        );
        assert_eq!(
            s.handshake(true, 2, 9),
            Err(ShimLifecycleError::StaleFence {
                current_generation: 3,
                current_fence_token: 9,
            })
        );
        assert_eq!(
            s.handshake(true, 3, 8),
            Err(ShimLifecycleError::StaleFence {
                current_generation: 3,
                current_fence_token: 9,
            })
        );
        assert_eq!(s.detach(), Ok(()));
        assert!(s.detached);
        assert_eq!(s.phase, PureShimState::Running);
        assert_eq!(s.handshake(true, 3, 9), Ok(()));
        assert!(!s.detached);

        assert_eq!(
            s.update_fence(2, 10, PureShimState::Paused),
            Err(ShimLifecycleError::StaleFence {
                current_generation: 3,
                current_fence_token: 9,
            })
        );
        assert_eq!(
            s.update_fence(3, 8, PureShimState::Paused),
            Err(ShimLifecycleError::StaleFence {
                current_generation: 3,
                current_fence_token: 9,
            })
        );
        // Same fence_token with equal or newer generation MUST be accepted (`<`, not `<=`).
        assert_eq!(s.update_fence(3, 9, PureShimState::Running), Ok(()));
        let out_up = ShimLifecycleFsm::step(
            &s,
            &ShimLifecycleEvent::UpdateFence {
                generation: 4,
                fence_token: 10,
                next_phase: PureShimState::Paused,
            },
        )
        .unwrap();
        assert_eq!(out_up.effects, vec![ShimLifecycleEffect::PersistDescriptor]);
        assert_eq!(out_up.state.fence, FenceStamp::new(4, 10));
        assert_eq!(out_up.state.phase, PureShimState::Paused);

        let out_res = ShimLifecycleFsm::step(&out_up.state, &ShimLifecycleEvent::Resume).unwrap();
        assert_eq!(out_res.state.phase, PureShimState::Running);
        assert_eq!(
            out_res.effects,
            vec![ShimLifecycleEffect::PersistDescriptor]
        );

        let out_pause = ShimLifecycleFsm::step(&out_res.state, &ShimLifecycleEvent::Pause).unwrap();
        assert_eq!(out_pause.state.phase, PureShimState::Paused);
        assert_eq!(
            out_pause.effects,
            vec![ShimLifecycleEffect::PersistDescriptor]
        );

        let out_destroy =
            ShimLifecycleFsm::step(&out_pause.state, &ShimLifecycleEvent::Destroy).unwrap();
        assert_eq!(out_destroy.state.phase, PureShimState::Stopped);
        assert_eq!(
            out_destroy.effects,
            vec![ShimLifecycleEffect::TerminateAndExit]
        );

        // Absorbing Stopped rejects all mutating transitions.
        let mut stopped = out_destroy.state;
        assert_eq!(
            stopped.update_fence(5, 11, PureShimState::Running),
            Err(ShimLifecycleError::AlreadyStopped)
        );
        assert_eq!(stopped.pause(), Err(ShimLifecycleError::AlreadyStopped));
        assert_eq!(stopped.resume(), Err(ShimLifecycleError::AlreadyStopped));
        assert_eq!(stopped.detach(), Err(ShimLifecycleError::AlreadyStopped));

        // UpdateFence transitioning to Stopped clears detached cleanly.
        let mut detached = ShimLifecycleState::new(PureShimState::Running, FenceStamp::new(1, 1));
        assert_eq!(detached.detach(), Ok(()));
        assert_eq!(detached.update_fence(1, 2, PureShimState::Stopped), Ok(()));
        assert!(!detached.detached);
        assert!(detached.check_invariants().is_ok());

        // Discovery fail-closed predicate.
        assert!(ShimLifecycleState::is_discoverable(
            PureShimState::Running,
            false,
            false
        ));
        assert!(ShimLifecycleState::is_discoverable(
            PureShimState::Paused,
            true,
            true
        ));
        assert!(!ShimLifecycleState::is_discoverable(
            PureShimState::Running,
            true,
            false
        ));
        assert!(!ShimLifecycleState::is_discoverable(
            PureShimState::Stopped,
            false,
            true
        ));

        // Anti-vacuity checks on invariants via ShimLifecycleFsm.
        let mut bad_gen = out_up.state;
        bad_gen.fence.generation = 2;
        assert_eq!(
            ShimLifecycleFsm::check_invariants(&bad_gen),
            Err("MonotonicShimFence")
        );

        let mut bad_tok = out_up.state;
        bad_tok.fence.fence_token = 5;
        assert_eq!(
            ShimLifecycleFsm::check_invariants(&bad_tok),
            Err("MonotonicShimFence")
        );

        let mut bad_det = stopped;
        bad_det.detached = true;
        assert_eq!(
            ShimLifecycleFsm::check_invariants(&bad_det),
            Err("StoppedShimNeverDetached")
        );
    }
}
