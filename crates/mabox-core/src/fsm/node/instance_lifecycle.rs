//! Pure Sans-I/O Host Runtime Sandbox Instance Lifecycle & Egress-Fencing FSM
//! (`crates/mabox-node/src/{lib,crun,gvisor,vz,isolate,linux_ns,wsl}.rs`, `INV-S2`, `INV-SEC1`, `INV-SEC4`).
//!
//! Directly embedded by all seven host runtime registries (`FirecrackerRecord`,
//! `CrunSandboxEntry`, `GVisorRecord`, `ManagedVzSandbox`, `IsolateEntry`,
//! `ManagedNsSandbox`, and `ManagedWslSandbox`) as their single source of truth,
//! replacing ad-hoc `(paused: bool, egress_fenced: bool, state: SandboxStateWire)`
//! combinations with a 1-byte total sum type that guarantees by construction:
//! 1. Every `Paused` instance is strictly egress-fenced (`PausedFenced`); an
//!    unfenced paused sandbox is unrepresentable.
//! 2. Two-phase host fencing (`plan_fence` -> kernel I/O -> `commit_quarantine_fence`)
//!    never prematurely marks a sandbox fenced when host `nftables`/TAP/veth
//!    fencing fails, so retries always re-execute kernel fencing (closes Bug #20).
//! 3. Two-phase resume (`plan_resume` -> runtime resume -> kernel unfence ->
//!    `commit_resumed(unfence_ok)`) never unfences the proxy or clears
//!    `is_egress_fenced()` before host network unfencing succeeds; if network
//!    unfence fails after VM/container resume, the phase transitions accurately
//!    to `RunningQuarantined` (closes Bug #21).
//! 4. Explicit `RunningQuarantined` fencing (`fence_egress`) is NEVER dropped
//!    when a subsequent `pause()` fails (`rollback_unfence_on_failure == false`,
//!    closing Bugs #22 & #24).
//! 5. Track A hot-upgrade reattach (`from_reattach`) reconstructs exact phase
//!    from both observed paused state and durable `egress-fenced` markers
//!    (closes Bug #23).
//! 6. `Destroyed` is strictly absorbing.

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Pure Sans-I/O execution and egress-fencing lifecycle phase of one live host
/// runtime sandbox instance (`INV-S2`, `INV-SEC1`, `INV-SEC4`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum RuntimeInstancePhase {
    /// Instance is running with normal policy-governed egress.
    #[default]
    RunningOpen,
    /// Instance is running, but egress is explicitly quarantined (`fence_egress`
    /// or post-resume kernel unfence failure). A failed `pause()` MUST NOT drop
    /// this quarantine.
    RunningQuarantined,
    /// Instance is paused; egress is guaranteed fenced.
    PausedFenced,
    /// Instance has been destroyed (absorbing terminal state).
    Destroyed,
}

/// Rejection error returned when attempting lifecycle operations on a destroyed instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum RuntimeInstanceError {
    AlreadyDestroyed,
}

/// Pure host I/O plan returned by [`RuntimeInstancePhase::plan_fence`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum InstanceFencePlan {
    /// Instance is currently `RunningOpen`; shell MUST apply proxy + kernel
    /// network fence and call [`RuntimeInstancePhase::commit_quarantine_fence`]
    /// ONLY after host network fencing succeeds.
    ApplyFence,
    /// Instance is already fenced (`RunningQuarantined` or `PausedFenced`).
    AlreadyFencedNoOp,
}

/// Pure host I/O plan returned by [`RuntimeInstancePhase::plan_pause`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum InstancePausePlan {
    /// Instance is `RunningOpen`: fence egress first, then pause runtime. If
    /// runtime pause fails, roll back by unfencing egress.
    FenceThenPause,
    /// Instance is `RunningQuarantined`: egress is already quarantined; pause
    /// runtime directly and NEVER roll back / unfence egress if pause fails.
    PauseAlreadyFenced,
    /// Instance is already `PausedFenced`; idempotent no-op.
    AlreadyPausedNoOp,
}

impl InstancePausePlan {
    /// Returns `true` iff the shell must fence egress prior to pausing the runtime.
    #[must_use]
    pub const fn should_fence_before_pause(self) -> bool {
        matches!(self, Self::FenceThenPause)
    }

    /// Returns `true` iff a failed runtime pause should roll back egress fencing
    /// (`false` when the instance was already explicitly quarantined).
    #[must_use]
    pub const fn rollback_unfence_on_failure(self) -> bool {
        matches!(self, Self::FenceThenPause)
    }
}

/// Pure host I/O plan returned by [`RuntimeInstancePhase::plan_resume`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum InstanceResumePlan {
    /// Instance is `PausedFenced`: resume runtime, unfence host network FIRST,
    /// then unfence proxy and call [`RuntimeInstancePhase::commit_resumed`].
    ResumeThenUnfence,
    /// Instance is already running (`RunningOpen` or `RunningQuarantined`);
    /// idempotent no-op that never lifts an explicit quarantine.
    AlreadyRunningNoOp,
}

impl RuntimeInstancePhase {
    /// Reconstructs authoritative lifecycle phase during Track A zero-pause
    /// worker reattach from observed runtime paused state AND persistent
    /// `egress-fenced` manifest/marker state (fail-closed: paused is always fenced).
    #[must_use]
    pub const fn from_reattach(observed_paused: bool, egress_fenced_persisted: bool) -> Self {
        if observed_paused {
            Self::PausedFenced
        } else if egress_fenced_persisted {
            Self::RunningQuarantined
        } else {
            Self::RunningOpen
        }
    }

    /// Returns `true` iff the instance is currently paused (`PausedFenced`).
    #[must_use]
    pub const fn is_paused(self) -> bool {
        matches!(self, Self::PausedFenced)
    }

    /// Returns `true` iff host egress is currently fenced (`RunningQuarantined` or `PausedFenced`).
    #[must_use]
    pub const fn is_egress_fenced(self) -> bool {
        matches!(self, Self::RunningQuarantined | Self::PausedFenced)
    }

    /// Returns `true` iff the instance has reached absorbing `Destroyed`.
    #[must_use]
    pub const fn is_destroyed(self) -> bool {
        matches!(self, Self::Destroyed)
    }

    /// Plans an explicit `fence_egress` operation without mutating phase until
    /// host network fencing succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeInstanceError::AlreadyDestroyed`] if destroyed.
    pub const fn plan_fence(self) -> Result<InstanceFencePlan, RuntimeInstanceError> {
        match self {
            Self::RunningOpen => Ok(InstanceFencePlan::ApplyFence),
            Self::RunningQuarantined | Self::PausedFenced => {
                Ok(InstanceFencePlan::AlreadyFencedNoOp)
            }
            Self::Destroyed => Err(RuntimeInstanceError::AlreadyDestroyed),
        }
    }

    /// Commits an explicit quarantine fence AFTER host proxy + kernel network
    /// fencing has succeeded (`RunningOpen -> RunningQuarantined`).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeInstanceError::AlreadyDestroyed`] if destroyed.
    pub const fn commit_quarantine_fence(&mut self) -> Result<(), RuntimeInstanceError> {
        match *self {
            Self::RunningOpen => {
                *self = Self::RunningQuarantined;
                Ok(())
            }
            Self::RunningQuarantined | Self::PausedFenced => Ok(()),
            Self::Destroyed => Err(RuntimeInstanceError::AlreadyDestroyed),
        }
    }

    /// Plans a `pause` transition, distinguishing unfenced `RunningOpen`
    /// (requires pre-pause fence with rollback on pause failure) from already
    /// quarantined `RunningQuarantined` (must keep quarantine on pause failure).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeInstanceError::AlreadyDestroyed`] if destroyed.
    pub const fn plan_pause(self) -> Result<InstancePausePlan, RuntimeInstanceError> {
        match self {
            Self::RunningOpen => Ok(InstancePausePlan::FenceThenPause),
            Self::RunningQuarantined => Ok(InstancePausePlan::PauseAlreadyFenced),
            Self::PausedFenced => Ok(InstancePausePlan::AlreadyPausedNoOp),
            Self::Destroyed => Err(RuntimeInstanceError::AlreadyDestroyed),
        }
    }

    /// Commits `PausedFenced` AFTER both egress fencing and runtime pause succeeded.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeInstanceError::AlreadyDestroyed`] if destroyed.
    pub const fn commit_paused(&mut self) -> Result<(), RuntimeInstanceError> {
        match *self {
            Self::RunningOpen | Self::RunningQuarantined | Self::PausedFenced => {
                *self = Self::PausedFenced;
                Ok(())
            }
            Self::Destroyed => Err(RuntimeInstanceError::AlreadyDestroyed),
        }
    }

    /// Plans a `resume` transition (`PausedFenced -> ResumeThenUnfence`; running
    /// phases return `AlreadyRunningNoOp` without disturbing explicit quarantine).
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeInstanceError::AlreadyDestroyed`] if destroyed.
    pub const fn plan_resume(self) -> Result<InstanceResumePlan, RuntimeInstanceError> {
        match self {
            Self::PausedFenced => Ok(InstanceResumePlan::ResumeThenUnfence),
            Self::RunningOpen | Self::RunningQuarantined => {
                Ok(InstanceResumePlan::AlreadyRunningNoOp)
            }
            Self::Destroyed => Err(RuntimeInstanceError::AlreadyDestroyed),
        }
    }

    /// Commits a live runtime `resume`: transitions `PausedFenced -> RunningOpen`
    /// iff host network unfencing succeeded, or `PausedFenced -> RunningQuarantined`
    /// when the runtime resumed but host network unfencing failed so proxy/state
    /// remain fail-closed and synchronized with kernel firewall state.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeInstanceError::AlreadyDestroyed`] if destroyed.
    pub const fn commit_resumed(
        &mut self,
        network_unfence_succeeded: bool,
    ) -> Result<(), RuntimeInstanceError> {
        match *self {
            Self::PausedFenced => {
                *self = if network_unfence_succeeded {
                    Self::RunningOpen
                } else {
                    Self::RunningQuarantined
                };
                Ok(())
            }
            Self::RunningOpen | Self::RunningQuarantined => Ok(()),
            Self::Destroyed => Err(RuntimeInstanceError::AlreadyDestroyed),
        }
    }

    /// Transitions permanently into absorbing [`RuntimeInstancePhase::Destroyed`].
    pub const fn mark_destroyed(&mut self) {
        *self = Self::Destroyed;
    }
}

/// Input events driving [`RuntimeInstanceLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RuntimeInstanceEvent {
    FenceEgress {
        host_fence_ok: bool,
    },
    Pause {
        host_fence_ok: bool,
        runtime_pause_ok: bool,
    },
    Resume {
        runtime_resume_ok: bool,
        host_unfence_ok: bool,
    },
    Destroy,
}

/// Declarative side-effects emitted by [`RuntimeInstanceLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum RuntimeInstanceEffect {
    FenceHostNetwork,
    PauseRuntime,
    RollbackUnfenceHostNetwork,
    ResumeRuntime,
    UnfenceHostNetwork,
    TeardownResources,
}

/// Pure Sans-I/O host runtime instance lifecycle FSM (`INV-S2`, `INV-SEC1`, `INV-SEC4`).
pub struct RuntimeInstanceLifecycleFsm;

impl PureStateMachine for RuntimeInstanceLifecycleFsm {
    type State = RuntimeInstancePhase;
    type Event = RuntimeInstanceEvent;
    type Effect = RuntimeInstanceEffect;
    type Error = RuntimeInstanceError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            RuntimeInstanceEvent::FenceEgress { host_fence_ok } => {
                if next.plan_fence()? == InstanceFencePlan::ApplyFence {
                    effects.push(RuntimeInstanceEffect::FenceHostNetwork);
                    if host_fence_ok {
                        next.commit_quarantine_fence()?;
                    }
                }
            }
            RuntimeInstanceEvent::Pause {
                host_fence_ok,
                runtime_pause_ok,
            } => {
                let plan = next.plan_pause()?;
                if plan != InstancePausePlan::AlreadyPausedNoOp {
                    if plan.should_fence_before_pause() {
                        effects.push(RuntimeInstanceEffect::FenceHostNetwork);
                        if !host_fence_ok {
                            return Ok(StepOutcome {
                                state: next,
                                effects,
                            });
                        }
                    }
                    effects.push(RuntimeInstanceEffect::PauseRuntime);
                    if runtime_pause_ok {
                        next.commit_paused()?;
                    } else if plan.rollback_unfence_on_failure() {
                        effects.push(RuntimeInstanceEffect::RollbackUnfenceHostNetwork);
                    }
                }
            }
            RuntimeInstanceEvent::Resume {
                runtime_resume_ok,
                host_unfence_ok,
            } => {
                if next.plan_resume()? == InstanceResumePlan::ResumeThenUnfence {
                    effects.push(RuntimeInstanceEffect::ResumeRuntime);
                    if runtime_resume_ok {
                        effects.push(RuntimeInstanceEffect::UnfenceHostNetwork);
                        next.commit_resumed(host_unfence_ok)?;
                    }
                }
            }
            RuntimeInstanceEvent::Destroy => {
                if !next.is_destroyed() {
                    if next.plan_fence()? == InstanceFencePlan::ApplyFence {
                        effects.push(RuntimeInstanceEffect::FenceHostNetwork);
                    }
                    effects.push(RuntimeInstanceEffect::TeardownResources);
                    next.mark_destroyed();
                }
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(_state: &Self::State) -> Result<(), &'static str> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn runtime_instance_lifecycle_fsm_exhaustive_bfs_and_all_bug_20_to_24_contracts() {
        let report = bfs_verify::<RuntimeInstanceLifecycleFsm, _>(
            RuntimeInstancePhase::RunningOpen,
            |_| {
                vec![
                    RuntimeInstanceEvent::FenceEgress {
                        host_fence_ok: false,
                    },
                    RuntimeInstanceEvent::FenceEgress {
                        host_fence_ok: true,
                    },
                    RuntimeInstanceEvent::Pause {
                        host_fence_ok: false,
                        runtime_pause_ok: true,
                    },
                    RuntimeInstanceEvent::Pause {
                        host_fence_ok: true,
                        runtime_pause_ok: false,
                    },
                    RuntimeInstanceEvent::Pause {
                        host_fence_ok: true,
                        runtime_pause_ok: true,
                    },
                    RuntimeInstanceEvent::Resume {
                        runtime_resume_ok: false,
                        host_unfence_ok: true,
                    },
                    RuntimeInstanceEvent::Resume {
                        runtime_resume_ok: true,
                        host_unfence_ok: false,
                    },
                    RuntimeInstanceEvent::Resume {
                        runtime_resume_ok: true,
                        host_unfence_ok: true,
                    },
                    RuntimeInstanceEvent::Destroy,
                ]
            },
            32,
        )
        .expect("RuntimeInstanceLifecycleFsm must satisfy all invariants");
        assert!(!report.truncated);
        assert_eq!(report.states_explored, 4);

        // Initial default state: RunningOpen.
        let mut p = RuntimeInstancePhase::default();
        assert_eq!(p, RuntimeInstancePhase::RunningOpen);
        assert!(!p.is_paused());
        assert!(!p.is_egress_fenced());
        assert!(!p.is_destroyed());

        // Bug #20 regression: failed host_fence leaves phase RunningOpen so retry re-applies fence!
        let fail_fence = RuntimeInstanceLifecycleFsm::step(
            &p,
            &RuntimeInstanceEvent::FenceEgress {
                host_fence_ok: false,
            },
        )
        .unwrap();
        assert_eq!(fail_fence.state, RuntimeInstancePhase::RunningOpen);
        assert_eq!(
            fail_fence.effects,
            vec![RuntimeInstanceEffect::FenceHostNetwork]
        );
        let ok_fence = RuntimeInstanceLifecycleFsm::step(
            &fail_fence.state,
            &RuntimeInstanceEvent::FenceEgress {
                host_fence_ok: true,
            },
        )
        .unwrap();
        assert_eq!(ok_fence.state, RuntimeInstancePhase::RunningQuarantined);
        assert!(ok_fence.state.is_egress_fenced());
        assert!(!ok_fence.state.is_paused());
        // Second fence on RunningQuarantined is idempotent no-op.
        let noop_fence = RuntimeInstanceLifecycleFsm::step(
            &ok_fence.state,
            &RuntimeInstanceEvent::FenceEgress {
                host_fence_ok: true,
            },
        )
        .unwrap();
        assert_eq!(noop_fence.effects, Vec::new());
        assert_eq!(noop_fence.state, RuntimeInstancePhase::RunningQuarantined);
        assert_eq!(
            ok_fence.state.plan_fence(),
            Ok(InstanceFencePlan::AlreadyFencedNoOp)
        );
        let mut q = ok_fence.state;
        assert_eq!(q.commit_quarantine_fence(), Ok(()));

        // Bug #22b / #24 regression: failed pause on RunningQuarantined NEVER emits rollback unfence!
        assert_eq!(q.plan_pause(), Ok(InstancePausePlan::PauseAlreadyFenced));
        assert!(!InstancePausePlan::PauseAlreadyFenced.should_fence_before_pause());
        assert!(!InstancePausePlan::PauseAlreadyFenced.rollback_unfence_on_failure());
        let fail_pause_q = RuntimeInstanceLifecycleFsm::step(
            &q,
            &RuntimeInstanceEvent::Pause {
                host_fence_ok: true,
                runtime_pause_ok: false,
            },
        )
        .unwrap();
        assert_eq!(fail_pause_q.state, RuntimeInstancePhase::RunningQuarantined);
        assert_eq!(
            fail_pause_q.effects,
            vec![RuntimeInstanceEffect::PauseRuntime]
        );

        // Contrast: failed pause on RunningOpen DOES roll back temporary pause fence.
        assert_eq!(p.plan_pause(), Ok(InstancePausePlan::FenceThenPause));
        assert!(InstancePausePlan::FenceThenPause.should_fence_before_pause());
        assert!(InstancePausePlan::FenceThenPause.rollback_unfence_on_failure());
        let fail_pause_fence = RuntimeInstanceLifecycleFsm::step(
            &p,
            &RuntimeInstanceEvent::Pause {
                host_fence_ok: false,
                runtime_pause_ok: true,
            },
        )
        .unwrap();
        assert_eq!(fail_pause_fence.state, RuntimeInstancePhase::RunningOpen);
        assert_eq!(
            fail_pause_fence.effects,
            vec![RuntimeInstanceEffect::FenceHostNetwork]
        );
        let fail_pause_open = RuntimeInstanceLifecycleFsm::step(
            &p,
            &RuntimeInstanceEvent::Pause {
                host_fence_ok: true,
                runtime_pause_ok: false,
            },
        )
        .unwrap();
        assert_eq!(fail_pause_open.state, RuntimeInstancePhase::RunningOpen);
        assert_eq!(
            fail_pause_open.effects,
            vec![
                RuntimeInstanceEffect::FenceHostNetwork,
                RuntimeInstanceEffect::PauseRuntime,
                RuntimeInstanceEffect::RollbackUnfenceHostNetwork,
            ]
        );

        // Successful pause -> PausedFenced; second pause is AlreadyPausedNoOp.
        let paused = RuntimeInstanceLifecycleFsm::step(
            &p,
            &RuntimeInstanceEvent::Pause {
                host_fence_ok: true,
                runtime_pause_ok: true,
            },
        )
        .unwrap();
        assert_eq!(paused.state, RuntimeInstancePhase::PausedFenced);
        assert!(paused.state.is_paused());
        assert!(paused.state.is_egress_fenced());
        assert_eq!(
            paused.state.plan_pause(),
            Ok(InstancePausePlan::AlreadyPausedNoOp)
        );
        assert!(!InstancePausePlan::AlreadyPausedNoOp.should_fence_before_pause());
        assert!(!InstancePausePlan::AlreadyPausedNoOp.rollback_unfence_on_failure());
        let pause_again = RuntimeInstanceLifecycleFsm::step(
            &paused.state,
            &RuntimeInstanceEvent::Pause {
                host_fence_ok: true,
                runtime_pause_ok: true,
            },
        )
        .unwrap();
        assert_eq!(pause_again.effects, Vec::new());
        assert_eq!(pause_again.state, RuntimeInstancePhase::PausedFenced);

        // Bug #21 regression: resume succeeds but host unfence fails -> RunningQuarantined (still fenced!).
        let resume_fail_rt = RuntimeInstanceLifecycleFsm::step(
            &paused.state,
            &RuntimeInstanceEvent::Resume {
                runtime_resume_ok: false,
                host_unfence_ok: true,
            },
        )
        .unwrap();
        assert_eq!(resume_fail_rt.state, RuntimeInstancePhase::PausedFenced);
        assert_eq!(
            resume_fail_rt.effects,
            vec![RuntimeInstanceEffect::ResumeRuntime]
        );

        let resume_fail_unfence = RuntimeInstanceLifecycleFsm::step(
            &paused.state,
            &RuntimeInstanceEvent::Resume {
                runtime_resume_ok: true,
                host_unfence_ok: false,
            },
        )
        .unwrap();
        assert_eq!(
            resume_fail_unfence.state,
            RuntimeInstancePhase::RunningQuarantined
        );
        assert!(resume_fail_unfence.state.is_egress_fenced());
        assert!(!resume_fail_unfence.state.is_paused());
        assert_eq!(
            resume_fail_unfence.effects,
            vec![
                RuntimeInstanceEffect::ResumeRuntime,
                RuntimeInstanceEffect::UnfenceHostNetwork,
            ]
        );

        // Spurious resume on RunningQuarantined is AlreadyRunningNoOp (never lifts quarantine!).
        assert_eq!(
            resume_fail_unfence.state.plan_resume(),
            Ok(InstanceResumePlan::AlreadyRunningNoOp)
        );
        let resume_noop_q = RuntimeInstanceLifecycleFsm::step(
            &resume_fail_unfence.state,
            &RuntimeInstanceEvent::Resume {
                runtime_resume_ok: true,
                host_unfence_ok: true,
            },
        )
        .unwrap();
        assert_eq!(resume_noop_q.effects, Vec::new());
        assert_eq!(
            resume_noop_q.state,
            RuntimeInstancePhase::RunningQuarantined
        );
        let mut rq = resume_fail_unfence.state;
        assert_eq!(rq.commit_resumed(true), Ok(()));
        assert_eq!(rq, RuntimeInstancePhase::RunningQuarantined);

        // Clean resume + unfence -> RunningOpen.
        let resumed = RuntimeInstanceLifecycleFsm::step(
            &paused.state,
            &RuntimeInstanceEvent::Resume {
                runtime_resume_ok: true,
                host_unfence_ok: true,
            },
        )
        .unwrap();
        assert_eq!(resumed.state, RuntimeInstancePhase::RunningOpen);
        assert!(!resumed.state.is_egress_fenced());
        assert!(!resumed.state.is_paused());

        // Bug #23 regression: Track A reattach reconstruction.
        assert_eq!(
            RuntimeInstancePhase::from_reattach(true, false),
            RuntimeInstancePhase::PausedFenced
        );
        assert_eq!(
            RuntimeInstancePhase::from_reattach(true, true),
            RuntimeInstancePhase::PausedFenced
        );
        assert_eq!(
            RuntimeInstancePhase::from_reattach(false, true),
            RuntimeInstancePhase::RunningQuarantined
        );
        assert_eq!(
            RuntimeInstancePhase::from_reattach(false, false),
            RuntimeInstancePhase::RunningOpen
        );

        // Destroy from RunningOpen fences first; Destroy from PausedFenced skips re-fence;
        // Destroyed is strictly absorbing.
        let d_open = RuntimeInstanceLifecycleFsm::step(&p, &RuntimeInstanceEvent::Destroy).unwrap();
        assert_eq!(d_open.state, RuntimeInstancePhase::Destroyed);
        assert!(d_open.state.is_destroyed());
        assert_eq!(
            d_open.effects,
            vec![
                RuntimeInstanceEffect::FenceHostNetwork,
                RuntimeInstanceEffect::TeardownResources,
            ]
        );
        let d_paused =
            RuntimeInstanceLifecycleFsm::step(&paused.state, &RuntimeInstanceEvent::Destroy)
                .unwrap();
        assert_eq!(
            d_paused.effects,
            vec![RuntimeInstanceEffect::TeardownResources]
        );
        let d_again =
            RuntimeInstanceLifecycleFsm::step(&d_open.state, &RuntimeInstanceEvent::Destroy)
                .unwrap();
        assert_eq!(d_again.effects, Vec::new());

        let mut dead = d_open.state;
        assert_eq!(
            dead.plan_fence(),
            Err(RuntimeInstanceError::AlreadyDestroyed)
        );
        assert_eq!(
            dead.commit_quarantine_fence(),
            Err(RuntimeInstanceError::AlreadyDestroyed)
        );
        assert_eq!(
            dead.plan_pause(),
            Err(RuntimeInstanceError::AlreadyDestroyed)
        );
        assert_eq!(
            dead.commit_paused(),
            Err(RuntimeInstanceError::AlreadyDestroyed)
        );
        assert_eq!(
            dead.plan_resume(),
            Err(RuntimeInstanceError::AlreadyDestroyed)
        );
        assert_eq!(
            dead.commit_resumed(true),
            Err(RuntimeInstanceError::AlreadyDestroyed)
        );
        p.mark_destroyed();
        assert_eq!(p, RuntimeInstancePhase::Destroyed);
    }
}
