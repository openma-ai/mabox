//! Pure Sans-I/O Guest Supervised Service Process Lifecycle FSM
//! (`crates/mabox-guest-agent/src/lib.rs`, `INV-S7`).
//!
//! Replaces the implicit 3-boolean + optional-PID state (`starting`,
//! `stop_requested`, `oom_killed`, `state`, `pid`) in `SupervisedServiceState`
//! with an explicit total sum-type state machine guaranteeing:
//! - Concurrent `StartServiceProcess` calls are rejected while `Starting` or `Running`.
//! - Failed spawn / early exit cleanly restores any prior exit snapshot via `abort_start`.
//! - Explicit graceful/SIGKILL stop requests (`stop_requested == true`) are NEVER
//!   misclassified as `oom_killed` even when the exit code is `137`.
//! - Stale waiter exit notifications for an old PID or non-running phase are ignored.

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// External status phase projection matching `mabox_protocol::ServiceProcessState`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum GuestServicePhaseKind {
    NotStarted,
    Running,
    Exited,
}

/// Immutable exit summary retained after a supervised service process terminates.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct ServiceExitRecord {
    pub pid: u32,
    pub exit_code: Option<i32>,
    pub oom_killed: bool,
    pub started_unix_ms: u64,
    pub exited_unix_ms: u64,
}

impl ServiceExitRecord {
    const fn check_invariants(self) -> Result<(), &'static str> {
        if self.pid == 0 {
            return Err("NonZeroServicePid");
        }
        if self.oom_killed && !matches!(self.exit_code, Some(137)) {
            return Err("OomKilledRequiresSigkillExitCode");
        }
        Ok(())
    }
}

/// Pure Sans-I/O supervised guest service process state embedded inside
/// `crates/mabox-guest-agent/src/lib.rs` (`SupervisedServiceState`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum GuestServiceProcessState {
    /// No supervised service process has started yet.
    #[default]
    NotStarted,
    /// One `StartServiceProcess` call holds the start lock while spawning the child.
    /// Retains any prior [`ServiceExitRecord`] so a failed restart preserves status history.
    Starting {
        previous_exit: Option<ServiceExitRecord>,
    },
    /// Child process `pid` is live and monitored by its waiter thread.
    Running {
        pid: u32,
        started_unix_ms: u64,
        stop_requested: bool,
    },
    /// Child process has exited and recorded its deterministic OOM classification.
    Exited(ServiceExitRecord),
}

/// Rejection errors returned by [`GuestServiceProcessState`] / [`GuestServiceProcessFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum GuestServiceProcessError {
    AlreadyRunningOrStarting { active_pid: Option<u32> },
    NotStarting,
    InvalidPid,
}

impl GuestServiceProcessState {
    /// Returns the externally visible service phase (`NotStarted | Running | Exited`).
    #[must_use]
    pub const fn phase_kind(self) -> GuestServicePhaseKind {
        match self {
            Self::NotStarted
            | Self::Starting {
                previous_exit: None,
            } => GuestServicePhaseKind::NotStarted,
            Self::Running { .. } => GuestServicePhaseKind::Running,
            Self::Exited(_)
            | Self::Starting {
                previous_exit: Some(_),
            } => GuestServicePhaseKind::Exited,
        }
    }

    /// Returns the current or last exited service PID, if any.
    #[must_use]
    pub const fn pid(self) -> Option<u32> {
        match self {
            Self::NotStarted
            | Self::Starting {
                previous_exit: None,
            } => None,
            Self::Running { pid, .. } => Some(pid),
            Self::Exited(rec)
            | Self::Starting {
                previous_exit: Some(rec),
            } => Some(rec.pid),
        }
    }

    /// Returns the last recorded exit code, if exited.
    #[must_use]
    pub const fn exit_code(self) -> Option<i32> {
        match self {
            Self::NotStarted
            | Self::Running { .. }
            | Self::Starting {
                previous_exit: None,
            } => None,
            Self::Exited(rec)
            | Self::Starting {
                previous_exit: Some(rec),
            } => rec.exit_code,
        }
    }

    /// Returns `true` iff the last observed exit was classified as an unrequested OOM kill (`137`).
    #[must_use]
    pub const fn oom_killed(self) -> bool {
        match self {
            Self::NotStarted
            | Self::Running { .. }
            | Self::Starting {
                previous_exit: None,
            } => false,
            Self::Exited(rec)
            | Self::Starting {
                previous_exit: Some(rec),
            } => rec.oom_killed,
        }
    }

    /// Returns the timestamp when the current or last process started.
    #[must_use]
    pub const fn started_unix_ms(self) -> Option<u64> {
        match self {
            Self::NotStarted
            | Self::Starting {
                previous_exit: None,
            } => None,
            Self::Running {
                started_unix_ms, ..
            } => Some(started_unix_ms),
            Self::Exited(rec)
            | Self::Starting {
                previous_exit: Some(rec),
            } => Some(rec.started_unix_ms),
        }
    }

    /// Returns the timestamp when the last process exited.
    #[must_use]
    pub const fn exited_unix_ms(self) -> Option<u64> {
        match self {
            Self::NotStarted
            | Self::Running { .. }
            | Self::Starting {
                previous_exit: None,
            } => None,
            Self::Exited(rec)
            | Self::Starting {
                previous_exit: Some(rec),
            } => Some(rec.exited_unix_ms),
        }
    }

    /// Returns `true` iff `pid` is currently the active `Running` service process.
    #[must_use]
    pub const fn is_running_pid(self, pid: u32) -> bool {
        matches!(self, Self::Running { pid: cur, .. } if cur == pid)
    }

    /// Acquires the exclusive start barrier. Rejects if already `Starting` or `Running`.
    ///
    /// # Errors
    ///
    /// Returns [`GuestServiceProcessError::AlreadyRunningOrStarting`] if a start or process is active.
    pub const fn begin_start(&mut self) -> Result<(), GuestServiceProcessError> {
        match *self {
            Self::NotStarted => {
                *self = Self::Starting {
                    previous_exit: None,
                };
                Ok(())
            }
            Self::Exited(rec) => {
                *self = Self::Starting {
                    previous_exit: Some(rec),
                };
                Ok(())
            }
            Self::Running { pid, .. } => Err(GuestServiceProcessError::AlreadyRunningOrStarting {
                active_pid: Some(pid),
            }),
            Self::Starting { previous_exit } => {
                let active_pid = match previous_exit {
                    Some(rec) => Some(rec.pid),
                    None => None,
                };
                Err(GuestServiceProcessError::AlreadyRunningOrStarting { active_pid })
            }
        }
    }

    /// Releases the start barrier if spawn failed or returned early (`ServiceStartingGuard::drop`),
    /// restoring either `NotStarted` or the previous `Exited` record.
    pub const fn abort_start(&mut self) {
        if let Self::Starting { previous_exit } = *self {
            *self = match previous_exit {
                Some(rec) => Self::Exited(rec),
                None => Self::NotStarted,
            };
        }
    }

    /// Commits a newly spawned child process (`pid > 0`) from `Starting` into `Running`.
    ///
    /// # Errors
    ///
    /// Returns [`GuestServiceProcessError::NotStarting`] or [`GuestServiceProcessError::InvalidPid`].
    pub const fn mark_started(
        &mut self,
        pid: u32,
        started_unix_ms: u64,
    ) -> Result<(), GuestServiceProcessError> {
        if !matches!(*self, Self::Starting { .. }) {
            return Err(GuestServiceProcessError::NotStarting);
        }
        if pid == 0 {
            return Err(GuestServiceProcessError::InvalidPid);
        }
        *self = Self::Running {
            pid,
            started_unix_ms,
            stop_requested: false,
        };
        Ok(())
    }

    /// Marks an explicit stop request on a `Running` process so SIGKILL escalation
    /// (`exit_code == 137`) is never misclassified as `oom_killed`, returning its PID.
    pub const fn request_stop(&mut self) -> Option<u32> {
        if let Self::Running {
            pid,
            ref mut stop_requested,
            ..
        } = *self
        {
            *stop_requested = true;
            Some(pid)
        } else {
            None
        }
    }

    /// Records child process termination iff `pid` matches the active `Running` process.
    /// Returns `true` when the transition was applied, or `false` if stale/ignored.
    pub const fn record_exit(
        &mut self,
        pid: u32,
        exit_code: Option<i32>,
        exited_unix_ms: u64,
    ) -> bool {
        if let Self::Running {
            pid: cur_pid,
            started_unix_ms,
            stop_requested,
        } = *self
            && cur_pid == pid
        {
            let oom_killed = matches!(exit_code, Some(137)) && !stop_requested;
            *self = Self::Exited(ServiceExitRecord {
                pid: cur_pid,
                exit_code,
                oom_killed,
                started_unix_ms,
                exited_unix_ms,
            });
            true
        } else {
            false
        }
    }

    /// Verifies non-zero PID and OOM classification invariants.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name on state corruption.
    pub const fn check_invariants(self) -> Result<(), &'static str> {
        match self {
            Self::NotStarted
            | Self::Starting {
                previous_exit: None,
            } => Ok(()),
            Self::Running { pid, .. } => {
                if pid == 0 {
                    Err("NonZeroServicePid")
                } else {
                    Ok(())
                }
            }
            Self::Exited(rec)
            | Self::Starting {
                previous_exit: Some(rec),
            } => rec.check_invariants(),
        }
    }
}

/// Input events driving [`GuestServiceProcessFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GuestServiceProcessEvent {
    BeginStart,
    AbortStart,
    MarkStarted {
        pid: u32,
        started_unix_ms: u64,
    },
    RequestStop,
    RecordExit {
        pid: u32,
        exit_code: Option<i32>,
        exited_unix_ms: u64,
    },
}

/// Declarative effects emitted by [`GuestServiceProcessFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GuestServiceProcessEffect {
    SignalPid(Option<u32>),
    ExitRecorded(bool),
}

/// Pure Sans-I/O guest supervised service process lifecycle FSM (`INV-S7`).
pub struct GuestServiceProcessFsm;

impl PureStateMachine for GuestServiceProcessFsm {
    type State = GuestServiceProcessState;
    type Event = GuestServiceProcessEvent;
    type Effect = GuestServiceProcessEffect;
    type Error = GuestServiceProcessError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            GuestServiceProcessEvent::BeginStart => {
                next.begin_start()?;
            }
            GuestServiceProcessEvent::AbortStart => {
                next.abort_start();
            }
            GuestServiceProcessEvent::MarkStarted {
                pid,
                started_unix_ms,
            } => {
                next.mark_started(pid, started_unix_ms)?;
            }
            GuestServiceProcessEvent::RequestStop => {
                effects.push(GuestServiceProcessEffect::SignalPid(next.request_stop()));
            }
            GuestServiceProcessEvent::RecordExit {
                pid,
                exit_code,
                exited_unix_ms,
            } => {
                effects.push(GuestServiceProcessEffect::ExitRecorded(next.record_exit(
                    pid,
                    exit_code,
                    exited_unix_ms,
                )));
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
    fn guest_service_process_fsm_exhaustive_bfs_and_all_guard_boundaries() {
        let report = bfs_verify::<GuestServiceProcessFsm, _>(
            GuestServiceProcessState::NotStarted,
            |_| {
                vec![
                    GuestServiceProcessEvent::BeginStart,
                    GuestServiceProcessEvent::AbortStart,
                    GuestServiceProcessEvent::MarkStarted {
                        pid: 0,
                        started_unix_ms: 10,
                    },
                    GuestServiceProcessEvent::MarkStarted {
                        pid: 1,
                        started_unix_ms: 10,
                    },
                    GuestServiceProcessEvent::MarkStarted {
                        pid: 2,
                        started_unix_ms: 20,
                    },
                    GuestServiceProcessEvent::RequestStop,
                    GuestServiceProcessEvent::RecordExit {
                        pid: 1,
                        exit_code: Some(0),
                        exited_unix_ms: 30,
                    },
                    GuestServiceProcessEvent::RecordExit {
                        pid: 1,
                        exit_code: Some(137),
                        exited_unix_ms: 30,
                    },
                    GuestServiceProcessEvent::RecordExit {
                        pid: 2,
                        exit_code: Some(137),
                        exited_unix_ms: 40,
                    },
                ]
            },
            256,
        )
        .expect("GuestServiceProcessFsm invariants must hold across all reachable states");
        assert!(!report.truncated);
        assert!(report.states_explored >= 15);

        // Initial NotStarted projections and guard rejections.
        let mut st = GuestServiceProcessState::default();
        assert_eq!(st.phase_kind(), GuestServicePhaseKind::NotStarted);
        assert_eq!(st.pid(), None);
        assert_eq!(st.exit_code(), None);
        assert!(!st.oom_killed());
        assert_eq!(st.started_unix_ms(), None);
        assert_eq!(st.exited_unix_ms(), None);
        assert!(!st.is_running_pid(42));
        assert_eq!(st.request_stop(), None);
        assert!(!st.record_exit(42, Some(0), 100));
        assert_eq!(
            st.mark_started(42, 10),
            Err(GuestServiceProcessError::NotStarting)
        );

        // BeginStart -> rejects double start -> AbortStart restores NotStarted.
        assert_eq!(st.begin_start(), Ok(()));
        assert_eq!(st.phase_kind(), GuestServicePhaseKind::NotStarted);
        assert_eq!(st.pid(), None);
        assert_eq!(st.exit_code(), None);
        assert!(!st.oom_killed());
        assert_eq!(st.started_unix_ms(), None);
        assert_eq!(st.exited_unix_ms(), None);
        assert_eq!(
            st.begin_start(),
            Err(GuestServiceProcessError::AlreadyRunningOrStarting { active_pid: None })
        );
        assert_eq!(
            st.mark_started(0, 10),
            Err(GuestServiceProcessError::InvalidPid)
        );
        st.abort_start();
        assert_eq!(st, GuestServiceProcessState::NotStarted);

        // Start PID 42 -> Running -> stop requested -> exit 137 is NOT oom_killed!
        assert_eq!(st.begin_start(), Ok(()));
        assert_eq!(st.mark_started(42, 1000), Ok(()));
        assert_eq!(st.phase_kind(), GuestServicePhaseKind::Running);
        assert_eq!(st.pid(), Some(42));
        assert_eq!(st.exit_code(), None);
        assert!(!st.oom_killed());
        assert_eq!(st.started_unix_ms(), Some(1000));
        assert_eq!(st.exited_unix_ms(), None);
        assert!(st.is_running_pid(42));
        assert!(!st.is_running_pid(99));
        assert_eq!(
            st.begin_start(),
            Err(GuestServiceProcessError::AlreadyRunningOrStarting {
                active_pid: Some(42),
            })
        );
        // Stale exit for PID 99 is ignored.
        assert!(!st.record_exit(99, Some(137), 2000));
        assert_eq!(st.request_stop(), Some(42));
        assert!(st.record_exit(42, Some(137), 2000));
        assert_eq!(st.phase_kind(), GuestServicePhaseKind::Exited);
        assert_eq!(st.pid(), Some(42));
        assert_eq!(st.exit_code(), Some(137));
        assert!(!st.oom_killed());
        assert_eq!(st.started_unix_ms(), Some(1000));
        assert_eq!(st.exited_unix_ms(), Some(2000));
        // Duplicate exit for PID 42 after already exited is ignored.
        assert!(!st.record_exit(42, Some(1), 2500));
        assert_eq!(st.exit_code(), Some(137));

        // Restarting from Exited preserves previous exit record while Starting and on AbortStart.
        assert_eq!(st.begin_start(), Ok(()));
        assert_eq!(st.phase_kind(), GuestServicePhaseKind::Exited);
        assert_eq!(st.pid(), Some(42));
        assert_eq!(st.exit_code(), Some(137));
        assert!(!st.oom_killed());
        assert_eq!(st.started_unix_ms(), Some(1000));
        assert_eq!(st.exited_unix_ms(), Some(2000));
        assert_eq!(
            st.begin_start(),
            Err(GuestServiceProcessError::AlreadyRunningOrStarting {
                active_pid: Some(42),
            })
        );
        st.abort_start();
        assert_eq!(st.phase_kind(), GuestServicePhaseKind::Exited);
        assert_eq!(st.pid(), Some(42));

        // Unrequested exit 137 IS classified as oom_killed == true!
        assert_eq!(st.begin_start(), Ok(()));
        assert_eq!(st.mark_started(77, 3000), Ok(()));
        assert!(st.record_exit(77, Some(137), 4000));
        assert!(st.oom_killed());
        assert_eq!(st.exit_code(), Some(137));
        // Starting again preserves oom_killed == true in status until new child starts.
        assert_eq!(st.begin_start(), Ok(()));
        assert!(st.oom_killed());
        // Direct FSM step check.
        let started = GuestServiceProcessFsm::step(
            &st,
            &GuestServiceProcessEvent::MarkStarted {
                pid: 88,
                started_unix_ms: 5000,
            },
        )
        .unwrap();
        assert_eq!(started.state.pid(), Some(88));
        assert!(!started.state.oom_killed());
        let stopped =
            GuestServiceProcessFsm::step(&started.state, &GuestServiceProcessEvent::RequestStop)
                .unwrap();
        assert_eq!(
            stopped.effects,
            vec![GuestServiceProcessEffect::SignalPid(Some(88))]
        );
        let exited = GuestServiceProcessFsm::step(
            &stopped.state,
            &GuestServiceProcessEvent::RecordExit {
                pid: 88,
                exit_code: Some(0),
                exited_unix_ms: 5500,
            },
        )
        .unwrap();
        assert_eq!(
            exited.effects,
            vec![GuestServiceProcessEffect::ExitRecorded(true)]
        );

        // Anti-vacuity invariant checks on corrupted states.
        assert_eq!(
            GuestServiceProcessFsm::check_invariants(&GuestServiceProcessState::Running {
                pid: 0,
                started_unix_ms: 1,
                stop_requested: false,
            }),
            Err("NonZeroServicePid")
        );
        assert_eq!(
            GuestServiceProcessFsm::check_invariants(&GuestServiceProcessState::Exited(
                ServiceExitRecord {
                    pid: 0,
                    exit_code: Some(0),
                    oom_killed: false,
                    started_unix_ms: 1,
                    exited_unix_ms: 2,
                }
            )),
            Err("NonZeroServicePid")
        );
        assert_eq!(
            GuestServiceProcessFsm::check_invariants(&GuestServiceProcessState::Exited(
                ServiceExitRecord {
                    pid: 10,
                    exit_code: Some(1),
                    oom_killed: true,
                    started_unix_ms: 1,
                    exited_unix_ms: 2,
                }
            )),
            Err("OomKilledRequiresSigkillExitCode")
        );
        assert_eq!(
            GuestServiceProcessFsm::check_invariants(&GuestServiceProcessState::Starting {
                previous_exit: Some(ServiceExitRecord {
                    pid: 10,
                    exit_code: Some(0),
                    oom_killed: true,
                    started_unix_ms: 1,
                    exited_unix_ms: 2,
                })
            }),
            Err("OomKilledRequiresSigkillExitCode")
        );
    }
}
