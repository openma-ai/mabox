//! Pure Sans-I/O Two-Phase Template/Build Lifecycle FSM (`INV-S23`, `INV-L10`,
//! `formal/ilvm/template_build_lifecycle.ilvm`, ADR-024, Issue #206).
//!
//! Enforces:
//! - **Zero-downtime atomic pointer cutover** (`INV_ACTIVE_POINTER_ATOMIC`):
//!   `active_version` (serving live sandbox launches) is NEVER overwritten or
//!   cleared while a new build is `Waiting`, `Uploading`, `Queued`, `Building`,
//!   `Publishing`, `Failed`, or `Cancelled`; it advances strictly upon durable
//!   `Publishing -> Ready` commit.
//! - **Publish non-cancellability** (`INV_PUBLISH_NON_CANCELLABLE`):
//!   Explicit cancellation is permitted before `Publishing` and rejected
//!   fail-closed (`CannotCancelPublishing`, HTTP `409 Conflict`) once atomic
//!   publication begins.
//! - **Monotonic worker fencing** (`INV_MONOTONIC_WORKER_FENCING`):
//!   Stale worker callbacks carrying an older `build_epoch` or expired lease are
//!   rejected fail-closed; exact same-epoch idempotent retries on terminal
//!   `Ready`/`Failed` states are harmless no-ops.
//! - **GC pin conservation & orphan convergence** (`INV_GC_PIN_CONSERVATION`):
//!   Parent/step-cache GC pins are held iff `phase` is `Queued | Building | Publishing`,
//!   and expired `Waiting`/`Uploading` allocations or expired-lease `Building`
//!   jobs always converge cleanly to `Cancelled`/`Failed` with pins released.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Build execution engine reserved by the two-phase `Template/Build` protocol
/// (ADR-024).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PureBuildEngine {
    /// Native `mabox` OCI / `--base-template` / declarative `TemplateBuildStep`
    /// execution on the `Checkpoint / Fork` `CoW` tree (Phase 1 & 2).
    #[default]
    NativeSteps,
    /// Reserved Phase 4 slot for full multi-stage `Dockerfile` builds.
    Buildkit,
}

impl PureBuildEngine {
    /// Returns the wire/SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeSteps => "native_steps",
            Self::Buildkit => "buildkit",
        }
    }
}

/// Lifecycle phase of one immutable `TemplateBuildRecord` (ADR-024).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PureTemplateBuildPhase {
    /// Phase 1 allocated: `build_id` reserved, not yet enqueued.
    Waiting,
    /// Optional Phase 1b: streaming large build context / `Copy` blobs to CAS.
    Uploading,
    /// Phase 2 started: enqueued for a worker in the target pool, GC pins held.
    Queued,
    /// Claimed by a worker under monotonic `build_epoch` + active lease.
    Building,
    /// Atomic publication in progress (non-cancellable; HTTP `409 Conflict`).
    Publishing,
    /// Durable artifacts committed and `TemplateRecord::active_build_id` updated.
    Ready,
    /// Build or worker lease failed; `active_build_id` remains untouched.
    Failed,
    /// Cancelled explicitly or reaped after orphan `Waiting`/`Uploading` TTL.
    Cancelled,
}

impl PureTemplateBuildPhase {
    /// Returns the wire/SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Uploading => "uploading",
            Self::Queued => "queued",
            Self::Building => "building",
            Self::Publishing => "publishing",
            Self::Ready => "ready",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    /// Returns `true` iff this phase is terminal (`Ready | Failed | Cancelled`).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Ready | Self::Failed | Self::Cancelled)
    }

    /// Returns `true` iff this phase holds parent/step-cache GC pins.
    #[must_use]
    pub const fn holds_gc_pins(self) -> bool {
        matches!(self, Self::Queued | Self::Building | Self::Publishing)
    }

    /// Returns `true` iff explicit client cancellation is allowed.
    #[must_use]
    pub const fn is_cancellable(self) -> bool {
        matches!(
            self,
            Self::Waiting | Self::Uploading | Self::Queued | Self::Building
        )
    }

    /// Returns `true` iff this build has an assigned active worker.
    #[must_use]
    pub const fn has_active_worker(self) -> bool {
        matches!(self, Self::Building | Self::Publishing)
    }
}

/// Pure Sans-I/O state of a template + candidate two-phase build lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[allow(clippy::struct_excessive_bools)]
pub struct TemplateBuildState {
    /// Current phase of the candidate build (`None` before allocation).
    pub phase: Option<PureTemplateBuildPhase>,
    /// Live serving template version (`0` if template has never had a `Ready` build).
    pub active_version: u64,
    /// Candidate build version (`0` when `phase` is `None`).
    pub pending_version: u64,
    /// Monotonic worker claim fence (`0` until claimed).
    pub build_epoch: u64,
    pub worker_assigned: bool,
    pub lease_expired: bool,
    pub orphan_ttl_expired: bool,
    pub pins_held: bool,
    pub artifacts_durable: bool,
}

impl TemplateBuildState {
    /// Constructs an initial state for a template currently serving `active_version`
    /// (`0` for a brand-new template with no prior `Ready` version).
    #[must_use]
    pub const fn new(active_version: u64) -> Self {
        Self {
            phase: None,
            active_version,
            pending_version: 0,
            build_epoch: 0,
            worker_assigned: false,
            lease_expired: false,
            orphan_ttl_expired: false,
            pins_held: false,
            artifacts_durable: false,
        }
    }
}

/// Pure transition inputs for [`TemplateBuildFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TemplateBuildEvent {
    /// Phase 1: allocate a new `Waiting` build for `next_version`.
    Allocate { next_version: u64 },
    /// Optional Phase 1b: start context/blob CAS upload.
    BeginUpload,
    /// Phase 2: enqueue the build and acquire GC pins.
    Enqueue,
    /// Worker claims the `Queued` build via `/v1/node/poll`.
    Claim,
    /// Worker enters atomic `Publishing` under `epoch`.
    BeginPublish { epoch: u64 },
    /// Worker commits durable artifacts and atomically advances `active_version`.
    CommitReady { epoch: u64 },
    /// Worker reports build failure under `epoch`.
    Fail { epoch: u64 },
    /// Client requests explicit cancellation (`DELETE .../builds/{build_id}`).
    Cancel,
    /// Reconciler marks an abandoned `Waiting`/`Uploading` build TTL-expired.
    ExpireOrphanTtl,
    /// Reconciler marks a silent `Building` worker lease-expired.
    ExpireWorkerLease,
    /// Reconciler sweeps an expired orphan or expired-lease build.
    ReapExpired,
}

/// Pure side-effect intents emitted by [`TemplateBuildFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TemplateBuildEffect {
    /// Acquire parent-template and step-cache GC pins.
    AcquireGcPins,
    /// Release parent-template and step-cache GC pins.
    ReleaseGcPins,
    /// Release worker assignment and clean up ephemeral build state.
    ReleaseWorker,
    /// Atomically advance `TemplateRecord::active_build_id` / `active_version`.
    AdvanceActivePointer { version: u64 },
}

/// Typed fail-closed errors returned by [`TemplateBuildFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TemplateBuildFsmError {
    InvalidTransition,
    InvalidVersion,
    CannotCancelPublishing,
    StaleWorkerEpoch,
    WorkerLeaseExpired,
    OrphanTtlExpired,
}

impl fmt::Display for TemplateBuildFsmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition => f.write_str("invalid template build state transition"),
            Self::InvalidVersion => {
                f.write_str("candidate build version must exceed active_version")
            }
            Self::CannotCancelPublishing => {
                f.write_str("build is already publishing; cannot cancel during atomic cutover")
            }
            Self::StaleWorkerEpoch => f.write_str("stale worker build_epoch rejected"),
            Self::WorkerLeaseExpired => f.write_str("worker build lease has expired"),
            Self::OrphanTtlExpired => f.write_str("build allocation TTL expired before start"),
        }
    }
}

impl std::error::Error for TemplateBuildFsmError {}

/// Pure Sans-I/O two-phase template build state machine (`INV-S23`, `INV-L10`).
pub struct TemplateBuildFsm;

impl PureStateMachine for TemplateBuildFsm {
    type State = TemplateBuildState;
    type Event = TemplateBuildEvent;
    type Effect = TemplateBuildEffect;
    type Error = TemplateBuildFsmError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();

        match *event {
            TemplateBuildEvent::Allocate { next_version } => {
                if next_version == 0 || next_version <= state.active_version {
                    return Err(TemplateBuildFsmError::InvalidVersion);
                }
                match state.phase {
                    None => {
                        next.phase = Some(PureTemplateBuildPhase::Waiting);
                        next.pending_version = next_version;
                        next.orphan_ttl_expired = false;
                        Ok(StepOutcome {
                            state: next,
                            effects,
                        })
                    }
                    Some(PureTemplateBuildPhase::Waiting)
                        if state.pending_version == next_version =>
                    {
                        Ok(StepOutcome {
                            state: next,
                            effects,
                        })
                    }
                    _ => Err(TemplateBuildFsmError::InvalidTransition),
                }
            }
            TemplateBuildEvent::BeginUpload => match state.phase {
                Some(PureTemplateBuildPhase::Waiting) => {
                    if state.orphan_ttl_expired {
                        return Err(TemplateBuildFsmError::OrphanTtlExpired);
                    }
                    next.phase = Some(PureTemplateBuildPhase::Uploading);
                    Ok(StepOutcome {
                        state: next,
                        effects,
                    })
                }
                Some(PureTemplateBuildPhase::Uploading) => Ok(StepOutcome {
                    state: next,
                    effects,
                }),
                _ => Err(TemplateBuildFsmError::InvalidTransition),
            },
            TemplateBuildEvent::Enqueue => match state.phase {
                Some(PureTemplateBuildPhase::Waiting | PureTemplateBuildPhase::Uploading) => {
                    if state.orphan_ttl_expired {
                        return Err(TemplateBuildFsmError::OrphanTtlExpired);
                    }
                    next.phase = Some(PureTemplateBuildPhase::Queued);
                    next.orphan_ttl_expired = false;
                    next.pins_held = true;
                    effects.push(TemplateBuildEffect::AcquireGcPins);
                    Ok(StepOutcome {
                        state: next,
                        effects,
                    })
                }
                Some(PureTemplateBuildPhase::Queued) => Ok(StepOutcome {
                    state: next,
                    effects,
                }),
                _ => Err(TemplateBuildFsmError::InvalidTransition),
            },
            TemplateBuildEvent::Claim => match state.phase {
                Some(PureTemplateBuildPhase::Queued) => {
                    next.phase = Some(PureTemplateBuildPhase::Building);
                    next.worker_assigned = true;
                    next.lease_expired = false;
                    next.build_epoch = state.build_epoch.saturating_add(1);
                    Ok(StepOutcome {
                        state: next,
                        effects,
                    })
                }
                _ => Err(TemplateBuildFsmError::InvalidTransition),
            },
            TemplateBuildEvent::BeginPublish { epoch } => {
                if epoch == 0 || epoch != state.build_epoch {
                    return Err(TemplateBuildFsmError::StaleWorkerEpoch);
                }
                if state.lease_expired {
                    return Err(TemplateBuildFsmError::WorkerLeaseExpired);
                }
                match state.phase {
                    Some(PureTemplateBuildPhase::Building) if state.worker_assigned => {
                        next.phase = Some(PureTemplateBuildPhase::Publishing);
                        Ok(StepOutcome {
                            state: next,
                            effects,
                        })
                    }
                    Some(PureTemplateBuildPhase::Publishing) if state.worker_assigned => {
                        Ok(StepOutcome {
                            state: next,
                            effects,
                        })
                    }
                    _ => Err(TemplateBuildFsmError::InvalidTransition),
                }
            }
            TemplateBuildEvent::CommitReady { epoch } => {
                if epoch == 0 || epoch != state.build_epoch {
                    return Err(TemplateBuildFsmError::StaleWorkerEpoch);
                }
                match state.phase {
                    Some(PureTemplateBuildPhase::Publishing) if state.worker_assigned => {
                        next.artifacts_durable = true;
                        next.phase = Some(PureTemplateBuildPhase::Ready);
                        next.active_version = state.pending_version;
                        next.worker_assigned = false;
                        next.lease_expired = false;
                        next.pins_held = false;
                        effects.push(TemplateBuildEffect::AdvanceActivePointer {
                            version: state.pending_version,
                        });
                        effects.push(TemplateBuildEffect::ReleaseWorker);
                        effects.push(TemplateBuildEffect::ReleaseGcPins);
                        Ok(StepOutcome {
                            state: next,
                            effects,
                        })
                    }
                    Some(PureTemplateBuildPhase::Ready) => Ok(StepOutcome {
                        state: next,
                        effects,
                    }),
                    _ => Err(TemplateBuildFsmError::InvalidTransition),
                }
            }
            TemplateBuildEvent::Fail { epoch } => {
                if epoch == 0 || epoch != state.build_epoch {
                    return Err(TemplateBuildFsmError::StaleWorkerEpoch);
                }
                if state.lease_expired {
                    return Err(TemplateBuildFsmError::WorkerLeaseExpired);
                }
                match state.phase {
                    Some(PureTemplateBuildPhase::Building | PureTemplateBuildPhase::Publishing)
                        if state.worker_assigned =>
                    {
                        next.phase = Some(PureTemplateBuildPhase::Failed);
                        next.worker_assigned = false;
                        next.lease_expired = false;
                        next.pins_held = false;
                        next.artifacts_durable = false;
                        effects.push(TemplateBuildEffect::ReleaseWorker);
                        effects.push(TemplateBuildEffect::ReleaseGcPins);
                        Ok(StepOutcome {
                            state: next,
                            effects,
                        })
                    }
                    Some(PureTemplateBuildPhase::Failed) => Ok(StepOutcome {
                        state: next,
                        effects,
                    }),
                    _ => Err(TemplateBuildFsmError::InvalidTransition),
                }
            }
            TemplateBuildEvent::Cancel => match state.phase {
                Some(PureTemplateBuildPhase::Publishing) => {
                    Err(TemplateBuildFsmError::CannotCancelPublishing)
                }
                Some(
                    PureTemplateBuildPhase::Waiting
                    | PureTemplateBuildPhase::Uploading
                    | PureTemplateBuildPhase::Queued
                    | PureTemplateBuildPhase::Building,
                ) => {
                    let had_worker = state.worker_assigned;
                    let had_pins = state.pins_held;
                    next.phase = Some(PureTemplateBuildPhase::Cancelled);
                    next.worker_assigned = false;
                    next.lease_expired = false;
                    next.orphan_ttl_expired = false;
                    next.pins_held = false;
                    if had_worker {
                        effects.push(TemplateBuildEffect::ReleaseWorker);
                    }
                    if had_pins {
                        effects.push(TemplateBuildEffect::ReleaseGcPins);
                    }
                    Ok(StepOutcome {
                        state: next,
                        effects,
                    })
                }
                Some(PureTemplateBuildPhase::Cancelled) => Ok(StepOutcome {
                    state: next,
                    effects,
                }),
                _ => Err(TemplateBuildFsmError::InvalidTransition),
            },
            TemplateBuildEvent::ExpireOrphanTtl => match state.phase {
                Some(PureTemplateBuildPhase::Waiting | PureTemplateBuildPhase::Uploading)
                    if !state.orphan_ttl_expired =>
                {
                    next.orphan_ttl_expired = true;
                    Ok(StepOutcome {
                        state: next,
                        effects,
                    })
                }
                _ => Err(TemplateBuildFsmError::InvalidTransition),
            },
            TemplateBuildEvent::ExpireWorkerLease => match state.phase {
                Some(PureTemplateBuildPhase::Building)
                    if state.worker_assigned && !state.lease_expired =>
                {
                    next.lease_expired = true;
                    Ok(StepOutcome {
                        state: next,
                        effects,
                    })
                }
                _ => Err(TemplateBuildFsmError::InvalidTransition),
            },
            TemplateBuildEvent::ReapExpired => match state.phase {
                Some(PureTemplateBuildPhase::Waiting | PureTemplateBuildPhase::Uploading)
                    if state.orphan_ttl_expired =>
                {
                    next.phase = Some(PureTemplateBuildPhase::Cancelled);
                    next.orphan_ttl_expired = false;
                    next.pins_held = false;
                    Ok(StepOutcome {
                        state: next,
                        effects,
                    })
                }
                Some(PureTemplateBuildPhase::Building) if state.lease_expired => {
                    next.phase = Some(PureTemplateBuildPhase::Failed);
                    next.worker_assigned = false;
                    next.lease_expired = false;
                    next.pins_held = false;
                    effects.push(TemplateBuildEffect::ReleaseWorker);
                    effects.push(TemplateBuildEffect::ReleaseGcPins);
                    Ok(StepOutcome {
                        state: next,
                        effects,
                    })
                }
                _ => Err(TemplateBuildFsmError::InvalidTransition),
            },
        }
    }

    #[allow(clippy::too_many_lines)]
    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        match state.phase {
            None => {
                if state.pending_version != 0
                    || state.pins_held
                    || state.worker_assigned
                    || state.lease_expired
                    || state.orphan_ttl_expired
                    || state.artifacts_durable
                {
                    return Err("INV_GC_PIN_CONSERVATION: absent build holds leaked state");
                }
            }
            Some(PureTemplateBuildPhase::Waiting | PureTemplateBuildPhase::Uploading) => {
                if state.pending_version <= state.active_version {
                    return Err("INV_ACTIVE_POINTER_ATOMIC: pre-start build version <= active");
                }
                if state.pins_held
                    || state.worker_assigned
                    || state.lease_expired
                    || state.artifacts_durable
                {
                    return Err("INV_GC_PIN_CONSERVATION: pre-start build leaked pins/worker");
                }
            }
            Some(PureTemplateBuildPhase::Queued) => {
                if state.pending_version <= state.active_version {
                    return Err("INV_ACTIVE_POINTER_ATOMIC: queued build advanced active_version");
                }
                if !state.pins_held
                    || state.worker_assigned
                    || state.lease_expired
                    || state.orphan_ttl_expired
                    || state.artifacts_durable
                {
                    return Err("INV_GC_PIN_CONSERVATION: invalid Queued state");
                }
            }
            Some(PureTemplateBuildPhase::Building) => {
                if state.pending_version <= state.active_version {
                    return Err(
                        "INV_ACTIVE_POINTER_ATOMIC: building build advanced active_version",
                    );
                }
                if !state.pins_held
                    || !state.worker_assigned
                    || state.build_epoch == 0
                    || state.orphan_ttl_expired
                    || state.artifacts_durable
                {
                    return Err("INV_MONOTONIC_WORKER_FENCING: invalid Building state");
                }
            }
            Some(PureTemplateBuildPhase::Publishing) => {
                if state.pending_version <= state.active_version {
                    return Err(
                        "INV_ACTIVE_POINTER_ATOMIC: publishing build advanced active_version early",
                    );
                }
                if !state.pins_held
                    || !state.worker_assigned
                    || state.build_epoch == 0
                    || state.lease_expired
                    || state.orphan_ttl_expired
                    || state.artifacts_durable
                {
                    return Err("INV_PUBLISH_NON_CANCELLABLE: invalid Publishing state");
                }
            }
            Some(PureTemplateBuildPhase::Ready) => {
                if state.active_version != state.pending_version || !state.artifacts_durable {
                    return Err(
                        "INV_ACTIVE_POINTER_ATOMIC: Ready build did not durably advance active",
                    );
                }
                if state.pins_held
                    || state.worker_assigned
                    || state.lease_expired
                    || state.orphan_ttl_expired
                {
                    return Err("INV_GC_PIN_CONSERVATION: Ready build leaked worker or pins");
                }
            }
            Some(PureTemplateBuildPhase::Failed | PureTemplateBuildPhase::Cancelled) => {
                if state.pending_version <= state.active_version {
                    return Err(
                        "INV_ACTIVE_POINTER_ATOMIC: Failed/Cancelled advanced active_version",
                    );
                }
                if state.pins_held
                    || state.worker_assigned
                    || state.lease_expired
                    || state.orphan_ttl_expired
                    || state.artifacts_durable
                {
                    return Err(
                        "INV_GC_PIN_CONSERVATION: terminal Failed/Cancelled leaked worker or pins",
                    );
                }
            }
        }
        Ok(())
    }
}

/// Pure longest-cached-prefix matcher shared between control-plane dispatch and
/// worker-side tag-resolved lookup (Phase 2).
///
/// Searches `step_keys` in reverse order (`N-1 ..= 0`) and returns the highest
/// index `k` for which `is_cached(step_keys[k])` returns `true`.
#[must_use]
pub fn find_longest_cached_prefix_index<F>(step_keys: &[String], mut is_cached: F) -> Option<usize>
where
    F: FnMut(&str) -> bool,
{
    (0..step_keys.len())
        .rev()
        .find(|&idx| is_cached(&step_keys[idx]))
}

#[cfg(test)]
mod tests {
    use super::{
        PureTemplateBuildPhase, TemplateBuildEffect, TemplateBuildEvent, TemplateBuildFsm,
        TemplateBuildFsmError, TemplateBuildState, find_longest_cached_prefix_index,
    };
    use crate::fsm::{PureStateMachine, bfs_verify};

    #[test]
    fn exhaustive_bfs_template_build_fsm_verifies_all_invariants() {
        let initial = TemplateBuildState::new(1);
        let events = [
            TemplateBuildEvent::Allocate { next_version: 2 },
            TemplateBuildEvent::BeginUpload,
            TemplateBuildEvent::Enqueue,
            TemplateBuildEvent::Claim,
            TemplateBuildEvent::BeginPublish { epoch: 1 },
            TemplateBuildEvent::BeginPublish { epoch: 0 },
            TemplateBuildEvent::CommitReady { epoch: 1 },
            TemplateBuildEvent::CommitReady { epoch: 2 },
            TemplateBuildEvent::Fail { epoch: 1 },
            TemplateBuildEvent::Fail { epoch: 99 },
            TemplateBuildEvent::Cancel,
            TemplateBuildEvent::ExpireOrphanTtl,
            TemplateBuildEvent::ExpireWorkerLease,
            TemplateBuildEvent::ReapExpired,
        ];
        let report = bfs_verify::<TemplateBuildFsm, _>(initial, |_| events.to_vec(), 512)
            .expect("exhaustive BFS must satisfy all INV-S23 invariants");
        assert!(report.states_explored >= 10);
        assert!(report.transitions_checked > 0);
        assert!(!report.truncated);
    }

    #[test]
    fn publish_rejects_cancel_and_failed_build_preserves_live_active_version() {
        let s0 = TemplateBuildState::new(3);
        let s1 = TemplateBuildFsm::step(&s0, &TemplateBuildEvent::Allocate { next_version: 4 })
            .expect("alloc")
            .state;
        let s2 = TemplateBuildFsm::step(&s1, &TemplateBuildEvent::Enqueue)
            .expect("enqueue")
            .state;
        assert!(s2.pins_held);
        let s3 = TemplateBuildFsm::step(&s2, &TemplateBuildEvent::Claim)
            .expect("claim")
            .state;
        assert_eq!(s3.build_epoch, 1);
        let s4 = TemplateBuildFsm::step(&s3, &TemplateBuildEvent::BeginPublish { epoch: 1 })
            .expect("begin publish")
            .state;

        // Cancellation during Publishing must fail closed with CannotCancelPublishing (409).
        assert_eq!(
            TemplateBuildFsm::step(&s4, &TemplateBuildEvent::Cancel),
            Err(TemplateBuildFsmError::CannotCancelPublishing)
        );
        // Active version is still 3 until CommitReady succeeds.
        assert_eq!(s4.active_version, 3);

        // Stale epoch is rejected fail-closed.
        assert_eq!(
            TemplateBuildFsm::step(&s4, &TemplateBuildEvent::CommitReady { epoch: 2 }),
            Err(TemplateBuildFsmError::StaleWorkerEpoch)
        );

        // Failure leaves live active_version == 3 untouched and releases worker + pins.
        let failed = TemplateBuildFsm::step(&s4, &TemplateBuildEvent::Fail { epoch: 1 })
            .expect("fail during publish");
        assert_eq!(failed.state.phase, Some(PureTemplateBuildPhase::Failed));
        assert_eq!(failed.state.active_version, 3);
        assert!(!failed.state.pins_held);
        assert!(!failed.state.worker_assigned);
        assert_eq!(
            failed.effects,
            vec![
                TemplateBuildEffect::ReleaseWorker,
                TemplateBuildEffect::ReleaseGcPins,
            ]
        );

        // Durable commit advances active_version to 4 atomically.
        let committed = TemplateBuildFsm::step(&s4, &TemplateBuildEvent::CommitReady { epoch: 1 })
            .expect("commit ready");
        assert_eq!(committed.state.phase, Some(PureTemplateBuildPhase::Ready));
        assert_eq!(committed.state.active_version, 4);
        assert!(committed.state.artifacts_durable);
        assert!(!committed.state.pins_held);
        assert_eq!(
            committed.effects,
            vec![
                TemplateBuildEffect::AdvanceActivePointer { version: 4 },
                TemplateBuildEffect::ReleaseWorker,
                TemplateBuildEffect::ReleaseGcPins,
            ]
        );
    }

    #[test]
    fn negative_anti_vacuity_catches_corrupted_template_build_states() {
        // 1. Premature active_version bump during Building must fail check_invariants.
        let mut corrupt_active = TemplateBuildState::new(1);
        corrupt_active.phase = Some(PureTemplateBuildPhase::Building);
        corrupt_active.active_version = 2;
        corrupt_active.pending_version = 2;
        corrupt_active.build_epoch = 1;
        corrupt_active.worker_assigned = true;
        corrupt_active.pins_held = true;
        assert!(TemplateBuildFsm::check_invariants(&corrupt_active).is_err());

        // 2. Ready without durable artifacts must fail check_invariants.
        let mut corrupt_ready = TemplateBuildState::new(2);
        corrupt_ready.phase = Some(PureTemplateBuildPhase::Ready);
        corrupt_ready.pending_version = 2;
        corrupt_ready.artifacts_durable = false;
        assert!(TemplateBuildFsm::check_invariants(&corrupt_ready).is_err());

        // 3. Leaked GC pins in Cancelled terminal state must fail check_invariants.
        let mut leaked_pin = TemplateBuildState::new(1);
        leaked_pin.phase = Some(PureTemplateBuildPhase::Cancelled);
        leaked_pin.pending_version = 2;
        leaked_pin.pins_held = true;
        assert!(TemplateBuildFsm::check_invariants(&leaked_pin).is_err());
    }

    #[test]
    fn longest_cached_prefix_picks_highest_matching_step() {
        let keys = vec![
            "k0".to_owned(),
            "k1".to_owned(),
            "k2".to_owned(),
            "k3".to_owned(),
        ];
        assert_eq!(
            find_longest_cached_prefix_index(&keys, |k| matches!(k, "k0" | "k2")),
            Some(2)
        );
        assert_eq!(find_longest_cached_prefix_index(&keys, |_| false), None);
        assert_eq!(find_longest_cached_prefix_index(&[], |_| true), None);
    }
}
