//! Pure Sans-I/O Sandbox Lifecycle, Monotonic Fencing, Dormant `L0` Wake,
//! and Exclusive Volume Attachment FSM (mirrors `SandboxLifecycleFencing.tla`
//! and `MultiTenantIsolation.tla`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{FenceStamp, PureStateMachine, StepOutcome, TenantScopeError};
use crate::SandboxState;

/// Pure validation errors for sandbox fencing and lifecycle transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SandboxFsmError {
    NotFound,
    AlreadyExists,
    CrossTenantAccess,
    StaleFence {
        expected: FenceStamp,
        actual: FenceStamp,
    },
    IllegalTransition {
        from: SandboxState,
        to: SandboxState,
    },
    WrongOwnerNode,
    TerminalState,
    NodeUnavailable,
    VolumeConflict,
    VolumeDeleting,
    CannotDormantWithDirtyRam,
    DormantFlushRequired,
}

/// Pure decision for admitting a requested lifecycle command when another
/// lifecycle operation is already in flight at the same `(generation, fence_token)`
/// (`formal/ilvm/lifecycle_preemption.ilvm`, Issue #221).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecyclePreemptionDecision {
    /// No conflicting lifecycle operation is in flight; admit at the current fence.
    Allow,
    /// `Destroy` preempts in-flight non-`Destroy` lifecycle operation(s); mark
    /// them `Failed("preempted by destroy")` and increment `fence_token` by `+1`
    /// so stale node events from the preempted operation are rejected (`INV-S1`).
    PreemptAndBumpFence,
    /// Reject with conflict (another `Destroy` is already in flight, or a
    /// non-`Destroy` operation collided with an in-flight lifecycle operation).
    RejectConflict,
}

/// Evaluates whether a lifecycle command may proceed, preempt in-flight
/// non-`Destroy` operations with a monotonic fence bump, or reject on conflict.
#[must_use]
pub const fn evaluate_lifecycle_op_preemption(
    requested_is_destroy: bool,
    has_in_flight_destroy: bool,
    has_in_flight_other_lifecycle: bool,
) -> LifecyclePreemptionDecision {
    if has_in_flight_destroy {
        LifecyclePreemptionDecision::RejectConflict
    } else if has_in_flight_other_lifecycle {
        if requested_is_destroy {
            LifecyclePreemptionDecision::PreemptAndBumpFence
        } else {
            LifecyclePreemptionDecision::RejectConflict
        }
    } else {
        LifecyclePreemptionDecision::Allow
    }
}
/// Validates exact `(generation, fence_token)` equality.
///
/// # Errors
///
/// Returns [`SandboxFsmError::StaleFence`] if either `generation` or
/// `fence_token` differs from `expected`.
pub const fn validate_fence_exact(
    expected: FenceStamp,
    actual: FenceStamp,
) -> Result<(), SandboxFsmError> {
    if expected.generation != actual.generation || expected.fence_token != actual.fence_token {
        return Err(SandboxFsmError::StaleFence { expected, actual });
    }
    Ok(())
}

/// Validates an emergency checkpoint report against current sandbox ownership,
/// terminal state, and exact fence stamp, returning the bumped [`FenceStamp`]
/// that revokes the preempted owner node.
///
/// # Errors
///
/// Returns [`SandboxFsmError::StaleFence`], [`SandboxFsmError::WrongOwnerNode`],
/// or [`SandboxFsmError::TerminalState`].
pub fn validate_emergency_checkpoint(
    observed: SandboxState,
    assigned_node: Option<&str>,
    reporting_node: &str,
    current_fence: FenceStamp,
    incoming_fence: FenceStamp,
) -> Result<FenceStamp, SandboxFsmError> {
    validate_fence_exact(current_fence, incoming_fence)?;
    if assigned_node != Some(reporting_node) {
        return Err(SandboxFsmError::WrongOwnerNode);
    }
    if matches!(observed, SandboxState::Stopped | SandboxState::Failed) {
        return Err(SandboxFsmError::TerminalState);
    }
    Ok(current_fence.next_fence())
}

/// Validates whether `target_sandbox` may attach a volume given its existing
/// attachments `(sandbox, read_only, ephemeral)`.
///
/// Enforces single-writer exclusivity: at most one non-readonly, non-ephemeral
/// (`ReadWrite`) writer may be attached at any time, and a `ReadWrite` writer
/// cannot coexist with other attachments.
///
/// # Errors
///
/// Returns [`SandboxFsmError::VolumeDeleting`] or [`SandboxFsmError::VolumeConflict`].
pub fn validate_volume_attach(
    volume_deleting: bool,
    existing_attachments: &[(String, bool, bool)],
    target_sandbox: &str,
    read_only: bool,
    ephemeral: bool,
) -> Result<(), SandboxFsmError> {
    if volume_deleting {
        return Err(SandboxFsmError::VolumeDeleting);
    }
    let already_attached = existing_attachments
        .iter()
        .any(|(sb, _, _)| sb == target_sandbox);
    if already_attached {
        return Ok(());
    }
    let wants_rw = !read_only && !ephemeral;
    let has_rw_other = existing_attachments
        .iter()
        .any(|(sb, ro, eph)| sb != target_sandbox && !*ro && !*eph);
    if wants_rw && !existing_attachments.is_empty() {
        return Err(SandboxFsmError::VolumeConflict);
    }
    if has_rw_other {
        return Err(SandboxFsmError::VolumeConflict);
    }
    Ok(())
}

/// Validates an exec operation completion transition (`Pending | Running` only).
///
/// # Errors
///
/// Returns [`SandboxFsmError::TerminalState`] if the operation is already
/// terminal (`Succeeded` or `Failed`).
pub const fn validate_exec_completion(already_terminal: bool) -> Result<(), SandboxFsmError> {
    if already_terminal {
        return Err(SandboxFsmError::TerminalState);
    }
    Ok(())
}

/// Validates that an exec operation is still in `Running` phase before
/// committing its terminal `ExecRecord` (`lib.rs`, `lsm_store.rs`).
///
/// # Errors
///
/// Returns [`SandboxFsmError::TerminalState`] if the operation is not `Running`.
pub const fn validate_exec_running_for_completion(is_running: bool) -> Result<(), SandboxFsmError> {
    validate_exec_completion(!is_running)
}

/// Returns `true` iff a sandbox in `observed` state may be assigned to a worker node.
#[must_use]
pub const fn is_assignable_sandbox_state(observed: SandboxState) -> bool {
    !matches!(
        observed,
        SandboxState::Running | SandboxState::Stopping | SandboxState::Stopped
    )
}

/// Validates that an incoming `NodeEvent` matches BOTH the sandbox's active
/// fence stamp AND the target operation's recorded fence stamp (`INV-S1`).
///
/// # Errors
///
/// Returns [`SandboxFsmError::StaleFence`] carrying the sandbox's expected stamp.
pub const fn validate_node_event_fences(
    sandbox_fence: FenceStamp,
    operation_fence: FenceStamp,
    incoming_fence: FenceStamp,
) -> Result<(), SandboxFsmError> {
    if let Err(err) = validate_fence_exact(sandbox_fence, incoming_fence) {
        return Err(err);
    }
    if validate_fence_exact(operation_fence, incoming_fence).is_err() {
        return Err(SandboxFsmError::StaleFence {
            expected: sandbox_fence,
            actual: incoming_fence,
        });
    }
    Ok(())
}

/// Validates an observed lifecycle transition reported by a worker `NodeEvent` (`INV-S2`).
///
/// Enforces:
/// - `Paused -> Dormant` is forbidden (live guest RAM must be resumed or discarded first).
/// - Terminal `Stopped` may never transition to any non-`Stopped` state.
/// - `Failed` may only converge toward `Stopping`, `Stopped`, or `Failed` (never directly
///   back to `Running`/`Paused`/`Dormant` without an explicit assign/restore).
///
/// # Errors
///
/// Returns [`SandboxFsmError::CannotDormantWithDirtyRam`] or
/// [`SandboxFsmError::IllegalTransition`].
pub const fn validate_node_event_transition(
    prev: SandboxState,
    next: SandboxState,
) -> Result<(), SandboxFsmError> {
    match (prev, next) {
        (SandboxState::Paused, SandboxState::Dormant) => {
            Err(SandboxFsmError::CannotDormantWithDirtyRam)
        }
        (SandboxState::Stopped, other) if !matches!(other, SandboxState::Stopped) => {
            Err(SandboxFsmError::IllegalTransition {
                from: prev,
                to: next,
            })
        }
        (SandboxState::Failed, other)
            if !matches!(
                other,
                SandboxState::Stopping | SandboxState::Stopped | SandboxState::Failed
            ) =>
        {
            Err(SandboxFsmError::IllegalTransition {
                from: prev,
                to: next,
            })
        }
        _ => Ok(()),
    }
}

/// Pure declarative post-transition effects computed by
/// [`evaluate_node_event_transition`] and executed uniformly across all
/// control-plane persistence backends (`lib.rs`, `lsm_store.rs`, `normalized_ops.rs`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NodeEventTransitionEffects {
    /// On a failed transition leaving the VM in a steady state (`Running`,
    /// `Paused`, or `Stopped`), revert `desired` to match `observed` so
    /// reconcilers never wedge in permanent `desired != observed`.
    pub revert_desired_to: Option<SandboxState>,
    /// Refresh `last_activity_unix_ms` when `Resume` or `Restore` lands in `Running`.
    pub refresh_activity: bool,
    /// Release `assigned_node` when the sandbox reaches terminal `Stopped`.
    pub clear_assigned_node: bool,
    /// Upsert active checkpoint metadata when a clean `Paused` transition arrives.
    pub record_active_checkpoint: bool,
    /// Emit a metering state-transition audit event when `observed` changed.
    pub emit_metering_transition: bool,
}

/// Authoritative pure `NodeEvent` transition evaluator shared across all
/// control-plane persistence backends (`INV-S1`, `INV-S2`, `INV-S12`).
///
/// # Errors
///
/// Returns [`SandboxFsmError::CannotDormantWithDirtyRam`] or
/// [`SandboxFsmError::IllegalTransition`].
pub const fn evaluate_node_event_transition(
    prev: SandboxState,
    next: SandboxState,
    has_error: bool,
    is_wake_op: bool,
) -> Result<NodeEventTransitionEffects, SandboxFsmError> {
    evaluate_node_event_transition_with_op(prev, next, has_error, is_wake_op, false)
}

/// Variant of [`evaluate_node_event_transition`] that also enforces zero-pause
/// `LiveDiskSnapshot` invariants (`INV-S14`): a successful live disk snapshot
/// MUST observe `SandboxState::Running`, records an active checkpoint, keeps
/// `assigned_node` intact, and never pauses or stops the sandbox.
///
/// # Errors
///
/// Returns [`SandboxFsmError::CannotDormantWithDirtyRam`] or
/// [`SandboxFsmError::IllegalTransition`].
pub const fn evaluate_node_event_transition_with_op(
    prev: SandboxState,
    next: SandboxState,
    has_error: bool,
    is_wake_op: bool,
    is_live_disk_snapshot: bool,
) -> Result<NodeEventTransitionEffects, SandboxFsmError> {
    if let Err(err) = validate_node_event_transition(prev, next) {
        return Err(err);
    }
    if is_live_disk_snapshot && !has_error && !matches!(next, SandboxState::Running) {
        return Err(SandboxFsmError::IllegalTransition {
            from: prev,
            to: next,
        });
    }
    let revert_desired_to = if has_error {
        match next {
            SandboxState::Running | SandboxState::Paused | SandboxState::Stopped => Some(next),
            SandboxState::Creating
            | SandboxState::Dormant
            | SandboxState::Stopping
            | SandboxState::Failed => None,
        }
    } else {
        None
    };
    Ok(NodeEventTransitionEffects {
        revert_desired_to,
        refresh_activity: matches!(next, SandboxState::Running) && is_wake_op,
        clear_assigned_node: matches!(next, SandboxState::Stopped),
        record_active_checkpoint: !has_error
            && (matches!(next, SandboxState::Paused)
                || (is_live_disk_snapshot && matches!(next, SandboxState::Running))),
        emit_metering_transition: !matches!(
            (prev, next),
            (SandboxState::Creating, SandboxState::Creating)
                | (SandboxState::Running, SandboxState::Running)
                | (SandboxState::Paused, SandboxState::Paused)
                | (SandboxState::Dormant, SandboxState::Dormant)
                | (SandboxState::Stopping, SandboxState::Stopping)
                | (SandboxState::Stopped, SandboxState::Stopped)
                | (SandboxState::Failed, SandboxState::Failed)
        ),
    })
}

/// Pure sandbox record tracked inside [`SandboxClusterState`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PureSandboxRecord {
    pub tenant: u8,
    pub observed: SandboxState,
    pub assigned_node: Option<u8>,
    pub fence: FenceStamp,
    pub has_checkpoint: bool,
    pub dormant_upper_dirty: bool,
    pub dormant_upper_flushed: bool,
    pub attached_rw_volume: Option<u8>,
}

/// Pure canonical cluster state for exhaustive BFS verification of sandbox
/// lifecycle, fencing, Dormant `L0` wake, RW volume exclusivity, and
/// cross-tenant non-interference.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct SandboxClusterState {
    pub sandboxes: BTreeMap<u8, PureSandboxRecord>,
    /// Live VM processes per `(node_id, sandbox_id) -> FenceStamp`.
    pub live_vms: BTreeMap<(u8, u8), FenceStamp>,
    /// Monotonic high-water fence remembered per `(node_id, sandbox_id)` even
    /// after `Destroy` (models `LoopbackNode::fences` retention fix).
    pub worker_fence_hwm: BTreeMap<(u8, u8), FenceStamp>,
    /// Volume owners `vol_id -> (tenant, Option<rw_sandbox_id>)`.
    pub volumes: BTreeMap<u8, (u8, Option<u8>)>,
    /// Nodes currently cordoned/unavailable for new assignments.
    pub cordoned_nodes: BTreeSet<u8>,
}

/// Events accepted by [`SandboxFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SandboxEvent {
    Create {
        caller_tenant: u8,
        sandbox_id: u8,
        volume_id: Option<u8>,
    },
    Assign {
        caller_tenant: u8,
        sandbox_id: u8,
        node_id: u8,
    },
    NodeStarted {
        sandbox_id: u8,
        node_id: u8,
        fence: FenceStamp,
    },
    Pause {
        caller_tenant: u8,
        sandbox_id: u8,
        node_id: u8,
        fence: FenceStamp,
    },
    /// Zero-pause, zero-egress-fence live disk-only checkpoint while the
    /// sandbox stays strictly `Running` on `node_id` with its live VM intact.
    LiveDiskSnapshot {
        caller_tenant: u8,
        sandbox_id: u8,
        node_id: u8,
        fence: FenceStamp,
    },
    EnterDormant {
        caller_tenant: u8,
        sandbox_id: u8,
        node_id: u8,
        fence: FenceStamp,
    },
    DormantWrite {
        caller_tenant: u8,
        sandbox_id: u8,
    },
    DormantFlushAndWake {
        caller_tenant: u8,
        sandbox_id: u8,
        node_id: u8,
        flush_succeeded: bool,
    },
    EmergencyCheckpoint {
        sandbox_id: u8,
        node_id: u8,
        fence: FenceStamp,
    },
    NodeRestart {
        node_id: u8,
    },
    Destroy {
        caller_tenant: u8,
        sandbox_id: u8,
    },
}

/// Explicit side effects emitted by [`SandboxFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SandboxEffect {
    DispatchStart {
        sandbox_id: u8,
        node_id: u8,
        fence: FenceStamp,
    },
    FlushDormantUpper {
        sandbox_id: u8,
        node_id: u8,
    },
    DetachVolume {
        volume_id: u8,
        sandbox_id: u8,
    },
    DestroyVm {
        sandbox_id: u8,
        node_id: u8,
    },
}

/// Authoritative pure Sans-I/O Sandbox Lifecycle & Fencing FSM.
pub struct SandboxFsm;

impl SandboxFsm {
    fn check_tenant(rec: &PureSandboxRecord, caller_tenant: u8) -> Result<(), SandboxFsmError> {
        if rec.tenant != caller_tenant {
            return Err(SandboxFsmError::CrossTenantAccess);
        }
        Ok(())
    }

    fn detach_volume(
        next: &mut SandboxClusterState,
        sandbox_id: u8,
        effects: &mut Vec<SandboxEffect>,
    ) {
        if let Some(sb) = next.sandboxes.get_mut(&sandbox_id)
            && let Some(vol_id) = sb.attached_rw_volume.take()
        {
            if let Some((_, owner)) = next.volumes.get_mut(&vol_id)
                && *owner == Some(sandbox_id)
            {
                *owner = None;
            }
            effects.push(SandboxEffect::DetachVolume {
                volume_id: vol_id,
                sandbox_id,
            });
        }
    }
}

impl PureStateMachine for SandboxFsm {
    type State = SandboxClusterState;
    type Event = SandboxEvent;
    type Effect = SandboxEffect;
    type Error = SandboxFsmError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match *event {
            SandboxEvent::Create {
                caller_tenant,
                sandbox_id,
                volume_id,
            } => {
                if next.sandboxes.contains_key(&sandbox_id) {
                    return Err(SandboxFsmError::AlreadyExists);
                }
                if let Some(vol_id) = volume_id {
                    let Some((vol_tenant, owner)) = next.volumes.get_mut(&vol_id) else {
                        return Err(SandboxFsmError::NotFound);
                    };
                    if *vol_tenant != caller_tenant {
                        return Err(SandboxFsmError::CrossTenantAccess);
                    }
                    if owner.is_some() {
                        return Err(SandboxFsmError::VolumeConflict);
                    }
                    *owner = Some(sandbox_id);
                }
                next.sandboxes.insert(
                    sandbox_id,
                    PureSandboxRecord {
                        tenant: caller_tenant,
                        observed: SandboxState::Creating,
                        assigned_node: None,
                        fence: FenceStamp::new(0, 0),
                        has_checkpoint: false,
                        dormant_upper_dirty: false,
                        dormant_upper_flushed: false,
                        attached_rw_volume: volume_id,
                    },
                );
            }
            SandboxEvent::Assign {
                caller_tenant,
                sandbox_id,
                node_id,
            } => {
                if next.cordoned_nodes.contains(&node_id) {
                    return Err(SandboxFsmError::NodeUnavailable);
                }
                let Some(sb) = next.sandboxes.get_mut(&sandbox_id) else {
                    return Err(SandboxFsmError::NotFound);
                };
                Self::check_tenant(sb, caller_tenant)?;
                if matches!(sb.observed, SandboxState::Stopped | SandboxState::Failed)
                    || sb.assigned_node.is_some()
                    || sb.observed == SandboxState::Dormant
                {
                    return Err(SandboxFsmError::IllegalTransition {
                        from: sb.observed,
                        to: SandboxState::Running,
                    });
                }
                let next_fence = sb.fence.next_generation();
                sb.fence = next_fence;
                sb.assigned_node = Some(node_id);
                effects.push(SandboxEffect::DispatchStart {
                    sandbox_id,
                    node_id,
                    fence: next_fence,
                });
            }
            SandboxEvent::NodeStarted {
                sandbox_id,
                node_id,
                fence,
            } => {
                let Some(sb) = next.sandboxes.get_mut(&sandbox_id) else {
                    return Err(SandboxFsmError::NotFound);
                };
                validate_fence_exact(sb.fence, fence)?;
                if sb.assigned_node != Some(node_id) {
                    return Err(SandboxFsmError::WrongOwnerNode);
                }
                if !sb.observed.can_transition_to(SandboxState::Running) {
                    return Err(SandboxFsmError::IllegalTransition {
                        from: sb.observed,
                        to: SandboxState::Running,
                    });
                }
                if let Some(hwm) = next.worker_fence_hwm.get(&(node_id, sandbox_id))
                    && !hwm.is_older_than(fence)
                {
                    return Err(SandboxFsmError::StaleFence {
                        expected: *hwm,
                        actual: fence,
                    });
                }
                next.worker_fence_hwm.insert((node_id, sandbox_id), fence);
                // Ensure no stale live VM remains on any other node.
                next.live_vms.retain(|&(_, sb_id), _| sb_id != sandbox_id);
                next.live_vms.insert((node_id, sandbox_id), fence);
                sb.observed = SandboxState::Running;
            }
            SandboxEvent::Pause {
                caller_tenant,
                sandbox_id,
                node_id,
                fence,
            } => {
                let Some(sb) = next.sandboxes.get_mut(&sandbox_id) else {
                    return Err(SandboxFsmError::NotFound);
                };
                Self::check_tenant(sb, caller_tenant)?;
                validate_fence_exact(sb.fence, fence)?;
                if sb.assigned_node != Some(node_id) {
                    return Err(SandboxFsmError::WrongOwnerNode);
                }
                if !sb.observed.can_transition_to(SandboxState::Paused) {
                    return Err(SandboxFsmError::IllegalTransition {
                        from: sb.observed,
                        to: SandboxState::Paused,
                    });
                }
                sb.observed = SandboxState::Paused;
                sb.has_checkpoint = true;
                sb.assigned_node = None;
                sb.fence = sb.fence.next_fence();
                next.live_vms.remove(&(node_id, sandbox_id));
            }
            SandboxEvent::LiveDiskSnapshot {
                caller_tenant,
                sandbox_id,
                node_id,
                fence,
            } => {
                let Some(sb) = next.sandboxes.get_mut(&sandbox_id) else {
                    return Err(SandboxFsmError::NotFound);
                };
                Self::check_tenant(sb, caller_tenant)?;
                validate_fence_exact(sb.fence, fence)?;
                if sb.assigned_node != Some(node_id) {
                    return Err(SandboxFsmError::WrongOwnerNode);
                }
                if sb.observed != SandboxState::Running {
                    return Err(SandboxFsmError::IllegalTransition {
                        from: sb.observed,
                        to: SandboxState::Running,
                    });
                }
                // Sandbox stays strictly `Running` on `node_id` with its live
                // VM and active network untouched!
                sb.has_checkpoint = true;
            }
            SandboxEvent::EnterDormant {
                caller_tenant,
                sandbox_id,
                node_id,
                fence,
            } => {
                let Some(sb) = next.sandboxes.get_mut(&sandbox_id) else {
                    return Err(SandboxFsmError::NotFound);
                };
                Self::check_tenant(sb, caller_tenant)?;
                if sb.observed == SandboxState::Paused {
                    return Err(SandboxFsmError::CannotDormantWithDirtyRam);
                }
                validate_fence_exact(sb.fence, fence)?;
                if sb.assigned_node != Some(node_id) {
                    return Err(SandboxFsmError::WrongOwnerNode);
                }
                if !sb.observed.can_transition_to(SandboxState::Dormant) {
                    return Err(SandboxFsmError::IllegalTransition {
                        from: sb.observed,
                        to: SandboxState::Dormant,
                    });
                }
                sb.observed = SandboxState::Dormant;
                sb.assigned_node = None;
                sb.fence = sb.fence.next_fence();
                sb.dormant_upper_dirty = false;
                sb.dormant_upper_flushed = true;
                next.live_vms.remove(&(node_id, sandbox_id));
            }
            SandboxEvent::DormantWrite {
                caller_tenant,
                sandbox_id,
            } => {
                let Some(sb) = next.sandboxes.get_mut(&sandbox_id) else {
                    return Err(SandboxFsmError::NotFound);
                };
                Self::check_tenant(sb, caller_tenant)?;
                if sb.observed != SandboxState::Dormant {
                    return Err(SandboxFsmError::IllegalTransition {
                        from: sb.observed,
                        to: SandboxState::Dormant,
                    });
                }
                sb.dormant_upper_dirty = true;
                sb.dormant_upper_flushed = false;
            }
            SandboxEvent::DormantFlushAndWake {
                caller_tenant,
                sandbox_id,
                node_id,
                flush_succeeded,
            } => {
                if next.cordoned_nodes.contains(&node_id) {
                    return Err(SandboxFsmError::NodeUnavailable);
                }
                let Some(sb) = next.sandboxes.get_mut(&sandbox_id) else {
                    return Err(SandboxFsmError::NotFound);
                };
                Self::check_tenant(sb, caller_tenant)?;
                if sb.observed != SandboxState::Dormant {
                    return Err(SandboxFsmError::IllegalTransition {
                        from: sb.observed,
                        to: SandboxState::Running,
                    });
                }
                if !flush_succeeded {
                    // Fail closed: keep sandbox Dormant and preserve dirty upper tar!
                    return Err(SandboxFsmError::DormantFlushRequired);
                }
                let next_fence = sb.fence.next_generation();
                sb.fence = next_fence;
                sb.assigned_node = Some(node_id);
                sb.observed = SandboxState::Running;
                sb.dormant_upper_dirty = false;
                sb.dormant_upper_flushed = true;
                next.worker_fence_hwm
                    .insert((node_id, sandbox_id), next_fence);
                next.live_vms.retain(|&(_, sb_id), _| sb_id != sandbox_id);
                next.live_vms.insert((node_id, sandbox_id), next_fence);
                effects.push(SandboxEffect::FlushDormantUpper {
                    sandbox_id,
                    node_id,
                });
            }
            SandboxEvent::EmergencyCheckpoint {
                sandbox_id,
                node_id,
                fence,
            } => {
                let Some(sb) = next.sandboxes.get_mut(&sandbox_id) else {
                    return Err(SandboxFsmError::NotFound);
                };
                let expected_owner = sb.assigned_node.map(|n| n.to_string());
                let reporter = node_id.to_string();
                let bumped = validate_emergency_checkpoint(
                    sb.observed,
                    expected_owner.as_deref(),
                    &reporter,
                    sb.fence,
                    fence,
                )?;
                sb.observed = SandboxState::Paused;
                sb.has_checkpoint = true;
                sb.assigned_node = None;
                sb.fence = bumped;
                next.live_vms.remove(&(node_id, sandbox_id));
            }
            SandboxEvent::NodeRestart { node_id } => {
                next.live_vms.retain(|&(n, _), _| n != node_id);
                let affected: Vec<u8> = next
                    .sandboxes
                    .iter()
                    .filter(|(_, sb)| sb.assigned_node == Some(node_id))
                    .map(|(&id, _)| id)
                    .collect();
                for sb_id in affected {
                    if let Some(sb) = next.sandboxes.get_mut(&sb_id) {
                        sb.assigned_node = None;
                        sb.fence = sb.fence.next_fence();
                        if !matches!(
                            sb.observed,
                            SandboxState::Paused | SandboxState::Stopped | SandboxState::Dormant
                        ) {
                            sb.observed = SandboxState::Failed;
                        }
                    }
                    if next
                        .sandboxes
                        .get(&sb_id)
                        .is_some_and(|sb| sb.observed == SandboxState::Failed)
                    {
                        Self::detach_volume(&mut next, sb_id, &mut effects);
                    }
                }
            }
            SandboxEvent::Destroy {
                caller_tenant,
                sandbox_id,
            } => {
                let Some(sb) = next.sandboxes.get_mut(&sandbox_id) else {
                    return Err(SandboxFsmError::NotFound);
                };
                Self::check_tenant(sb, caller_tenant)?;
                if sb.observed == SandboxState::Stopped {
                    return Err(SandboxFsmError::TerminalState);
                }
                let prev_node = sb.assigned_node.take();
                sb.observed = SandboxState::Stopped;
                sb.fence = sb.fence.next_fence();
                if let Some(n) = prev_node {
                    next.live_vms.remove(&(n, sandbox_id));
                    effects.push(SandboxEffect::DestroyVm {
                        sandbox_id,
                        node_id: n,
                    });
                }
                Self::detach_volume(&mut next, sandbox_id, &mut effects);
            }
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        // 1. NoSplitBrain & LiveVmMatchesOwner: every live VM `(node_id, sb_id)`
        //    must match `sb.assigned_node == Some(node_id)` (which structurally
        //    guarantees at most one live VM per sandbox across all nodes),
        //    match `sb.fence`, and never belong to a terminal sandbox.
        for (&(node_id, sb_id), &vm_fence) in &state.live_vms {
            let Some(sb) = state.sandboxes.get(&sb_id) else {
                return Err("NoOrphanLiveVm");
            };
            if sb.observed == SandboxState::Stopped || sb.observed == SandboxState::Failed {
                return Err("NoLeakedVmOnTerminalSandbox");
            }
            if sb.assigned_node != Some(node_id) {
                return Err("LiveVmMatchesAssignedOwner");
            }
            if sb.fence != vm_fence {
                return Err("LiveVmMatchesCurrentFence");
            }
        }

        // 2. NoDormantDataLoss & Terminal volume cleanup & Tenant non-interference.
        for (&sb_id, sb) in &state.sandboxes {
            if sb.observed == SandboxState::Running && sb.dormant_upper_dirty {
                return Err("NoDormantDataLoss");
            }
            if matches!(sb.observed, SandboxState::Stopped | SandboxState::Failed) {
                if sb.assigned_node.is_some() {
                    return Err("TerminalSandboxHasNoOwner");
                }
                if sb.attached_rw_volume.is_some() {
                    return Err("TerminalSandboxDetachesRwVolume");
                }
            }
            if let Some(vol_id) = sb.attached_rw_volume {
                let Some(&(vol_tenant, owner)) = state.volumes.get(&vol_id) else {
                    return Err("AttachedVolumeExists");
                };
                if vol_tenant != sb.tenant {
                    return Err("VolumeTenantNonInterference");
                }
                if owner != Some(sb_id) {
                    return Err("VolumeAttachmentBijection");
                }
            }
        }

        // 3. Volume reverse bijection: no volume points to a non-existent or unattached sandbox.
        for (&vol_id, &(_vol_tenant, owner)) in &state.volumes {
            if let Some(sb_id) = owner {
                let Some(sb) = state.sandboxes.get(&sb_id) else {
                    return Err("VolumeOwnerExists");
                };
                if sb.attached_rw_volume != Some(vol_id) {
                    return Err("VolumeExclusiveAndTenantScoped");
                }
            }
        }

        let _ = TenantScopeError::CrossTenantAccessDenied;
        Ok(())
    }
}

/// Pure lock-free idempotency slot state (`StorageLsmIdemTransaction.tla`
/// `NoIdemSlotLivelock`, `INV-S9`), serialized as a single `u8` in `LsmStore`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum IdemSlotState {
    #[default]
    Pending = 0,
    Committed = 1,
    Aborted = 2,
}

impl IdemSlotState {
    /// Encodes the state into its canonical `AtomicU8` representation.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a stored `AtomicU8` value, failing closed to [`Self::Aborted`] on
    /// any unexpected wire byte so waiters never spin-livelock forever.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Pending,
            1 => Self::Committed,
            _ => Self::Aborted,
        }
    }

    /// Returns `true` once the slot is settled (`Committed` or `Aborted`).
    #[must_use]
    pub const fn is_settled(self) -> bool {
        !matches!(self, Self::Pending)
    }
}

/// Input event driving an in-flight idempotency slot guard.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum IdemSlotEvent {
    /// Durable commit succeeded; publish `Committed` and disarm drop abort.
    Commit,
    /// RAII guard dropped (normal exit after commit, or early `?` / panic abort).
    DropGuard,
}

/// Side-effect emitted by [`IdemSlotFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdemSlotEffect {
    /// Store `Committed` (`Release`) so waiting callers replay the committed op.
    PublishCommitted,
    /// Remove the pending map entry and store `Aborted` (`Release`) so waiting
    /// callers retry immediately without spin-livelock.
    RemoveAndPublishAborted,
}

/// Pure Sans-I/O idempotency slot guard state machine (`StorageLsmIdemTransaction.tla`).
pub struct IdemSlotFsm;

impl IdemSlotFsm {
    /// Zero-allocation `const fn` transition used directly on `LsmStore`'s
    /// lock-free hot path.
    #[must_use]
    pub const fn transition(
        state: IdemSlotState,
        event: IdemSlotEvent,
    ) -> (IdemSlotState, Option<IdemSlotEffect>) {
        match (state, event) {
            (IdemSlotState::Pending, IdemSlotEvent::Commit) => (
                IdemSlotState::Committed,
                Some(IdemSlotEffect::PublishCommitted),
            ),
            (IdemSlotState::Pending, IdemSlotEvent::DropGuard) => (
                IdemSlotState::Aborted,
                Some(IdemSlotEffect::RemoveAndPublishAborted),
            ),
            (settled, IdemSlotEvent::Commit | IdemSlotEvent::DropGuard) => (settled, None),
        }
    }
}

impl PureStateMachine for IdemSlotFsm {
    type State = IdemSlotState;
    type Event = IdemSlotEvent;
    type Effect = IdemSlotEffect;
    type Error = &'static str;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let (next, effect) = Self::transition(*state, *event);
        Ok(StepOutcome {
            state: next,
            effects: effect.into_iter().collect(),
        })
    }

    fn check_invariants(_state: &Self::State) -> Result<(), &'static str> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        FenceStamp, IdemSlotEffect, IdemSlotEvent, IdemSlotFsm, IdemSlotState,
        NodeEventTransitionEffects, SandboxClusterState, SandboxEvent, SandboxFsm, SandboxFsmError,
        evaluate_node_event_transition, evaluate_node_event_transition_with_op,
        is_assignable_sandbox_state, validate_emergency_checkpoint, validate_exec_completion,
        validate_exec_running_for_completion, validate_node_event_fences,
        validate_node_event_transition, validate_volume_attach,
    };
    use crate::SandboxState;
    use crate::fsm::bfs_verify;

    #[test]
    fn exhaustive_bfs_proves_sandbox_lifecycle_fencing_and_tenant_non_interference() {
        let mut init = SandboxClusterState::default();
        init.volumes.insert(1, (1, None)); // vol 1 belongs to tenant 1

        let report = bfs_verify::<SandboxFsm, _>(
            init,
            |s| {
                let mut acts = Vec::new();
                // Cross-tenant attacker (tenant 2) tries every action against tenant 1's sandbox & volume.
                for tenant in [1_u8, 2_u8] {
                    acts.push(SandboxEvent::Create {
                        caller_tenant: tenant,
                        sandbox_id: 1,
                        volume_id: Some(1),
                    });
                    for node_id in [1_u8, 2_u8] {
                        acts.push(SandboxEvent::Assign {
                            caller_tenant: tenant,
                            sandbox_id: 1,
                            node_id,
                        });
                        acts.push(SandboxEvent::DormantFlushAndWake {
                            caller_tenant: tenant,
                            sandbox_id: 1,
                            node_id,
                            flush_succeeded: true,
                        });
                        acts.push(SandboxEvent::DormantFlushAndWake {
                            caller_tenant: tenant,
                            sandbox_id: 1,
                            node_id,
                            flush_succeeded: false,
                        });
                    }
                    acts.push(SandboxEvent::DormantWrite {
                        caller_tenant: tenant,
                        sandbox_id: 1,
                    });
                    acts.push(SandboxEvent::Destroy {
                        caller_tenant: tenant,
                        sandbox_id: 1,
                    });
                }
                if let Some(sb) = s.sandboxes.get(&1) {
                    let cur_fence = sb.fence;
                    let stale_fence = FenceStamp::new(
                        cur_fence.generation.saturating_sub(1),
                        cur_fence.fence_token.saturating_sub(1),
                    );
                    for node_id in [1_u8, 2_u8] {
                        for fence in [cur_fence, stale_fence] {
                            acts.push(SandboxEvent::NodeStarted {
                                sandbox_id: 1,
                                node_id,
                                fence,
                            });
                            acts.push(SandboxEvent::Pause {
                                caller_tenant: 1,
                                sandbox_id: 1,
                                node_id,
                                fence,
                            });
                            acts.push(SandboxEvent::EnterDormant {
                                caller_tenant: 1,
                                sandbox_id: 1,
                                node_id,
                                fence,
                            });
                            acts.push(SandboxEvent::EmergencyCheckpoint {
                                sandbox_id: 1,
                                node_id,
                                fence,
                            });
                        }
                    }
                }
                acts.push(SandboxEvent::NodeRestart { node_id: 1 });
                acts.push(SandboxEvent::NodeRestart { node_id: 2 });
                acts
            },
            10_000,
        )
        .expect("SandboxFsm must satisfy all safety invariants across all reachable states");

        assert!(report.states_explored >= 15);
        assert!(report.transitions_checked >= 200);
        assert!(report.rejected_transitions > 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn direct_validators_enforce_emergency_checkpoint_and_rw_volume_exclusivity() {
        let bumped = validate_emergency_checkpoint(
            SandboxState::Running,
            Some("node-a"),
            "node-a",
            FenceStamp::new(2, 5),
            FenceStamp::new(2, 5),
        )
        .expect("valid emergency checkpoint");
        assert_eq!(bumped, FenceStamp::new(2, 6));

        assert_eq!(
            validate_emergency_checkpoint(
                SandboxState::Running,
                Some("node-a"),
                "node-b",
                FenceStamp::new(2, 5),
                FenceStamp::new(2, 5),
            ),
            Err(SandboxFsmError::WrongOwnerNode)
        );
        assert_eq!(
            validate_emergency_checkpoint(
                SandboxState::Stopped,
                Some("node-a"),
                "node-a",
                FenceStamp::new(2, 5),
                FenceStamp::new(2, 5),
            ),
            Err(SandboxFsmError::TerminalState)
        );

        let existing = vec![("sb-1".to_owned(), false, false)];
        assert_eq!(
            validate_volume_attach(false, &existing, "sb-2", false, false),
            Err(SandboxFsmError::VolumeConflict)
        );
        assert_eq!(
            validate_volume_attach(false, &existing, "sb-2", true, false),
            Err(SandboxFsmError::VolumeConflict)
        );
        assert_eq!(
            validate_volume_attach(false, &existing, "sb-2", false, true),
            Err(SandboxFsmError::VolumeConflict)
        );
        assert_eq!(
            validate_volume_attach(false, &existing, "sb-1", false, false),
            Ok(())
        );
        // Empty attachments allow RW; existing RO/ephemeral allows another RO/ephemeral, rejects RW.
        assert_eq!(
            validate_volume_attach(false, &[], "sb-1", false, false),
            Ok(())
        );
        let existing_ro = vec![("sb-1".to_owned(), true, false)];
        assert_eq!(
            validate_volume_attach(false, &existing_ro, "sb-2", true, false),
            Ok(())
        );
        assert_eq!(
            validate_volume_attach(false, &existing_ro, "sb-2", false, true),
            Ok(())
        );
        assert_eq!(
            validate_volume_attach(false, &existing_ro, "sb-2", false, false),
            Err(SandboxFsmError::VolumeConflict)
        );
        let existing_eph = vec![("sb-1".to_owned(), false, true)];
        assert_eq!(
            validate_volume_attach(false, &existing_eph, "sb-2", true, false),
            Ok(())
        );
        assert_eq!(
            validate_volume_attach(true, &[], "sb-2", true, false),
            Err(SandboxFsmError::VolumeDeleting)
        );

        // Exec completion, assignability, node-event fences, and transition effects.
        assert_eq!(validate_exec_completion(false), Ok(()));
        assert_eq!(
            validate_exec_completion(true),
            Err(SandboxFsmError::TerminalState)
        );
        assert_eq!(validate_exec_running_for_completion(true), Ok(()));
        assert_eq!(
            validate_exec_running_for_completion(false),
            Err(SandboxFsmError::TerminalState)
        );

        assert!(is_assignable_sandbox_state(SandboxState::Creating));
        assert!(is_assignable_sandbox_state(SandboxState::Paused));
        assert!(is_assignable_sandbox_state(SandboxState::Dormant));
        assert!(is_assignable_sandbox_state(SandboxState::Failed));
        assert!(!is_assignable_sandbox_state(SandboxState::Running));
        assert!(!is_assignable_sandbox_state(SandboxState::Stopping));
        assert!(!is_assignable_sandbox_state(SandboxState::Stopped));

        let f_ok = FenceStamp::new(2, 5);
        assert_eq!(validate_node_event_fences(f_ok, f_ok, f_ok), Ok(()));
        assert_eq!(
            validate_node_event_fences(f_ok, f_ok, FenceStamp::new(2, 4)),
            Err(SandboxFsmError::StaleFence {
                expected: f_ok,
                actual: FenceStamp::new(2, 4),
            })
        );
        assert_eq!(
            validate_node_event_fences(f_ok, FenceStamp::new(2, 4), f_ok),
            Err(SandboxFsmError::StaleFence {
                expected: f_ok,
                actual: f_ok,
            })
        );

        assert_eq!(
            validate_node_event_transition(SandboxState::Paused, SandboxState::Dormant),
            Err(SandboxFsmError::CannotDormantWithDirtyRam)
        );
        assert_eq!(
            validate_node_event_transition(SandboxState::Stopped, SandboxState::Running),
            Err(SandboxFsmError::IllegalTransition {
                from: SandboxState::Stopped,
                to: SandboxState::Running,
            })
        );
        assert_eq!(
            validate_node_event_transition(SandboxState::Stopped, SandboxState::Stopped),
            Ok(())
        );
        assert_eq!(
            validate_node_event_transition(SandboxState::Failed, SandboxState::Running),
            Err(SandboxFsmError::IllegalTransition {
                from: SandboxState::Failed,
                to: SandboxState::Running,
            })
        );
        assert_eq!(
            validate_node_event_transition(SandboxState::Failed, SandboxState::Stopped),
            Ok(())
        );
        assert_eq!(
            validate_node_event_transition(SandboxState::Failed, SandboxState::Stopping),
            Ok(())
        );
        assert_eq!(
            validate_node_event_transition(SandboxState::Failed, SandboxState::Failed),
            Ok(())
        );

        assert_eq!(
            evaluate_node_event_transition(
                SandboxState::Running,
                SandboxState::Paused,
                false,
                false
            ),
            Ok(NodeEventTransitionEffects {
                revert_desired_to: None,
                refresh_activity: false,
                clear_assigned_node: false,
                record_active_checkpoint: true,
                emit_metering_transition: true,
            })
        );
        assert_eq!(
            evaluate_node_event_transition(
                SandboxState::Running,
                SandboxState::Running,
                true,
                false
            ),
            Ok(NodeEventTransitionEffects {
                revert_desired_to: Some(SandboxState::Running),
                refresh_activity: false,
                clear_assigned_node: false,
                record_active_checkpoint: false,
                emit_metering_transition: false,
            })
        );
        assert_eq!(
            evaluate_node_event_transition(
                SandboxState::Paused,
                SandboxState::Running,
                false,
                true
            ),
            Ok(NodeEventTransitionEffects {
                revert_desired_to: None,
                refresh_activity: true,
                clear_assigned_node: false,
                record_active_checkpoint: false,
                emit_metering_transition: true,
            })
        );
        assert_eq!(
            evaluate_node_event_transition(
                SandboxState::Running,
                SandboxState::Stopped,
                true,
                false
            ),
            Ok(NodeEventTransitionEffects {
                revert_desired_to: Some(SandboxState::Stopped),
                refresh_activity: false,
                clear_assigned_node: true,
                record_active_checkpoint: false,
                emit_metering_transition: true,
            })
        );
        assert_eq!(
            evaluate_node_event_transition(
                SandboxState::Running,
                SandboxState::Failed,
                true,
                false
            ),
            Ok(NodeEventTransitionEffects {
                revert_desired_to: None,
                refresh_activity: false,
                clear_assigned_node: false,
                record_active_checkpoint: false,
                emit_metering_transition: true,
            })
        );
        // LiveDiskSnapshot keeps observed == Running, records active checkpoint,
        // keeps assigned_node intact, and rejects any non-Running clean observation.
        assert_eq!(
            evaluate_node_event_transition_with_op(
                SandboxState::Running,
                SandboxState::Running,
                false,
                false,
                true
            ),
            Ok(NodeEventTransitionEffects {
                revert_desired_to: None,
                refresh_activity: false,
                clear_assigned_node: false,
                record_active_checkpoint: true,
                emit_metering_transition: false,
            })
        );
        assert_eq!(
            evaluate_node_event_transition_with_op(
                SandboxState::Running,
                SandboxState::Paused,
                false,
                false,
                true
            ),
            Err(SandboxFsmError::IllegalTransition {
                from: SandboxState::Running,
                to: SandboxState::Paused,
            })
        );
        assert_eq!(
            evaluate_node_event_transition_with_op(
                SandboxState::Running,
                SandboxState::Running,
                true,
                false,
                true
            ),
            Ok(NodeEventTransitionEffects {
                revert_desired_to: Some(SandboxState::Running),
                refresh_activity: false,
                clear_assigned_node: false,
                record_active_checkpoint: false,
                emit_metering_transition: false,
            })
        );
        let _ = BTreeMap::<u8, u8>::new();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sandbox_fsm_lifecycle_fencing_and_anti_vacuity_invariants() {
        use crate::fsm::PureStateMachine;

        let mut st = SandboxClusterState::default();
        st.volumes.insert(1, (1, None));
        st.volumes.insert(2, (2, None));

        // Create two sandboxes (sb 1 on tenant 1, sb 2 on tenant 2) so retain() checks
        // verify sibling sandboxes' live VMs are preserved.
        st = SandboxFsm::step(
            &st,
            &SandboxEvent::Create {
                caller_tenant: 1,
                sandbox_id: 1,
                volume_id: Some(1),
            },
        )
        .unwrap()
        .state;
        st = SandboxFsm::step(
            &st,
            &SandboxEvent::Create {
                caller_tenant: 2,
                sandbox_id: 2,
                volume_id: Some(2),
            },
        )
        .unwrap()
        .state;

        // Cross-tenant assign rejected; owner assign succeeds.
        assert_eq!(
            SandboxFsm::step(
                &st,
                &SandboxEvent::Assign {
                    caller_tenant: 2,
                    sandbox_id: 1,
                    node_id: 1,
                },
            ),
            Err(SandboxFsmError::CrossTenantAccess)
        );
        st = SandboxFsm::step(
            &st,
            &SandboxEvent::Assign {
                caller_tenant: 1,
                sandbox_id: 1,
                node_id: 1,
            },
        )
        .unwrap()
        .state;
        st = SandboxFsm::step(
            &st,
            &SandboxEvent::Assign {
                caller_tenant: 2,
                sandbox_id: 2,
                node_id: 2,
            },
        )
        .unwrap()
        .state;
        let f1 = st.sandboxes[&1].fence;
        let f2 = st.sandboxes[&2].fence;

        // Pause rejected while still Creating; EnterDormant rejected from Failed.
        assert_eq!(
            SandboxFsm::step(
                &st,
                &SandboxEvent::Pause {
                    caller_tenant: 1,
                    sandbox_id: 1,
                    node_id: 1,
                    fence: f1,
                },
            ),
            Err(SandboxFsmError::IllegalTransition {
                from: SandboxState::Creating,
                to: SandboxState::Paused,
            })
        );
        let mut failed_with_node = st.clone();
        failed_with_node.sandboxes.get_mut(&1).unwrap().observed = SandboxState::Failed;
        assert_eq!(
            SandboxFsm::step(
                &failed_with_node,
                &SandboxEvent::EnterDormant {
                    caller_tenant: 1,
                    sandbox_id: 1,
                    node_id: 1,
                    fence: f1,
                },
            ),
            Err(SandboxFsmError::IllegalTransition {
                from: SandboxState::Failed,
                to: SandboxState::Dormant,
            })
        );

        // Start sb 2 then sb 1; starting sb 1 must keep sb 2's live VM intact!
        st = SandboxFsm::step(
            &st,
            &SandboxEvent::NodeStarted {
                sandbox_id: 2,
                node_id: 2,
                fence: f2,
            },
        )
        .unwrap()
        .state;
        st = SandboxFsm::step(
            &st,
            &SandboxEvent::NodeStarted {
                sandbox_id: 1,
                node_id: 1,
                fence: f1,
            },
        )
        .unwrap()
        .state;
        assert!(st.live_vms.contains_key(&(1, 1)));
        assert!(st.live_vms.contains_key(&(2, 2)));
        assert!(SandboxFsm::check_invariants(&st).is_ok());

        // LiveDiskSnapshot keeps sandbox strictly Running with active live VM
        // intact, sets has_checkpoint, and rejects cross-tenant / wrong-node / stale-fence calls.
        assert_eq!(
            SandboxFsm::step(
                &st,
                &SandboxEvent::LiveDiskSnapshot {
                    caller_tenant: 2,
                    sandbox_id: 1,
                    node_id: 1,
                    fence: f1,
                },
            ),
            Err(SandboxFsmError::CrossTenantAccess)
        );
        assert_eq!(
            SandboxFsm::step(
                &st,
                &SandboxEvent::LiveDiskSnapshot {
                    caller_tenant: 1,
                    sandbox_id: 1,
                    node_id: 2,
                    fence: f1,
                },
            ),
            Err(SandboxFsmError::WrongOwnerNode)
        );
        assert_eq!(
            SandboxFsm::step(
                &st,
                &SandboxEvent::LiveDiskSnapshot {
                    caller_tenant: 1,
                    sandbox_id: 1,
                    node_id: 1,
                    fence: FenceStamp::new(0, 0),
                },
            ),
            Err(SandboxFsmError::StaleFence {
                expected: f1,
                actual: FenceStamp::new(0, 0),
            })
        );
        let live_snapped = SandboxFsm::step(
            &st,
            &SandboxEvent::LiveDiskSnapshot {
                caller_tenant: 1,
                sandbox_id: 1,
                node_id: 1,
                fence: f1,
            },
        )
        .unwrap();
        assert_eq!(live_snapped.effects, Vec::new());
        assert_eq!(
            live_snapped.state.sandboxes[&1].observed,
            SandboxState::Running
        );
        assert_eq!(live_snapped.state.sandboxes[&1].assigned_node, Some(1));
        assert!(live_snapped.state.sandboxes[&1].has_checkpoint);
        assert!(live_snapped.state.live_vms.contains_key(&(1, 1)));
        assert!(SandboxFsm::check_invariants(&live_snapped.state).is_ok());

        // Duplicate NodeStarted while already Running rejected; worker HWM replay rejected.
        assert_eq!(
            SandboxFsm::step(
                &st,
                &SandboxEvent::NodeStarted {
                    sandbox_id: 1,
                    node_id: 1,
                    fence: f1,
                },
            ),
            Err(SandboxFsmError::IllegalTransition {
                from: SandboxState::Running,
                to: SandboxState::Running,
            })
        );
        let mut hwm_replay = st.clone();
        hwm_replay.sandboxes.get_mut(&1).unwrap().observed = SandboxState::Creating;
        assert_eq!(
            SandboxFsm::step(
                &hwm_replay,
                &SandboxEvent::NodeStarted {
                    sandbox_id: 1,
                    node_id: 1,
                    fence: f1,
                },
            ),
            Err(SandboxFsmError::StaleFence {
                expected: f1,
                actual: f1,
            })
        );

        // DormantFlushAndWake rejected while Running.
        assert_eq!(
            SandboxFsm::step(
                &st,
                &SandboxEvent::DormantFlushAndWake {
                    caller_tenant: 1,
                    sandbox_id: 1,
                    node_id: 1,
                    flush_succeeded: true,
                },
            ),
            Err(SandboxFsmError::IllegalTransition {
                from: SandboxState::Running,
                to: SandboxState::Running,
            })
        );

        // Pause -> EnterDormant rejected with CannotDormantWithDirtyRam.
        let paused = SandboxFsm::step(
            &st,
            &SandboxEvent::Pause {
                caller_tenant: 1,
                sandbox_id: 1,
                node_id: 1,
                fence: f1,
            },
        )
        .unwrap()
        .state;
        assert_eq!(
            SandboxFsm::step(
                &paused,
                &SandboxEvent::EnterDormant {
                    caller_tenant: 1,
                    sandbox_id: 1,
                    node_id: 1,
                    fence: paused.sandboxes[&1].fence,
                },
            ),
            Err(SandboxFsmError::CannotDormantWithDirtyRam)
        );

        // NodeRestart on node 1 fails Running sb 1 (and detaches vol 1), while leaving Paused sb untouched.
        let restarted_running = SandboxFsm::step(&st, &SandboxEvent::NodeRestart { node_id: 1 })
            .unwrap()
            .state;
        assert_eq!(
            restarted_running.sandboxes[&1].observed,
            SandboxState::Failed
        );
        assert_eq!(restarted_running.sandboxes[&1].attached_rw_volume, None);
        assert_eq!(restarted_running.volumes[&1].1, None);
        let mut paused_assigned = paused;
        paused_assigned.sandboxes.get_mut(&1).unwrap().assigned_node = Some(1);
        let restarted_paused =
            SandboxFsm::step(&paused_assigned, &SandboxEvent::NodeRestart { node_id: 1 })
                .unwrap()
                .state;
        assert_eq!(
            restarted_paused.sandboxes[&1].observed,
            SandboxState::Paused
        );

        // EnterDormant -> failed flush rejected -> successful flush wakes & keeps sb 2's live VM!
        let dormant = SandboxFsm::step(
            &st,
            &SandboxEvent::EnterDormant {
                caller_tenant: 1,
                sandbox_id: 1,
                node_id: 1,
                fence: f1,
            },
        )
        .unwrap()
        .state;
        assert_eq!(
            SandboxFsm::step(
                &dormant,
                &SandboxEvent::DormantFlushAndWake {
                    caller_tenant: 1,
                    sandbox_id: 1,
                    node_id: 1,
                    flush_succeeded: false,
                },
            ),
            Err(SandboxFsmError::DormantFlushRequired)
        );
        let woken = SandboxFsm::step(
            &dormant,
            &SandboxEvent::DormantFlushAndWake {
                caller_tenant: 1,
                sandbox_id: 1,
                node_id: 1,
                flush_succeeded: true,
            },
        )
        .unwrap()
        .state;
        assert_eq!(woken.sandboxes[&1].observed, SandboxState::Running);
        assert!(woken.live_vms.contains_key(&(1, 1)));
        assert!(woken.live_vms.contains_key(&(2, 2)));

        // Destroy succeeds once and rejects second Destroy with TerminalState.
        let destroyed = SandboxFsm::step(
            &woken,
            &SandboxEvent::Destroy {
                caller_tenant: 1,
                sandbox_id: 1,
            },
        )
        .unwrap()
        .state;
        assert_eq!(destroyed.sandboxes[&1].observed, SandboxState::Stopped);
        assert_eq!(
            SandboxFsm::step(
                &destroyed,
                &SandboxEvent::Destroy {
                    caller_tenant: 1,
                    sandbox_id: 1,
                },
            ),
            Err(SandboxFsmError::TerminalState)
        );

        // Anti-vacuity checks on SandboxFsm::check_invariants.
        let mut bad_stopped_vm = st.clone();
        bad_stopped_vm.sandboxes.get_mut(&1).unwrap().observed = SandboxState::Stopped;
        assert_eq!(
            SandboxFsm::check_invariants(&bad_stopped_vm),
            Err("NoLeakedVmOnTerminalSandbox")
        );

        let mut bad_failed_vm = st.clone();
        bad_failed_vm.sandboxes.get_mut(&1).unwrap().observed = SandboxState::Failed;
        assert_eq!(
            SandboxFsm::check_invariants(&bad_failed_vm),
            Err("NoLeakedVmOnTerminalSandbox")
        );

        let mut bad_vol_tenant = st.clone();
        bad_vol_tenant.volumes.insert(1, (2, Some(1)));
        assert!(SandboxFsm::check_invariants(&bad_vol_tenant).is_err());

        let mut bad_vol_unattached = st;
        bad_vol_unattached
            .sandboxes
            .get_mut(&1)
            .unwrap()
            .attached_rw_volume = None;
        assert!(SandboxFsm::check_invariants(&bad_vol_unattached).is_err());
    }

    #[test]
    fn exhaustive_bfs_idem_slot_fsm_prevents_livelock() {
        use crate::fsm::PureStateMachine;

        let report = bfs_verify::<IdemSlotFsm, _>(
            IdemSlotState::Pending,
            |_s| vec![IdemSlotEvent::Commit, IdemSlotEvent::DropGuard],
            64,
        )
        .expect("IdemSlotFsm must satisfy all invariants");
        assert!(!report.truncated);
        assert_eq!(report.states_explored, 3);

        // Wire encoding & fail-closed decoding.
        assert_eq!(IdemSlotState::Pending.as_u8(), 0);
        assert_eq!(IdemSlotState::Committed.as_u8(), 1);
        assert_eq!(IdemSlotState::Aborted.as_u8(), 2);
        assert_eq!(IdemSlotState::from_u8(0), IdemSlotState::Pending);
        assert_eq!(IdemSlotState::from_u8(1), IdemSlotState::Committed);
        assert_eq!(IdemSlotState::from_u8(2), IdemSlotState::Aborted);
        assert_eq!(IdemSlotState::from_u8(99), IdemSlotState::Aborted);
        assert!(!IdemSlotState::Pending.is_settled());
        assert!(IdemSlotState::Committed.is_settled());
        assert!(IdemSlotState::Aborted.is_settled());

        // Commit path -> subsequent DropGuard is a no-op.
        let committed = IdemSlotFsm::step(&IdemSlotState::Pending, &IdemSlotEvent::Commit).unwrap();
        assert_eq!(committed.state, IdemSlotState::Committed);
        assert_eq!(committed.effects, vec![IdemSlotEffect::PublishCommitted]);
        let drop_after_commit =
            IdemSlotFsm::step(&committed.state, &IdemSlotEvent::DropGuard).unwrap();
        assert_eq!(drop_after_commit.state, IdemSlotState::Committed);
        assert_eq!(drop_after_commit.effects, Vec::new());

        // Early return / drop path -> publishes Aborted; repeated Commit/DropGuard stays Aborted.
        let aborted =
            IdemSlotFsm::step(&IdemSlotState::Pending, &IdemSlotEvent::DropGuard).unwrap();
        assert_eq!(aborted.state, IdemSlotState::Aborted);
        assert_eq!(
            aborted.effects,
            vec![IdemSlotEffect::RemoveAndPublishAborted]
        );
        let commit_after_abort = IdemSlotFsm::step(&aborted.state, &IdemSlotEvent::Commit).unwrap();
        assert_eq!(commit_after_abort.state, IdemSlotState::Aborted);
        assert_eq!(commit_after_abort.effects, Vec::new());
    }
    #[test]
    fn lifecycle_op_preemption_matrix() {
        use super::{LifecyclePreemptionDecision, evaluate_lifecycle_op_preemption};
        assert_eq!(
            evaluate_lifecycle_op_preemption(false, false, false),
            LifecyclePreemptionDecision::Allow
        );
        assert_eq!(
            evaluate_lifecycle_op_preemption(true, false, false),
            LifecyclePreemptionDecision::Allow
        );
        assert_eq!(
            evaluate_lifecycle_op_preemption(true, false, true),
            LifecyclePreemptionDecision::PreemptAndBumpFence
        );
        assert_eq!(
            evaluate_lifecycle_op_preemption(false, false, true),
            LifecyclePreemptionDecision::RejectConflict
        );
        assert_eq!(
            evaluate_lifecycle_op_preemption(true, true, false),
            LifecyclePreemptionDecision::RejectConflict
        );
        assert_eq!(
            evaluate_lifecycle_op_preemption(true, true, true),
            LifecyclePreemptionDecision::RejectConflict
        );
        assert_eq!(
            evaluate_lifecycle_op_preemption(false, true, false),
            LifecyclePreemptionDecision::RejectConflict
        );
        assert_eq!(
            evaluate_lifecycle_op_preemption(false, true, true),
            LifecyclePreemptionDecision::RejectConflict
        );
    }
}
