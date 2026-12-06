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
        // 1. NoSplitBrain: every sandbox has at most one live VM across all nodes.
        let mut live_counts: BTreeMap<u8, usize> = BTreeMap::new();
        for (&(node_id, sb_id), &vm_fence) in &state.live_vms {
            *live_counts.entry(sb_id).or_insert(0) += 1;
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
        if live_counts.values().any(|&c| c > 1) {
            return Err("NoSplitBrain");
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
        for (&vol_id, &(vol_tenant, owner)) in &state.volumes {
            if let Some(sb_id) = owner {
                let Some(sb) = state.sandboxes.get(&sb_id) else {
                    return Err("VolumeOwnerExists");
                };
                if sb.tenant != vol_tenant || sb.attached_rw_volume != Some(vol_id) {
                    return Err("VolumeExclusiveAndTenantScoped");
                }
            }
        }

        let _ = TenantScopeError::CrossTenantAccessDenied;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        FenceStamp, SandboxClusterState, SandboxEvent, SandboxFsm, SandboxFsmError,
        validate_emergency_checkpoint, validate_volume_attach,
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
            validate_volume_attach(false, &existing, "sb-1", false, false),
            Ok(())
        );
        assert_eq!(
            validate_volume_attach(true, &[], "sb-2", true, false),
            Err(SandboxFsmError::VolumeDeleting)
        );
        let _ = BTreeMap::<u8, u8>::new();
    }
}
