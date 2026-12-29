//! Pure Sans-I/O Single-Host Co-Located Multi-Writer Shared POSIX Workspace
//! Ownership, Hard Co-Location, Epoch Fencing, Live Snapshot Pinning, and
//! Failover FSM (Issue #144, `INV-S45`, `INV-SEC11`, `INV-L33`, mirrors
//! `formal/ilvm/shared_posix_workspace.ilvm`).
//!
//! Zero I/O, zero wall clock, zero RNG, zero locks, zero `unsafe`.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use super::postgres_ha::PlacementNodeRole;
use super::{PureStateMachine, StepOutcome};

/// Durability mode for a single-host co-located `SharedPosix` workspace backed
/// by host-mounted `mabox-ublk` `CoW` `ext4` (Issue #144).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SharedPosixDurability {
    /// Local `NVMe` `mabox-ublk` + `#88` live generation-overlay snapshots + async
    /// OSS archival (zero external WAL dependency; failover requires prior owner
    /// lease expiry / host-death confirmation or explicit operator force-fence).
    #[default]
    LocalNvme,
    /// Optional `#121` `mabox-wal` 2-of-3 Quorum WAL for `<1 ms` RPO=0 host
    /// failover via in-Raft `FenceVolume(vol_id, owner_epoch + 1)`.
    QuorumWal,
}

/// Authoritative lifecycle phase of a host-mounted `SharedPosix` workspace.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SharedPosixPhase {
    #[default]
    Available,
    Mounted,
    FailingOver,
    Deleted,
}

/// Fail-closed validation errors for single-host co-located `SharedPosix`
/// workspace placement, fencing, pinning, and subpath containment.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SharedPosixError {
    CrossTenantAccess,
    CacheOnlyNodeRejected,
    ConflictingAntiAffinity,
    WrongCoLocationNode {
        owner_node: String,
        candidate_node: String,
    },
    OwnerNodeCapacityExhausted {
        owner_node: String,
    },
    PriorOwnerLeaseStillLive {
        owner_node: String,
    },
    InvalidTargetNode,
    SameOwnerNode,
    InvalidPhase {
        expected: &'static str,
        actual: SharedPosixPhase,
    },
    ReconcilePending,
    WorkspaceInUse {
        attach_count: usize,
        snapshot_pins: u32,
    },
    NotAttached,
    NoSnapshotPin,
    StaleZombieEpoch {
        mount_epoch: u64,
        fenced_epoch: u64,
    },
    InvalidSubpath(String),
}

impl fmt::Display for SharedPosixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CrossTenantAccess => {
                f.write_str("cross-tenant shared POSIX workspace access denied")
            }
            Self::CacheOnlyNodeRejected => {
                f.write_str("shared POSIX workspace cannot place on a CacheOnly node")
            }
            Self::ConflictingAntiAffinity => f.write_str(
                "shared POSIX workspace requires single-host co-location and conflicts with cross-node anti_affinity",
            ),
            Self::WrongCoLocationNode {
                owner_node,
                candidate_node,
            } => write!(
                f,
                "shared POSIX workspace is hard-pinned to owner node {owner_node:?} (cannot split onto {candidate_node:?})"
            ),
            Self::OwnerNodeCapacityExhausted { owner_node } => write!(
                f,
                "shared POSIX workspace owner node {owner_node:?} lacks capacity; refusing to split concurrent writers across hosts"
            ),
            Self::PriorOwnerLeaseStillLive { owner_node } => write!(
                f,
                "cannot fence LocalNvme shared POSIX workspace away from {owner_node:?} while prior owner lease may still be live"
            ),
            Self::InvalidTargetNode => {
                f.write_str("shared POSIX workspace target node_id must not be empty")
            }
            Self::SameOwnerNode => {
                f.write_str("shared POSIX workspace is already owned by the requested target node")
            }
            Self::InvalidPhase { expected, actual } => write!(
                f,
                "invalid shared POSIX workspace phase: expected {expected}, got {actual:?}"
            ),
            Self::ReconcilePending => {
                f.write_str("shared POSIX workspace has an ambiguous RPC pending reconciliation")
            }
            Self::WorkspaceInUse {
                attach_count,
                snapshot_pins,
            } => write!(
                f,
                "shared POSIX workspace is still in use (attachments={attach_count}, snapshot_pins={snapshot_pins})"
            ),
            Self::NotAttached => f.write_str("sandbox is not attached to this shared POSIX workspace"),
            Self::NoSnapshotPin => f.write_str("no active live snapshot pin to release"),
            Self::StaleZombieEpoch {
                mount_epoch,
                fenced_epoch,
            } => write!(
                f,
                "stale zombie mount epoch {mount_epoch} fenced by authoritative epoch {fenced_epoch}"
            ),
            Self::InvalidSubpath(reason) => write!(f, "invalid shared POSIX subpath: {reason}"),
        }
    }
}

impl std::error::Error for SharedPosixError {}

/// Validates an optional relative `subpath` inside a `SharedPosix` workspace,
/// failing closed on absolute paths, `..` traversal, NUL bytes, or Windows
/// drive/backslash separators (`INV-SEC11`).
///
/// # Errors
///
/// Returns [`SharedPosixError::InvalidSubpath`] when malformed or escaping.
pub fn validate_shared_posix_subpath(raw: &str) -> Result<String, SharedPosixError> {
    if raw.contains('\0') || raw.contains('\\') {
        return Err(SharedPosixError::InvalidSubpath(
            "must not contain NUL or backslash".to_owned(),
        ));
    }
    if raw.starts_with('/') {
        return Err(SharedPosixError::InvalidSubpath(
            "must be relative (no leading '/')".to_owned(),
        ));
    }
    let mut clean_parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(SharedPosixError::InvalidSubpath(
                "must not contain '..' parent traversal".to_owned(),
            ));
        }
        clean_parts.push(seg);
    }
    Ok(clean_parts.join("/"))
}

/// Pure placement decision parameters for hard single-host co-location of a
/// sandbox attaching a `SharedPosix` workspace (`INV-S45`, `INV-SEC11`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedPosixPlacementInput<'a> {
    pub workspace_tenant: &'a str,
    pub caller_tenant: &'a str,
    pub owner_node: Option<&'a str>,
    pub candidate_node: &'a str,
    pub candidate_role: PlacementNodeRole,
    pub candidate_has_capacity: bool,
    pub has_conflicting_anti_affinity: bool,
}

/// Evaluates whether a sandbox may be placed on `candidate_node` when attaching
/// a single-host co-located `SharedPosix` workspace (`INV-S45`, `INV-SEC11`).
///
/// # Errors
///
/// Fails closed on cross-tenant access, `CacheOnly` nodes, conflicting
/// cross-node `anti_affinity`, non-owner nodes (refusing split-brain), or
/// exhausted capacity on `owner_node`.
pub fn evaluate_shared_posix_placement(
    input: SharedPosixPlacementInput<'_>,
) -> Result<(), SharedPosixError> {
    if input.workspace_tenant != input.caller_tenant {
        return Err(SharedPosixError::CrossTenantAccess);
    }
    if input.candidate_node.trim().is_empty() {
        return Err(SharedPosixError::InvalidTargetNode);
    }
    if input.candidate_role == PlacementNodeRole::CacheOnly {
        return Err(SharedPosixError::CacheOnlyNodeRejected);
    }
    if input.has_conflicting_anti_affinity {
        return Err(SharedPosixError::ConflictingAntiAffinity);
    }
    if let Some(owner) = input.owner_node {
        if owner != input.candidate_node {
            return Err(SharedPosixError::WrongCoLocationNode {
                owner_node: owner.to_owned(),
                candidate_node: input.candidate_node.to_owned(),
            });
        }
        if !input.candidate_has_capacity {
            return Err(SharedPosixError::OwnerNodeCapacityExhausted {
                owner_node: owner.to_owned(),
            });
        }
    } else if !input.candidate_has_capacity {
        return Err(SharedPosixError::OwnerNodeCapacityExhausted {
            owner_node: input.candidate_node.to_owned(),
        });
    }
    Ok(())
}

/// Pure failover / fencing authorization parameters for moving a `SharedPosix`
/// workspace from `current_owner` to `target_node` (`INV-S45`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedPosixFailoverInput<'a> {
    pub workspace_tenant: &'a str,
    pub caller_tenant: &'a str,
    pub current_owner: Option<&'a str>,
    pub target_node: &'a str,
    pub target_role: PlacementNodeRole,
    pub current_epoch: u64,
    pub durability: SharedPosixDurability,
    pub prior_owner_lease_expired: bool,
    pub force_fence: bool,
}

/// Evaluates whether a `SharedPosix` workspace may be fenced and reassigned to
/// `target_node`, returning the strictly advanced monotonic fencing epoch.
///
/// # Errors
///
/// Fails closed on cross-tenant access, empty/CacheOnly target, no-op same
/// owner, or `LocalNvme` failover while the prior owner's lease may still be
/// live (unless `force_fence == true`).
pub fn evaluate_shared_posix_failover(
    input: SharedPosixFailoverInput<'_>,
) -> Result<u64, SharedPosixError> {
    if input.workspace_tenant != input.caller_tenant {
        return Err(SharedPosixError::CrossTenantAccess);
    }
    if input.target_node.trim().is_empty() {
        return Err(SharedPosixError::InvalidTargetNode);
    }
    if input.target_role == PlacementNodeRole::CacheOnly {
        return Err(SharedPosixError::CacheOnlyNodeRejected);
    }
    if let Some(owner) = input.current_owner {
        if owner == input.target_node {
            return Err(SharedPosixError::SameOwnerNode);
        }
        if input.durability == SharedPosixDurability::LocalNvme
            && !input.prior_owner_lease_expired
            && !input.force_fence
        {
            return Err(SharedPosixError::PriorOwnerLeaseStillLive {
                owner_node: owner.to_owned(),
            });
        }
    }
    Ok(input.current_epoch.saturating_add(1))
}

/// Validates that a host mount's epoch has not been fenced by a newer
/// authoritative storage/WAL epoch (`INV_NO_DUAL_HOST_SPLIT_BRAIN`).
///
/// # Errors
///
/// Returns [`SharedPosixError::StaleZombieEpoch`] when `mount_epoch < fenced_epoch`.
pub const fn validate_shared_posix_mount_epoch(
    mount_epoch: u64,
    fenced_epoch: u64,
) -> Result<(), SharedPosixError> {
    if mount_epoch < fenced_epoch {
        return Err(SharedPosixError::StaleZombieEpoch {
            mount_epoch,
            fenced_epoch,
        });
    }
    Ok(())
}

/// Pure Sans-I/O state of one single-host co-located `SharedPosix` workspace
/// (`INV-S45`, `INV-SEC11`, `INV-L33`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct SharedPosixWorkspaceState {
    pub tenant: String,
    pub durability: SharedPosixDurability,
    pub phase: SharedPosixPhase,
    pub owner_node: Option<String>,
    pub owner_epoch: u64,
    pub storage_fenced_epoch: u64,
    pub prior_lease_expired: bool,
    pub mounted_node: Option<String>,
    pub mounted_epoch: u64,
    pub attached_sandboxes: BTreeSet<String>,
    pub snapshot_pins: u32,
    pub needs_reconcile: bool,
}

impl SharedPosixWorkspaceState {
    /// Creates a clean `Available` workspace owned by `tenant`.
    #[must_use]
    pub fn available(tenant: impl Into<String>, durability: SharedPosixDurability) -> Self {
        Self {
            tenant: tenant.into(),
            durability,
            phase: SharedPosixPhase::Available,
            owner_node: None,
            owner_epoch: 0,
            storage_fenced_epoch: 0,
            prior_lease_expired: false,
            mounted_node: None,
            mounted_epoch: 0,
            attached_sandboxes: BTreeSet::new(),
            snapshot_pins: 0,
            needs_reconcile: false,
        }
    }
}

/// Input event driving [`SharedPosixWorkspaceFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SharedPosixEvent {
    MountOnNode {
        caller_tenant: String,
        node_id: String,
        node_role: PlacementNodeRole,
    },
    AttachSandbox {
        caller_tenant: String,
        sandbox_id: String,
        candidate_node: String,
        candidate_role: PlacementNodeRole,
        has_capacity: bool,
        conflicting_anti_affinity: bool,
    },
    DetachSandbox {
        caller_tenant: String,
        sandbox_id: String,
    },
    AcquireSnapshotPin {
        caller_tenant: String,
    },
    ReleaseSnapshotPin {
        caller_tenant: String,
    },
    ExpirePriorOwnerLease,
    BeginFailover {
        caller_tenant: String,
        target_node: String,
        target_role: PlacementNodeRole,
        force_fence: bool,
    },
    CompleteFailover {
        target_node: String,
    },
    FailoverRpcAmbiguous,
    ReconcileResolved,
    Unmount {
        caller_tenant: String,
    },
    Delete {
        caller_tenant: String,
    },
}

/// Declarative side effects emitted by [`SharedPosixWorkspaceFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SharedPosixEffect {
    MountHostUblkExt4 {
        node_id: String,
        epoch: u64,
    },
    FenceAndRemountUblkExt4 {
        old_owner: Option<String>,
        target_node: String,
        next_epoch: u64,
        quorum_wal_fence: bool,
    },
    UnmountHostUblkExt4 {
        node_id: String,
        epoch: u64,
    },
    DeleteHostUblkImage,
}

/// Pure Sans-I/O FSM enforcing `INV-S45`, `INV-SEC11`, and `INV-L33`.
pub struct SharedPosixWorkspaceFsm;

impl PureStateMachine for SharedPosixWorkspaceFsm {
    type State = SharedPosixWorkspaceState;
    type Event = SharedPosixEvent;
    type Effect = SharedPosixEffect;
    type Error = SharedPosixError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match event {
            SharedPosixEvent::MountOnNode {
                caller_tenant,
                node_id,
                node_role,
            } => {
                if caller_tenant != &state.tenant {
                    return Err(SharedPosixError::CrossTenantAccess);
                }
                if state.needs_reconcile {
                    return Err(SharedPosixError::ReconcilePending);
                }
                if state.phase != SharedPosixPhase::Available {
                    return Err(SharedPosixError::InvalidPhase {
                        expected: "Available",
                        actual: state.phase,
                    });
                }
                if node_id.trim().is_empty() {
                    return Err(SharedPosixError::InvalidTargetNode);
                }
                if *node_role == PlacementNodeRole::CacheOnly {
                    return Err(SharedPosixError::CacheOnlyNodeRejected);
                }
                let next_epoch = state.owner_epoch.saturating_add(1);
                next.owner_node = Some(node_id.clone());
                next.owner_epoch = next_epoch;
                next.storage_fenced_epoch = next_epoch;
                next.mounted_node = Some(node_id.clone());
                next.mounted_epoch = next_epoch;
                next.prior_lease_expired = false;
                next.phase = SharedPosixPhase::Mounted;
                effects.push(SharedPosixEffect::MountHostUblkExt4 {
                    node_id: node_id.clone(),
                    epoch: next_epoch,
                });
            }
            SharedPosixEvent::AttachSandbox {
                caller_tenant,
                sandbox_id,
                candidate_node,
                candidate_role,
                has_capacity,
                conflicting_anti_affinity,
            } => {
                if state.needs_reconcile {
                    return Err(SharedPosixError::ReconcilePending);
                }
                if state.phase != SharedPosixPhase::Mounted {
                    return Err(SharedPosixError::InvalidPhase {
                        expected: "Mounted",
                        actual: state.phase,
                    });
                }
                evaluate_shared_posix_placement(SharedPosixPlacementInput {
                    workspace_tenant: &state.tenant,
                    caller_tenant,
                    owner_node: state.owner_node.as_deref(),
                    candidate_node,
                    candidate_role: *candidate_role,
                    candidate_has_capacity: *has_capacity,
                    has_conflicting_anti_affinity: *conflicting_anti_affinity,
                })?;
                next.attached_sandboxes.insert(sandbox_id.clone());
            }
            SharedPosixEvent::DetachSandbox {
                caller_tenant,
                sandbox_id,
            } => {
                if caller_tenant != &state.tenant {
                    return Err(SharedPosixError::CrossTenantAccess);
                }
                if state.needs_reconcile {
                    return Err(SharedPosixError::ReconcilePending);
                }
                if !next.attached_sandboxes.remove(sandbox_id) {
                    return Err(SharedPosixError::NotAttached);
                }
            }
            SharedPosixEvent::AcquireSnapshotPin { caller_tenant } => {
                if caller_tenant != &state.tenant {
                    return Err(SharedPosixError::CrossTenantAccess);
                }
                if state.needs_reconcile {
                    return Err(SharedPosixError::ReconcilePending);
                }
                if state.phase != SharedPosixPhase::Mounted {
                    return Err(SharedPosixError::InvalidPhase {
                        expected: "Mounted",
                        actual: state.phase,
                    });
                }
                next.snapshot_pins = next.snapshot_pins.saturating_add(1);
            }
            SharedPosixEvent::ReleaseSnapshotPin { caller_tenant } => {
                if caller_tenant != &state.tenant {
                    return Err(SharedPosixError::CrossTenantAccess);
                }
                if state.snapshot_pins == 0 {
                    return Err(SharedPosixError::NoSnapshotPin);
                }
                next.snapshot_pins -= 1;
            }
            SharedPosixEvent::ExpirePriorOwnerLease => {
                if state.phase != SharedPosixPhase::Mounted {
                    return Err(SharedPosixError::InvalidPhase {
                        expected: "Mounted",
                        actual: state.phase,
                    });
                }
                next.prior_lease_expired = true;
            }
            SharedPosixEvent::BeginFailover {
                caller_tenant,
                target_node,
                target_role,
                force_fence,
            } => {
                if state.needs_reconcile {
                    return Err(SharedPosixError::ReconcilePending);
                }
                if state.phase != SharedPosixPhase::Mounted {
                    return Err(SharedPosixError::InvalidPhase {
                        expected: "Mounted",
                        actual: state.phase,
                    });
                }
                if !state.attached_sandboxes.is_empty() || state.snapshot_pins > 0 {
                    return Err(SharedPosixError::WorkspaceInUse {
                        attach_count: state.attached_sandboxes.len(),
                        snapshot_pins: state.snapshot_pins,
                    });
                }
                let _next_epoch = evaluate_shared_posix_failover(SharedPosixFailoverInput {
                    workspace_tenant: &state.tenant,
                    caller_tenant,
                    current_owner: state.owner_node.as_deref(),
                    target_node,
                    target_role: *target_role,
                    current_epoch: state.owner_epoch,
                    durability: state.durability,
                    prior_owner_lease_expired: state.prior_lease_expired,
                    force_fence: *force_fence,
                })?;
                next.phase = SharedPosixPhase::FailingOver;
            }
            SharedPosixEvent::CompleteFailover { target_node } => {
                if state.needs_reconcile {
                    return Err(SharedPosixError::ReconcilePending);
                }
                if state.phase != SharedPosixPhase::FailingOver {
                    return Err(SharedPosixError::InvalidPhase {
                        expected: "FailingOver",
                        actual: state.phase,
                    });
                }
                if target_node.trim().is_empty() {
                    return Err(SharedPosixError::InvalidTargetNode);
                }
                let old_owner = state.owner_node.clone();
                let next_epoch = state.owner_epoch.saturating_add(1);
                next.storage_fenced_epoch = next_epoch;
                next.owner_epoch = next_epoch;
                next.owner_node = Some(target_node.clone());
                next.mounted_node = Some(target_node.clone());
                next.mounted_epoch = next_epoch;
                next.prior_lease_expired = false;
                next.phase = SharedPosixPhase::Mounted;
                effects.push(SharedPosixEffect::FenceAndRemountUblkExt4 {
                    old_owner,
                    target_node: target_node.clone(),
                    next_epoch,
                    quorum_wal_fence: state.durability == SharedPosixDurability::QuorumWal,
                });
            }
            SharedPosixEvent::FailoverRpcAmbiguous => {
                if state.phase != SharedPosixPhase::FailingOver {
                    return Err(SharedPosixError::InvalidPhase {
                        expected: "FailingOver",
                        actual: state.phase,
                    });
                }
                next.needs_reconcile = true;
            }
            SharedPosixEvent::ReconcileResolved => {
                if !state.needs_reconcile {
                    return Err(SharedPosixError::InvalidPhase {
                        expected: "needs_reconcile=true",
                        actual: state.phase,
                    });
                }
                next.needs_reconcile = false;
            }
            SharedPosixEvent::Unmount { caller_tenant } => {
                if caller_tenant != &state.tenant {
                    return Err(SharedPosixError::CrossTenantAccess);
                }
                if state.needs_reconcile {
                    return Err(SharedPosixError::ReconcilePending);
                }
                if state.phase != SharedPosixPhase::Mounted {
                    return Err(SharedPosixError::InvalidPhase {
                        expected: "Mounted",
                        actual: state.phase,
                    });
                }
                if !state.attached_sandboxes.is_empty() || state.snapshot_pins > 0 {
                    return Err(SharedPosixError::WorkspaceInUse {
                        attach_count: state.attached_sandboxes.len(),
                        snapshot_pins: state.snapshot_pins,
                    });
                }
                let node_id = state.mounted_node.clone().unwrap_or_default();
                let epoch = state.mounted_epoch;
                next.mounted_node = None;
                next.phase = SharedPosixPhase::Available;
                effects.push(SharedPosixEffect::UnmountHostUblkExt4 { node_id, epoch });
            }
            SharedPosixEvent::Delete { caller_tenant } => {
                if caller_tenant != &state.tenant {
                    return Err(SharedPosixError::CrossTenantAccess);
                }
                if state.needs_reconcile {
                    return Err(SharedPosixError::ReconcilePending);
                }
                if state.phase != SharedPosixPhase::Available {
                    return Err(SharedPosixError::InvalidPhase {
                        expected: "Available",
                        actual: state.phase,
                    });
                }
                if !state.attached_sandboxes.is_empty() || state.snapshot_pins > 0 {
                    return Err(SharedPosixError::WorkspaceInUse {
                        attach_count: state.attached_sandboxes.len(),
                        snapshot_pins: state.snapshot_pins,
                    });
                }
                next.phase = SharedPosixPhase::Deleted;
                next.mounted_node = None;
                effects.push(SharedPosixEffect::DeleteHostUblkImage);
            }
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.tenant.trim().is_empty() {
            return Err("INV-SEC11: workspace tenant must not be empty");
        }
        if state.storage_fenced_epoch > state.owner_epoch {
            return Err("INV-S45: storage_fenced_epoch > owner_epoch");
        }
        match state.phase {
            SharedPosixPhase::Available => {
                if state.mounted_node.is_some() {
                    return Err("INV-S45: Available workspace must not have mounted_node");
                }
                if !state.attached_sandboxes.is_empty() || state.snapshot_pins > 0 {
                    return Err("INV-S45: Available workspace has active attachments or pins");
                }
            }
            SharedPosixPhase::Mounted => {
                if state.owner_node.is_none() || state.mounted_node != state.owner_node {
                    return Err("INV-S45: Mounted workspace must have mounted_node == owner_node");
                }
                if state.mounted_epoch != state.owner_epoch || state.owner_epoch == 0 {
                    return Err("INV-S45: Mounted workspace epoch mismatch or zero");
                }
            }
            SharedPosixPhase::FailingOver => {
                if !state.attached_sandboxes.is_empty() || state.snapshot_pins > 0 {
                    return Err("INV-S45: FailingOver workspace has active attachments or pins");
                }
            }
            SharedPosixPhase::Deleted => {
                if state.mounted_node.is_some()
                    || !state.attached_sandboxes.is_empty()
                    || state.snapshot_pins > 0
                {
                    return Err(
                        "INV-S45: Deleted workspace has mounted_node, attachments, or pins",
                    );
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn shared_posix_subpath_validation_fails_closed() {
        assert_eq!(validate_shared_posix_subpath("").unwrap(), "");
        assert_eq!(validate_shared_posix_subpath("./a/b/").unwrap(), "a/b");
        assert!(validate_shared_posix_subpath("/abs/path").is_err());
        assert!(validate_shared_posix_subpath("a/../b").is_err());
        assert!(validate_shared_posix_subpath("..").is_err());
        assert!(validate_shared_posix_subpath("a\\b").is_err());
        assert!(validate_shared_posix_subpath("a\0b").is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn shared_posix_placement_and_failover_guards_fail_closed() {
        let ok = evaluate_shared_posix_placement(SharedPosixPlacementInput {
            workspace_tenant: "t1",
            caller_tenant: "t1",
            owner_node: Some("node-1"),
            candidate_node: "node-1",
            candidate_role: PlacementNodeRole::Compute,
            candidate_has_capacity: true,
            has_conflicting_anti_affinity: false,
        });
        assert_eq!(ok, Ok(()));

        // Initial placement before owner_node is assigned.
        assert_eq!(
            evaluate_shared_posix_placement(SharedPosixPlacementInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                owner_node: None,
                candidate_node: "node-1",
                candidate_role: PlacementNodeRole::Compute,
                candidate_has_capacity: true,
                has_conflicting_anti_affinity: false,
            }),
            Ok(())
        );
        assert!(matches!(
            evaluate_shared_posix_placement(SharedPosixPlacementInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                owner_node: None,
                candidate_node: "node-1",
                candidate_role: PlacementNodeRole::Compute,
                candidate_has_capacity: false,
                has_conflicting_anti_affinity: false,
            }),
            Err(SharedPosixError::OwnerNodeCapacityExhausted { .. })
        ));

        // Cross-tenant rejected.
        assert_eq!(
            evaluate_shared_posix_placement(SharedPosixPlacementInput {
                workspace_tenant: "t1",
                caller_tenant: "t2",
                owner_node: Some("node-1"),
                candidate_node: "node-1",
                candidate_role: PlacementNodeRole::Compute,
                candidate_has_capacity: true,
                has_conflicting_anti_affinity: false,
            }),
            Err(SharedPosixError::CrossTenantAccess)
        );
        // Empty candidate node rejected.
        assert_eq!(
            evaluate_shared_posix_placement(SharedPosixPlacementInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                owner_node: Some("node-1"),
                candidate_node: "  ",
                candidate_role: PlacementNodeRole::Compute,
                candidate_has_capacity: true,
                has_conflicting_anti_affinity: false,
            }),
            Err(SharedPosixError::InvalidTargetNode)
        );
        // CacheOnly node rejected.
        assert_eq!(
            evaluate_shared_posix_placement(SharedPosixPlacementInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                owner_node: Some("node-1"),
                candidate_node: "node-1",
                candidate_role: PlacementNodeRole::CacheOnly,
                candidate_has_capacity: true,
                has_conflicting_anti_affinity: false,
            }),
            Err(SharedPosixError::CacheOnlyNodeRejected)
        );
        // Conflicting anti-affinity rejected.
        assert_eq!(
            evaluate_shared_posix_placement(SharedPosixPlacementInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                owner_node: Some("node-1"),
                candidate_node: "node-1",
                candidate_role: PlacementNodeRole::Compute,
                candidate_has_capacity: true,
                has_conflicting_anti_affinity: true,
            }),
            Err(SharedPosixError::ConflictingAntiAffinity)
        );
        // Wrong co-location node rejected (never splits writers).
        assert_eq!(
            evaluate_shared_posix_placement(SharedPosixPlacementInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                owner_node: Some("node-1"),
                candidate_node: "node-2",
                candidate_role: PlacementNodeRole::Compute,
                candidate_has_capacity: true,
                has_conflicting_anti_affinity: false,
            }),
            Err(SharedPosixError::WrongCoLocationNode {
                owner_node: "node-1".to_owned(),
                candidate_node: "node-2".to_owned(),
            })
        );
        // Capacity exhaustion on owner_node fails closed instead of spilling.
        assert_eq!(
            evaluate_shared_posix_placement(SharedPosixPlacementInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                owner_node: Some("node-1"),
                candidate_node: "node-1",
                candidate_role: PlacementNodeRole::Compute,
                candidate_has_capacity: false,
                has_conflicting_anti_affinity: false,
            }),
            Err(SharedPosixError::OwnerNodeCapacityExhausted {
                owner_node: "node-1".to_owned(),
            })
        );

        // Failover guards: LocalNvme fails closed while prior lease live; succeeds on lease expiry or force_fence or QuorumWal.
        assert_eq!(
            evaluate_shared_posix_failover(SharedPosixFailoverInput {
                workspace_tenant: "t1",
                caller_tenant: "t2",
                current_owner: Some("node-1"),
                target_node: "node-2",
                target_role: PlacementNodeRole::Compute,
                current_epoch: 1,
                durability: SharedPosixDurability::QuorumWal,
                prior_owner_lease_expired: true,
                force_fence: false,
            }),
            Err(SharedPosixError::CrossTenantAccess)
        );
        assert_eq!(
            evaluate_shared_posix_failover(SharedPosixFailoverInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                current_owner: Some("node-1"),
                target_node: "",
                target_role: PlacementNodeRole::Compute,
                current_epoch: 1,
                durability: SharedPosixDurability::QuorumWal,
                prior_owner_lease_expired: true,
                force_fence: false,
            }),
            Err(SharedPosixError::InvalidTargetNode)
        );
        assert_eq!(
            evaluate_shared_posix_failover(SharedPosixFailoverInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                current_owner: Some("node-1"),
                target_node: "node-2",
                target_role: PlacementNodeRole::CacheOnly,
                current_epoch: 1,
                durability: SharedPosixDurability::QuorumWal,
                prior_owner_lease_expired: true,
                force_fence: false,
            }),
            Err(SharedPosixError::CacheOnlyNodeRejected)
        );
        assert_eq!(
            evaluate_shared_posix_failover(SharedPosixFailoverInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                current_owner: Some("node-1"),
                target_node: "node-1",
                target_role: PlacementNodeRole::Compute,
                current_epoch: 1,
                durability: SharedPosixDurability::QuorumWal,
                prior_owner_lease_expired: true,
                force_fence: false,
            }),
            Err(SharedPosixError::SameOwnerNode)
        );
        assert_eq!(
            evaluate_shared_posix_failover(SharedPosixFailoverInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                current_owner: Some("node-1"),
                target_node: "node-2",
                target_role: PlacementNodeRole::Compute,
                current_epoch: 1,
                durability: SharedPosixDurability::LocalNvme,
                prior_owner_lease_expired: false,
                force_fence: false,
            }),
            Err(SharedPosixError::PriorOwnerLeaseStillLive {
                owner_node: "node-1".to_owned(),
            })
        );
        assert_eq!(
            evaluate_shared_posix_failover(SharedPosixFailoverInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                current_owner: Some("node-1"),
                target_node: "node-2",
                target_role: PlacementNodeRole::Compute,
                current_epoch: 1,
                durability: SharedPosixDurability::LocalNvme,
                prior_owner_lease_expired: true,
                force_fence: false,
            }),
            Ok(2)
        );
        assert_eq!(
            evaluate_shared_posix_failover(SharedPosixFailoverInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                current_owner: Some("node-1"),
                target_node: "node-2",
                target_role: PlacementNodeRole::Compute,
                current_epoch: 1,
                durability: SharedPosixDurability::LocalNvme,
                prior_owner_lease_expired: false,
                force_fence: true,
            }),
            Ok(2)
        );
        assert_eq!(
            evaluate_shared_posix_failover(SharedPosixFailoverInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                current_owner: Some("node-1"),
                target_node: "node-2",
                target_role: PlacementNodeRole::Compute,
                current_epoch: 1,
                durability: SharedPosixDurability::QuorumWal,
                prior_owner_lease_expired: false,
                force_fence: false,
            }),
            Ok(2)
        );
        assert_eq!(
            evaluate_shared_posix_failover(SharedPosixFailoverInput {
                workspace_tenant: "t1",
                caller_tenant: "t1",
                current_owner: None,
                target_node: "node-2",
                target_role: PlacementNodeRole::Compute,
                current_epoch: 0,
                durability: SharedPosixDurability::LocalNvme,
                prior_owner_lease_expired: false,
                force_fence: false,
            }),
            Ok(1)
        );

        // Epoch fencing freshness.
        assert_eq!(validate_shared_posix_mount_epoch(2, 2), Ok(()));
        assert_eq!(validate_shared_posix_mount_epoch(3, 2), Ok(()));
        assert_eq!(
            validate_shared_posix_mount_epoch(1, 2),
            Err(SharedPosixError::StaleZombieEpoch {
                mount_epoch: 1,
                fenced_epoch: 2,
            })
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn shared_posix_workspace_fsm_exhaustive_bfs_and_anti_vacuity() {
        for durability in [
            SharedPosixDurability::LocalNvme,
            SharedPosixDurability::QuorumWal,
        ] {
            let init = SharedPosixWorkspaceState::available("t1", durability);
            let report = bfs_verify::<SharedPosixWorkspaceFsm, _>(
                init,
                |state| {
                    if state.owner_epoch >= 3 {
                        return Vec::new();
                    }
                    vec![
                        SharedPosixEvent::MountOnNode {
                            caller_tenant: "t1".to_owned(),
                            node_id: "node-1".to_owned(),
                            node_role: PlacementNodeRole::Compute,
                        },
                        SharedPosixEvent::MountOnNode {
                            caller_tenant: "t2".to_owned(),
                            node_id: "node-1".to_owned(),
                            node_role: PlacementNodeRole::Compute,
                        },
                        SharedPosixEvent::MountOnNode {
                            caller_tenant: "t1".to_owned(),
                            node_id: "node-cache".to_owned(),
                            node_role: PlacementNodeRole::CacheOnly,
                        },
                        SharedPosixEvent::AttachSandbox {
                            caller_tenant: "t1".to_owned(),
                            sandbox_id: "sb-a".to_owned(),
                            candidate_node: "node-1".to_owned(),
                            candidate_role: PlacementNodeRole::Compute,
                            has_capacity: true,
                            conflicting_anti_affinity: false,
                        },
                        SharedPosixEvent::AttachSandbox {
                            caller_tenant: "t1".to_owned(),
                            sandbox_id: "sb-b".to_owned(),
                            candidate_node: "node-2".to_owned(),
                            candidate_role: PlacementNodeRole::Compute,
                            has_capacity: true,
                            conflicting_anti_affinity: false,
                        },
                        SharedPosixEvent::AttachSandbox {
                            caller_tenant: "t2".to_owned(),
                            sandbox_id: "sb-evil".to_owned(),
                            candidate_node: "node-1".to_owned(),
                            candidate_role: PlacementNodeRole::Compute,
                            has_capacity: true,
                            conflicting_anti_affinity: false,
                        },
                        SharedPosixEvent::DetachSandbox {
                            caller_tenant: "t1".to_owned(),
                            sandbox_id: "sb-a".to_owned(),
                        },
                        SharedPosixEvent::AcquireSnapshotPin {
                            caller_tenant: "t1".to_owned(),
                        },
                        SharedPosixEvent::ReleaseSnapshotPin {
                            caller_tenant: "t1".to_owned(),
                        },
                        SharedPosixEvent::ExpirePriorOwnerLease,
                        SharedPosixEvent::BeginFailover {
                            caller_tenant: "t1".to_owned(),
                            target_node: "node-2".to_owned(),
                            target_role: PlacementNodeRole::Compute,
                            force_fence: false,
                        },
                        SharedPosixEvent::CompleteFailover {
                            target_node: "node-2".to_owned(),
                        },
                        SharedPosixEvent::FailoverRpcAmbiguous,
                        SharedPosixEvent::ReconcileResolved,
                        SharedPosixEvent::Unmount {
                            caller_tenant: "t1".to_owned(),
                        },
                        SharedPosixEvent::Delete {
                            caller_tenant: "t1".to_owned(),
                        },
                    ]
                },
                10_000,
            )
            .expect("exhaustive BFS must pass all INV-S45/INV-SEC11 invariants");
            assert!(
                report.states_explored >= 15,
                "expected non-trivial BFS state space for {durability:?}, got {}",
                report.states_explored
            );
        }

        // Verify Display formatting and all error branches on SharedPosixWorkspaceFsm.
        let mut s = SharedPosixWorkspaceState::available("t1", SharedPosixDurability::LocalNvme);
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &s,
                &SharedPosixEvent::MountOnNode {
                    caller_tenant: "t1".to_owned(),
                    node_id: " ".to_owned(),
                    node_role: PlacementNodeRole::Compute,
                }
            ),
            Err(SharedPosixError::InvalidTargetNode)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(&s, &SharedPosixEvent::ReconcileResolved),
            Err(SharedPosixError::InvalidPhase {
                expected: "needs_reconcile=true",
                actual: SharedPosixPhase::Available,
            })
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(&s, &SharedPosixEvent::ExpirePriorOwnerLease),
            Err(SharedPosixError::InvalidPhase {
                expected: "Mounted",
                actual: SharedPosixPhase::Available,
            })
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &s,
                &SharedPosixEvent::MountOnNode {
                    caller_tenant: "t1".to_owned(),
                    node_id: "node-1".to_owned(),
                    node_role: PlacementNodeRole::CacheOnly,
                }
            ),
            Err(SharedPosixError::CacheOnlyNodeRejected)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &s,
                &SharedPosixEvent::MountOnNode {
                    caller_tenant: "t2".to_owned(),
                    node_id: "node-1".to_owned(),
                    node_role: PlacementNodeRole::Compute,
                }
            ),
            Err(SharedPosixError::CrossTenantAccess)
        );
        let mounted = SharedPosixWorkspaceFsm::step(
            &s,
            &SharedPosixEvent::MountOnNode {
                caller_tenant: "t1".to_owned(),
                node_id: "node-1".to_owned(),
                node_role: PlacementNodeRole::Compute,
            },
        )
        .expect("mount");
        assert_eq!(
            mounted.effects,
            vec![SharedPosixEffect::MountHostUblkExt4 {
                node_id: "node-1".to_owned(),
                epoch: 1,
            }]
        );
        s = mounted.state;
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &s,
                &SharedPosixEvent::MountOnNode {
                    caller_tenant: "t1".to_owned(),
                    node_id: "node-1".to_owned(),
                    node_role: PlacementNodeRole::Compute,
                }
            ),
            Err(SharedPosixError::InvalidPhase {
                expected: "Available",
                actual: SharedPosixPhase::Mounted,
            })
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &s,
                &SharedPosixEvent::DetachSandbox {
                    caller_tenant: "t1".to_owned(),
                    sandbox_id: "sb-never-attached".to_owned(),
                }
            ),
            Err(SharedPosixError::NotAttached)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &s,
                &SharedPosixEvent::ReleaseSnapshotPin {
                    caller_tenant: "t1".to_owned(),
                }
            ),
            Err(SharedPosixError::NoSnapshotPin)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(&s, &SharedPosixEvent::FailoverRpcAmbiguous),
            Err(SharedPosixError::InvalidPhase {
                expected: "FailingOver",
                actual: SharedPosixPhase::Mounted,
            })
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &s,
                &SharedPosixEvent::Delete {
                    caller_tenant: "t1".to_owned(),
                }
            ),
            Err(SharedPosixError::InvalidPhase {
                expected: "Available",
                actual: SharedPosixPhase::Mounted,
            })
        );
        // Attached sandbox blocks failover and unmount; detaching succeeds once and then fails with NotAttached.
        let attached = SharedPosixWorkspaceFsm::step(
            &s,
            &SharedPosixEvent::AttachSandbox {
                caller_tenant: "t1".to_owned(),
                sandbox_id: "sb-1".to_owned(),
                candidate_node: "node-1".to_owned(),
                candidate_role: PlacementNodeRole::Compute,
                has_capacity: true,
                conflicting_anti_affinity: false,
            },
        )
        .expect("attach")
        .state;
        assert!(attached.attached_sandboxes.contains("sb-1"));
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &attached,
                &SharedPosixEvent::Unmount {
                    caller_tenant: "t1".to_owned(),
                }
            ),
            Err(SharedPosixError::WorkspaceInUse {
                attach_count: 1,
                snapshot_pins: 0,
            })
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &attached,
                &SharedPosixEvent::BeginFailover {
                    caller_tenant: "t1".to_owned(),
                    target_node: "node-2".to_owned(),
                    target_role: PlacementNodeRole::Compute,
                    force_fence: true,
                }
            ),
            Err(SharedPosixError::WorkspaceInUse {
                attach_count: 1,
                snapshot_pins: 0,
            })
        );
        let detached = SharedPosixWorkspaceFsm::step(
            &attached,
            &SharedPosixEvent::DetachSandbox {
                caller_tenant: "t1".to_owned(),
                sandbox_id: "sb-1".to_owned(),
            },
        )
        .expect("detach")
        .state;
        assert!(detached.attached_sandboxes.is_empty());
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &detached,
                &SharedPosixEvent::DetachSandbox {
                    caller_tenant: "t1".to_owned(),
                    sandbox_id: "sb-1".to_owned(),
                }
            ),
            Err(SharedPosixError::NotAttached)
        );
        let expired = SharedPosixWorkspaceFsm::step(&s, &SharedPosixEvent::ExpirePriorOwnerLease)
            .expect("expire prior lease")
            .state;
        assert!(expired.prior_lease_expired);
        // QuorumWal failover sets quorum_wal_fence: true and clears prior_lease_expired.
        let mut q_state =
            SharedPosixWorkspaceState::available("t1", SharedPosixDurability::QuorumWal);
        q_state = SharedPosixWorkspaceFsm::step(
            &q_state,
            &SharedPosixEvent::MountOnNode {
                caller_tenant: "t1".to_owned(),
                node_id: "node-1".to_owned(),
                node_role: PlacementNodeRole::Compute,
            },
        )
        .expect("mount q")
        .state;
        q_state = SharedPosixWorkspaceFsm::step(&q_state, &SharedPosixEvent::ExpirePriorOwnerLease)
            .expect("expire q")
            .state;
        q_state = SharedPosixWorkspaceFsm::step(
            &q_state,
            &SharedPosixEvent::BeginFailover {
                caller_tenant: "t1".to_owned(),
                target_node: "node-2".to_owned(),
                target_role: PlacementNodeRole::Compute,
                force_fence: false,
            },
        )
        .expect("begin failover q")
        .state;
        let q_done = SharedPosixWorkspaceFsm::step(
            &q_state,
            &SharedPosixEvent::CompleteFailover {
                target_node: "node-2".to_owned(),
            },
        )
        .expect("complete failover q");
        assert!(!q_done.state.prior_lease_expired);
        assert_eq!(
            q_done.effects,
            vec![SharedPosixEffect::FenceAndRemountUblkExt4 {
                old_owner: Some("node-1".to_owned()),
                target_node: "node-2".to_owned(),
                next_epoch: 2,
                quorum_wal_fence: true,
            }]
        );
        // Reconcile-pending blocks every mutating transition until resolved.
        let mut rec_avail =
            SharedPosixWorkspaceState::available("t1", SharedPosixDurability::LocalNvme);
        rec_avail.needs_reconcile = true;
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &rec_avail,
                &SharedPosixEvent::MountOnNode {
                    caller_tenant: "t1".to_owned(),
                    node_id: "node-1".to_owned(),
                    node_role: PlacementNodeRole::Compute,
                }
            ),
            Err(SharedPosixError::ReconcilePending)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &rec_avail,
                &SharedPosixEvent::Delete {
                    caller_tenant: "t1".to_owned(),
                }
            ),
            Err(SharedPosixError::ReconcilePending)
        );
        let mut rec_mounted = s.clone();
        rec_mounted.needs_reconcile = true;
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &rec_mounted,
                &SharedPosixEvent::AttachSandbox {
                    caller_tenant: "t1".to_owned(),
                    sandbox_id: "sb-1".to_owned(),
                    candidate_node: "node-1".to_owned(),
                    candidate_role: PlacementNodeRole::Compute,
                    has_capacity: true,
                    conflicting_anti_affinity: false,
                }
            ),
            Err(SharedPosixError::ReconcilePending)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &rec_mounted,
                &SharedPosixEvent::DetachSandbox {
                    caller_tenant: "t1".to_owned(),
                    sandbox_id: "sb-1".to_owned(),
                }
            ),
            Err(SharedPosixError::ReconcilePending)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &rec_mounted,
                &SharedPosixEvent::AcquireSnapshotPin {
                    caller_tenant: "t1".to_owned(),
                }
            ),
            Err(SharedPosixError::ReconcilePending)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &rec_mounted,
                &SharedPosixEvent::BeginFailover {
                    caller_tenant: "t1".to_owned(),
                    target_node: "node-2".to_owned(),
                    target_role: PlacementNodeRole::Compute,
                    force_fence: true,
                }
            ),
            Err(SharedPosixError::ReconcilePending)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &rec_mounted,
                &SharedPosixEvent::Unmount {
                    caller_tenant: "t1".to_owned(),
                }
            ),
            Err(SharedPosixError::ReconcilePending)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &s,
                &SharedPosixEvent::DetachSandbox {
                    caller_tenant: "t2".to_owned(),
                    sandbox_id: "sb-a".to_owned(),
                }
            ),
            Err(SharedPosixError::CrossTenantAccess)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &s,
                &SharedPosixEvent::AcquireSnapshotPin {
                    caller_tenant: "t2".to_owned(),
                }
            ),
            Err(SharedPosixError::CrossTenantAccess)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &s,
                &SharedPosixEvent::ReleaseSnapshotPin {
                    caller_tenant: "t2".to_owned(),
                }
            ),
            Err(SharedPosixError::CrossTenantAccess)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &s,
                &SharedPosixEvent::Unmount {
                    caller_tenant: "t2".to_owned(),
                }
            ),
            Err(SharedPosixError::CrossTenantAccess)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &s,
                &SharedPosixEvent::Delete {
                    caller_tenant: "t2".to_owned(),
                }
            ),
            Err(SharedPosixError::CrossTenantAccess)
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &s,
                &SharedPosixEvent::CompleteFailover {
                    target_node: "node-2".to_owned(),
                }
            ),
            Err(SharedPosixError::InvalidPhase {
                expected: "FailingOver",
                actual: SharedPosixPhase::Mounted,
            })
        );
        // Active snapshot pin blocks unmount and failover.
        let pinned = SharedPosixWorkspaceFsm::step(
            &s,
            &SharedPosixEvent::AcquireSnapshotPin {
                caller_tenant: "t1".to_owned(),
            },
        )
        .expect("pin")
        .state;
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &pinned,
                &SharedPosixEvent::Unmount {
                    caller_tenant: "t1".to_owned(),
                }
            ),
            Err(SharedPosixError::WorkspaceInUse {
                attach_count: 0,
                snapshot_pins: 1,
            })
        );
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &pinned,
                &SharedPosixEvent::BeginFailover {
                    caller_tenant: "t1".to_owned(),
                    target_node: "node-2".to_owned(),
                    target_role: PlacementNodeRole::Compute,
                    force_fence: true,
                }
            ),
            Err(SharedPosixError::WorkspaceInUse {
                attach_count: 0,
                snapshot_pins: 1,
            })
        );
        let unpinned = SharedPosixWorkspaceFsm::step(
            &pinned,
            &SharedPosixEvent::ReleaseSnapshotPin {
                caller_tenant: "t1".to_owned(),
            },
        )
        .expect("unpin")
        .state;
        let failing = SharedPosixWorkspaceFsm::step(
            &unpinned,
            &SharedPosixEvent::BeginFailover {
                caller_tenant: "t1".to_owned(),
                target_node: "node-2".to_owned(),
                target_role: PlacementNodeRole::Compute,
                force_fence: true,
            },
        )
        .expect("begin failover")
        .state;
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &failing,
                &SharedPosixEvent::CompleteFailover {
                    target_node: " ".to_owned(),
                }
            ),
            Err(SharedPosixError::InvalidTargetNode)
        );
        let amb = SharedPosixWorkspaceFsm::step(&failing, &SharedPosixEvent::FailoverRpcAmbiguous)
            .expect("ambiguous")
            .state;
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &amb,
                &SharedPosixEvent::CompleteFailover {
                    target_node: "node-2".to_owned(),
                }
            ),
            Err(SharedPosixError::ReconcilePending)
        );
        let reconciled = SharedPosixWorkspaceFsm::step(&amb, &SharedPosixEvent::ReconcileResolved)
            .expect("reconcile")
            .state;
        let failed_over = SharedPosixWorkspaceFsm::step(
            &reconciled,
            &SharedPosixEvent::CompleteFailover {
                target_node: "node-2".to_owned(),
            },
        )
        .expect("complete failover");
        assert_eq!(failed_over.state.owner_node.as_deref(), Some("node-2"));
        assert_eq!(failed_over.state.owner_epoch, 2);
        assert_eq!(failed_over.state.storage_fenced_epoch, 2);
        assert_eq!(
            failed_over.effects,
            vec![SharedPosixEffect::FenceAndRemountUblkExt4 {
                old_owner: Some("node-1".to_owned()),
                target_node: "node-2".to_owned(),
                next_epoch: 2,
                quorum_wal_fence: false,
            }]
        );
        let unmounted = SharedPosixWorkspaceFsm::step(
            &failed_over.state,
            &SharedPosixEvent::Unmount {
                caller_tenant: "t1".to_owned(),
            },
        )
        .expect("unmount");
        assert_eq!(
            unmounted.effects,
            vec![SharedPosixEffect::UnmountHostUblkExt4 {
                node_id: "node-2".to_owned(),
                epoch: 2,
            }]
        );
        let mut avail_with_sb = unmounted.state.clone();
        avail_with_sb
            .attached_sandboxes
            .insert("sb-stray".to_owned());
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &avail_with_sb,
                &SharedPosixEvent::Delete {
                    caller_tenant: "t1".to_owned(),
                }
            ),
            Err(SharedPosixError::WorkspaceInUse {
                attach_count: 1,
                snapshot_pins: 0,
            })
        );
        let mut avail_with_pin = unmounted.state.clone();
        avail_with_pin.snapshot_pins = 1;
        assert_eq!(
            SharedPosixWorkspaceFsm::step(
                &avail_with_pin,
                &SharedPosixEvent::Delete {
                    caller_tenant: "t1".to_owned(),
                }
            ),
            Err(SharedPosixError::WorkspaceInUse {
                attach_count: 0,
                snapshot_pins: 1,
            })
        );
        let deleted = SharedPosixWorkspaceFsm::step(
            &unmounted.state,
            &SharedPosixEvent::Delete {
                caller_tenant: "t1".to_owned(),
            },
        )
        .expect("delete");
        assert_eq!(deleted.state.phase, SharedPosixPhase::Deleted);
        assert_eq!(
            deleted.effects,
            vec![SharedPosixEffect::DeleteHostUblkImage]
        );

        // Negative anti-vacuity checks: intentionally corrupted states MUST fail check_invariants.
        let mut bad_tenant =
            SharedPosixWorkspaceState::available(" ", SharedPosixDurability::LocalNvme);
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_tenant).is_err());
        bad_tenant.tenant = "t1".to_owned();
        bad_tenant.storage_fenced_epoch = 2;
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_tenant).is_err());

        let mut bad_avail =
            SharedPosixWorkspaceState::available("t1", SharedPosixDurability::LocalNvme);
        bad_avail.mounted_node = Some("node-1".to_owned());
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_avail).is_err());
        bad_avail.mounted_node = None;
        bad_avail.attached_sandboxes.insert("sb-bad".to_owned());
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_avail).is_err());
        bad_avail.attached_sandboxes.clear();
        bad_avail.snapshot_pins = 1;
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_avail).is_err());

        let mut bad_mounted = s.clone();
        bad_mounted.owner_node = None;
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_mounted).is_err());
        bad_mounted.owner_node = Some("node-1".to_owned());
        bad_mounted.mounted_node = Some("node-2".to_owned());
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_mounted).is_err());
        bad_mounted.mounted_node = Some("node-1".to_owned());
        bad_mounted.mounted_epoch = 2;
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_mounted).is_err());
        bad_mounted.owner_epoch = 0;
        bad_mounted.mounted_epoch = 0;
        bad_mounted.storage_fenced_epoch = 0;
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_mounted).is_err());

        let mut bad_failover = failing.clone();
        bad_failover.attached_sandboxes.insert("sb-bad".to_owned());
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_failover).is_err());
        bad_failover.attached_sandboxes.clear();
        bad_failover.snapshot_pins = 1;
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_failover).is_err());

        let mut bad_deleted = deleted.state;
        bad_deleted.mounted_node = Some("node-2".to_owned());
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_deleted).is_err());
        bad_deleted.mounted_node = None;
        bad_deleted.attached_sandboxes.insert("sb-bad".to_owned());
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_deleted).is_err());
        bad_deleted.attached_sandboxes.clear();
        bad_deleted.snapshot_pins = 1;
        assert!(SharedPosixWorkspaceFsm::check_invariants(&bad_deleted).is_err());

        // Exercise Display impl on all error variants.
        for err in [
            SharedPosixError::CrossTenantAccess,
            SharedPosixError::CacheOnlyNodeRejected,
            SharedPosixError::ConflictingAntiAffinity,
            SharedPosixError::WrongCoLocationNode {
                owner_node: "n1".to_owned(),
                candidate_node: "n2".to_owned(),
            },
            SharedPosixError::OwnerNodeCapacityExhausted {
                owner_node: "n1".to_owned(),
            },
            SharedPosixError::PriorOwnerLeaseStillLive {
                owner_node: "n1".to_owned(),
            },
            SharedPosixError::InvalidTargetNode,
            SharedPosixError::SameOwnerNode,
            SharedPosixError::InvalidPhase {
                expected: "Mounted",
                actual: SharedPosixPhase::Available,
            },
            SharedPosixError::ReconcilePending,
            SharedPosixError::WorkspaceInUse {
                attach_count: 1,
                snapshot_pins: 0,
            },
            SharedPosixError::NotAttached,
            SharedPosixError::NoSnapshotPin,
            SharedPosixError::StaleZombieEpoch {
                mount_epoch: 1,
                fenced_epoch: 2,
            },
            SharedPosixError::InvalidSubpath("bad".to_owned()),
        ] {
            assert_ne!(err.to_string(), "");
        }
    }
}
