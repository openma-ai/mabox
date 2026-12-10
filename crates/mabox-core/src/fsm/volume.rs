//! Pure Sans-I/O Unified Pluggable `/v1/volumes` Lifecycle, RWO/RWX Driver
//! Exclusivity, and Monotonic Epoch Fencing FSM (Issue #191, `INV-S23`,
//! `INV-L10`, mirrors `formal/ilvm/volume_lifecycle.ilvm`).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// Pluggable storage driver behind a first-class `/v1/volumes` resource.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum VolumeDriverKind {
    /// RWO exclusive persistent `ext4` block disk backed by local `NVMe` or
    /// `mabox-wal` (ADR-022) + `mabox-ublk`, attached via secondary `virtio-blk`.
    #[default]
    BlockUblk,
    /// Pluggable RWX/RWO full-POSIX shared filesystem driver seam for the
    /// standalone PD-disaggregated RPO=0 POSIX FS product (ADR-022 + ADR-023 +
    /// #144/#147).
    SharedPosix,
}

impl VolumeDriverKind {
    /// Returns the default access mode for this driver.
    #[must_use]
    pub const fn default_access_mode(self) -> VolumeAccessMode {
        match self {
            Self::BlockUblk => VolumeAccessMode::ReadWriteOnce,
            Self::SharedPosix => VolumeAccessMode::ReadWriteMany,
        }
    }
}

/// Concurrency access mode enforced for a persistent volume.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum VolumeAccessMode {
    /// Single-sandbox exclusive writer (required for `ext4` block devices).
    #[default]
    ReadWriteOnce,
    /// Concurrent multi-sandbox readers/writers (requires `SharedPosix` driver).
    ReadWriteMany,
}

/// Authoritative lifecycle phase of a persistent volume.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum VolumePhase {
    #[default]
    Available,
    Attached,
    Deleted,
}

/// Deterministic validation errors for `/v1/volumes` transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VolumeFsmError {
    CrossTenantAccess,
    InvalidAccessMode,
    VolumeConflict,
    VolumeInUse,
    VolumeDeleted,
    NotAttached,
    StaleEpoch { expected: u64, actual: u64 },
}

impl fmt::Display for VolumeFsmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CrossTenantAccess => f.write_str("cross-tenant volume access denied"),
            Self::InvalidAccessMode => {
                f.write_str("BlockUblk driver does not support ReadWriteMany access mode")
            }
            Self::VolumeConflict => {
                f.write_str("ReadWriteOnce volume is already attached to another sandbox")
            }
            Self::VolumeInUse => f.write_str("cannot delete volume while attached to a sandbox"),
            Self::VolumeDeleted => f.write_str("volume has already been deleted"),
            Self::NotAttached => f.write_str("sandbox is not attached to this volume"),
            Self::StaleEpoch { expected, actual } => {
                write!(
                    f,
                    "stale volume fence epoch (expected >= {expected}, got {actual})"
                )
            }
        }
    }
}

impl std::error::Error for VolumeFsmError {}

/// Validates that `(driver, access_mode)` is physically safe.
///
/// `BlockUblk` mounts a single-host `ext4` filesystem over `virtio-blk`, which
/// MUST NEVER permit concurrent `ReadWriteMany` writers.
///
/// # Errors
///
/// Returns [`VolumeFsmError::InvalidAccessMode`] if `BlockUblk` requests `ReadWriteMany`.
pub const fn validate_driver_access_mode(
    driver: VolumeDriverKind,
    access_mode: VolumeAccessMode,
) -> Result<(), VolumeFsmError> {
    if matches!(driver, VolumeDriverKind::BlockUblk)
        && matches!(access_mode, VolumeAccessMode::ReadWriteMany)
    {
        return Err(VolumeFsmError::InvalidAccessMode);
    }
    Ok(())
}

/// Evaluates whether `caller_tenant` / `target_sandbox` may attach a volume,
/// returning the monotonically bumped fencing epoch on success.
///
/// # Errors
///
/// Returns [`VolumeFsmError`] on cross-tenant access, invalid access mode,
/// deleted volume, or RWO dual-attachment conflict.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_volume_attach(
    phase: VolumePhase,
    driver: VolumeDriverKind,
    access_mode: VolumeAccessMode,
    owner_tenant: &str,
    caller_tenant: &str,
    existing_sandboxes: &[&str],
    target_sandbox: &str,
    current_epoch: u64,
) -> Result<(u64, bool), VolumeFsmError> {
    if owner_tenant != caller_tenant {
        return Err(VolumeFsmError::CrossTenantAccess);
    }
    validate_driver_access_mode(driver, access_mode)?;
    if phase == VolumePhase::Deleted {
        return Err(VolumeFsmError::VolumeDeleted);
    }
    if existing_sandboxes.contains(&target_sandbox) {
        return Ok((current_epoch, false));
    }
    let is_rwo =
        driver == VolumeDriverKind::BlockUblk || access_mode == VolumeAccessMode::ReadWriteOnce;
    if is_rwo && !existing_sandboxes.is_empty() {
        return Err(VolumeFsmError::VolumeConflict);
    }
    Ok((current_epoch.saturating_add(1), true))
}

/// Evaluates detaching `target_sandbox` from a volume, returning the bumped
/// fencing epoch and resulting [`VolumePhase`].
///
/// # Errors
///
/// Returns [`VolumeFsmError`] on cross-tenant access, deleted volume, or when
/// `target_sandbox` is not currently attached.
pub fn evaluate_volume_detach(
    phase: VolumePhase,
    owner_tenant: &str,
    caller_tenant: &str,
    existing_sandboxes: &[&str],
    target_sandbox: &str,
    current_epoch: u64,
) -> Result<(u64, VolumePhase), VolumeFsmError> {
    if owner_tenant != caller_tenant {
        return Err(VolumeFsmError::CrossTenantAccess);
    }
    if phase == VolumePhase::Deleted {
        return Err(VolumeFsmError::VolumeDeleted);
    }
    if !existing_sandboxes.contains(&target_sandbox) {
        return Err(VolumeFsmError::NotAttached);
    }
    let remaining = existing_sandboxes
        .iter()
        .filter(|sb| **sb != target_sandbox)
        .count();
    let next_phase = if remaining == 0 {
        VolumePhase::Available
    } else {
        VolumePhase::Attached
    };
    Ok((current_epoch.saturating_add(1), next_phase))
}

/// Evaluates whether a volume may be deleted fail-closed.
///
/// # Errors
///
/// Returns [`VolumeFsmError::CrossTenantAccess`], [`VolumeFsmError::VolumeDeleted`],
/// or [`VolumeFsmError::VolumeInUse`].
pub fn evaluate_volume_delete(
    phase: VolumePhase,
    owner_tenant: &str,
    caller_tenant: &str,
    attachment_count: usize,
) -> Result<(), VolumeFsmError> {
    if owner_tenant != caller_tenant {
        return Err(VolumeFsmError::CrossTenantAccess);
    }
    if phase == VolumePhase::Deleted {
        return Err(VolumeFsmError::VolumeDeleted);
    }
    if attachment_count > 0 || phase == VolumePhase::Attached {
        return Err(VolumeFsmError::VolumeInUse);
    }
    Ok(())
}

/// Validates that an incoming writer/fencing epoch is not stale relative to the
/// authoritative volume epoch (`INV-S23`).
///
/// # Errors
///
/// Returns [`VolumeFsmError::StaleEpoch`] when `incoming_epoch < authoritative_epoch`.
pub const fn validate_volume_epoch_fresh(
    authoritative_epoch: u64,
    incoming_epoch: u64,
) -> Result<(), VolumeFsmError> {
    if incoming_epoch < authoritative_epoch {
        return Err(VolumeFsmError::StaleEpoch {
            expected: authoritative_epoch,
            actual: incoming_epoch,
        });
    }
    Ok(())
}

/// Canonical pure state for exhaustive BFS model checking of `/v1/volumes`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct VolumeLifecycleState {
    pub tenant: u8,
    pub driver: VolumeDriverKind,
    pub access_mode: VolumeAccessMode,
    pub phase: VolumePhase,
    pub epoch: u64,
    /// `sandbox_id -> attach_epoch`
    pub attachments: BTreeMap<u8, u64>,
}

impl VolumeLifecycleState {
    /// Creates a new `Available` volume owned by `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`VolumeFsmError::InvalidAccessMode`] if `(driver, access_mode)` is invalid.
    pub fn new(
        tenant: u8,
        driver: VolumeDriverKind,
        access_mode: VolumeAccessMode,
    ) -> Result<Self, VolumeFsmError> {
        validate_driver_access_mode(driver, access_mode)?;
        Ok(Self {
            tenant,
            driver,
            access_mode,
            phase: VolumePhase::Available,
            epoch: 0,
            attachments: BTreeMap::new(),
        })
    }
}

/// Input events for [`VolumeLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VolumeLifecycleEvent {
    Attach { caller_tenant: u8, sandbox_id: u8 },
    Detach { caller_tenant: u8, sandbox_id: u8 },
    TerminalSandboxDetach { sandbox_id: u8 },
    Delete { caller_tenant: u8 },
}

/// Deterministic effects emitted by [`VolumeLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VolumeLifecycleEffect {
    FenceWalEpoch { new_epoch: u64 },
    MarkDeleted,
}

/// Pure Sans-I/O `/v1/volumes` lifecycle FSM (`INV-S23`, `INV-L10`).
pub struct VolumeLifecycleFsm;

impl PureStateMachine for VolumeLifecycleFsm {
    type State = VolumeLifecycleState;
    type Event = VolumeLifecycleEvent;
    type Effect = VolumeLifecycleEffect;
    type Error = VolumeFsmError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        match *event {
            VolumeLifecycleEvent::Attach {
                caller_tenant,
                sandbox_id,
            } => {
                if caller_tenant != state.tenant {
                    return Err(VolumeFsmError::CrossTenantAccess);
                }
                validate_driver_access_mode(state.driver, state.access_mode)?;
                if state.phase == VolumePhase::Deleted {
                    return Err(VolumeFsmError::VolumeDeleted);
                }
                if state.attachments.contains_key(&sandbox_id) {
                    return Ok(StepOutcome {
                        state: state.clone(),
                        effects: Vec::new(),
                    });
                }
                let is_rwo = state.driver == VolumeDriverKind::BlockUblk
                    || state.access_mode == VolumeAccessMode::ReadWriteOnce;
                if is_rwo && !state.attachments.is_empty() {
                    return Err(VolumeFsmError::VolumeConflict);
                }
                let mut next = state.clone();
                let new_epoch = next.epoch.saturating_add(1);
                next.epoch = new_epoch;
                next.attachments.insert(sandbox_id, new_epoch);
                next.phase = VolumePhase::Attached;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![VolumeLifecycleEffect::FenceWalEpoch { new_epoch }],
                })
            }
            VolumeLifecycleEvent::Detach {
                caller_tenant,
                sandbox_id,
            } => {
                if caller_tenant != state.tenant {
                    return Err(VolumeFsmError::CrossTenantAccess);
                }
                if state.phase == VolumePhase::Deleted {
                    return Err(VolumeFsmError::VolumeDeleted);
                }
                if !state.attachments.contains_key(&sandbox_id) {
                    return Err(VolumeFsmError::NotAttached);
                }
                let mut next = state.clone();
                let new_epoch = next.epoch.saturating_add(1);
                next.epoch = new_epoch;
                next.attachments.remove(&sandbox_id);
                next.phase = if next.attachments.is_empty() {
                    VolumePhase::Available
                } else {
                    VolumePhase::Attached
                };
                Ok(StepOutcome {
                    state: next,
                    effects: vec![VolumeLifecycleEffect::FenceWalEpoch { new_epoch }],
                })
            }
            VolumeLifecycleEvent::TerminalSandboxDetach { sandbox_id } => {
                if state.phase == VolumePhase::Deleted
                    || !state.attachments.contains_key(&sandbox_id)
                {
                    return Ok(StepOutcome {
                        state: state.clone(),
                        effects: Vec::new(),
                    });
                }
                let mut next = state.clone();
                let new_epoch = next.epoch.saturating_add(1);
                next.epoch = new_epoch;
                next.attachments.remove(&sandbox_id);
                next.phase = if next.attachments.is_empty() {
                    VolumePhase::Available
                } else {
                    VolumePhase::Attached
                };
                Ok(StepOutcome {
                    state: next,
                    effects: vec![VolumeLifecycleEffect::FenceWalEpoch { new_epoch }],
                })
            }
            VolumeLifecycleEvent::Delete { caller_tenant } => {
                if caller_tenant != state.tenant {
                    return Err(VolumeFsmError::CrossTenantAccess);
                }
                if state.phase == VolumePhase::Deleted {
                    return Err(VolumeFsmError::VolumeDeleted);
                }
                if !state.attachments.is_empty() || state.phase == VolumePhase::Attached {
                    return Err(VolumeFsmError::VolumeInUse);
                }
                let mut next = state.clone();
                next.phase = VolumePhase::Deleted;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![VolumeLifecycleEffect::MarkDeleted],
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if validate_driver_access_mode(state.driver, state.access_mode).is_err() {
            return Err("INV-S23: BlockUblk driver cannot use ReadWriteMany access mode");
        }
        let is_rwo = state.driver == VolumeDriverKind::BlockUblk
            || state.access_mode == VolumeAccessMode::ReadWriteOnce;
        if is_rwo && state.attachments.len() > 1 {
            return Err("INV-S23: ReadWriteOnce volume violated exclusive writer invariant");
        }
        match state.phase {
            VolumePhase::Available => {
                if !state.attachments.is_empty() {
                    return Err("INV-S23: Available volume must have zero attachments");
                }
            }
            VolumePhase::Attached => {
                if state.attachments.is_empty() {
                    return Err("INV-S23: Attached volume must have >= 1 attachment");
                }
            }
            VolumePhase::Deleted => {
                if !state.attachments.is_empty() {
                    return Err("INV-S23: Deleted volume must have zero attachments");
                }
            }
        }
        for &attach_epoch in state.attachments.values() {
            if attach_epoch == 0 || attach_epoch > state.epoch {
                return Err("INV-S23: attached sandbox epoch out of monotonic range");
            }
            if is_rwo && attach_epoch != state.epoch {
                return Err("INV-S23: RWO attachment epoch must equal authoritative volume epoch");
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
    fn exhaustive_bfs_rwo_and_rwx_volume_lifecycle_invariants() {
        let events = |state: &VolumeLifecycleState| -> Vec<VolumeLifecycleEvent> {
            if state.epoch >= 4 {
                return vec![
                    VolumeLifecycleEvent::TerminalSandboxDetach { sandbox_id: 1 },
                    VolumeLifecycleEvent::TerminalSandboxDetach { sandbox_id: 2 },
                    VolumeLifecycleEvent::Delete { caller_tenant: 1 },
                ];
            }
            vec![
                VolumeLifecycleEvent::Attach {
                    caller_tenant: 1,
                    sandbox_id: 1,
                },
                VolumeLifecycleEvent::Attach {
                    caller_tenant: 1,
                    sandbox_id: 2,
                },
                VolumeLifecycleEvent::Attach {
                    caller_tenant: 2,
                    sandbox_id: 3,
                },
                VolumeLifecycleEvent::Detach {
                    caller_tenant: 1,
                    sandbox_id: 1,
                },
                VolumeLifecycleEvent::Detach {
                    caller_tenant: 1,
                    sandbox_id: 2,
                },
                VolumeLifecycleEvent::TerminalSandboxDetach { sandbox_id: 1 },
                VolumeLifecycleEvent::Delete { caller_tenant: 2 },
                VolumeLifecycleEvent::Delete { caller_tenant: 1 },
            ]
        };

        let block_init = VolumeLifecycleState::new(
            1,
            VolumeDriverKind::BlockUblk,
            VolumeAccessMode::ReadWriteOnce,
        )
        .expect("valid RWO volume");
        let block_report =
            bfs_verify::<VolumeLifecycleFsm, _>(block_init, events, 5_000).expect("RWO BFS holds");
        assert!(block_report.states_explored >= 10);

        let shared_init = VolumeLifecycleState::new(
            1,
            VolumeDriverKind::SharedPosix,
            VolumeAccessMode::ReadWriteMany,
        )
        .expect("valid RWX volume");
        let shared_report =
            bfs_verify::<VolumeLifecycleFsm, _>(shared_init, events, 5_000).expect("RWX BFS holds");
        assert!(shared_report.states_explored >= 20);
    }

    #[test]
    fn negative_anti_vacuity_rejects_corrupted_volume_states() {
        let mut dual_rwo = VolumeLifecycleState::new(
            1,
            VolumeDriverKind::BlockUblk,
            VolumeAccessMode::ReadWriteOnce,
        )
        .unwrap();
        dual_rwo.phase = VolumePhase::Attached;
        dual_rwo.epoch = 2;
        dual_rwo.attachments.insert(1, 1);
        dual_rwo.attachments.insert(2, 2);
        assert!(VolumeLifecycleFsm::check_invariants(&dual_rwo).is_err());

        let mut deleted_with_attach = VolumeLifecycleState::new(
            1,
            VolumeDriverKind::SharedPosix,
            VolumeAccessMode::ReadWriteMany,
        )
        .unwrap();
        deleted_with_attach.phase = VolumePhase::Deleted;
        deleted_with_attach.epoch = 1;
        deleted_with_attach.attachments.insert(1, 1);
        assert!(VolumeLifecycleFsm::check_invariants(&deleted_with_attach).is_err());

        assert_eq!(
            validate_driver_access_mode(
                VolumeDriverKind::BlockUblk,
                VolumeAccessMode::ReadWriteMany
            ),
            Err(VolumeFsmError::InvalidAccessMode)
        );
        assert_eq!(
            validate_volume_epoch_fresh(3, 2),
            Err(VolumeFsmError::StaleEpoch {
                expected: 3,
                actual: 2
            })
        );
    }
}
