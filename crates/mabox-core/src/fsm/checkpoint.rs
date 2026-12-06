//! Pure Sans-I/O Checkpoint Durability, Multi-Compat Golden Pinning, and CAS
//! Garbage-Collection FSM (mirrors `CheckpointVolumeGC.tla`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// Pure lifecycle status of a checkpoint record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum CheckpointLifecycleStatus {
    Active,
    Deleting,
}

/// Pure remote durability state of a checkpoint record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum CheckpointDurabilityKind {
    LocalOnly,
    Uploading,
    Durable,
    Failed,
}

impl CheckpointDurabilityKind {
    /// Returns `true` iff this state represents confirmed remote durability.
    #[must_use]
    pub const fn is_durable(self) -> bool {
        matches!(self, Self::Durable)
    }
}

/// Outcome of evaluating an incoming checkpoint durability event.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DurabilityTransition {
    /// Apply the incoming durability state update.
    Apply,
    /// Ignore a stale/regressive non-durable event because durability is
    /// already confirmed (`durable_unix_ms.is_some()`).
    IgnoreMonotonicRegression,
}

/// Outcome of evaluating an incoming checkpoint delete completion event.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CheckpointDeleteOutcome {
    /// Remove the checkpoint record and emit `checkpoint.deleted`.
    FinalizeDeleted,
    /// Deletion failed on the worker; revert `Deleting -> Active` with error.
    RevertToActiveWithError,
}

/// Pure rejection errors for checkpoint lifecycle transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CheckpointFsmError {
    NotFound,
    DeletingBlocksDurabilityUpdate,
    CannotFinalizeNonDeletingCheckpoint,
    PinnedByTemplateOrSandbox,
    CannotEvictUnbackedOrPinnedBlob,
}

/// Authoritative pure durability transition function shared across all 4
/// control-plane persistence backends (`Memory`, `File`, `Sqlite`, `Lsm`,
/// `NormalizedPostgres`).
///
/// Rules:
/// 1. A checkpoint in `Deleting` status rejects all durability updates.
/// 2. Once durability is confirmed (`confirmed_durable == true`, i.e.,
///    `durable_unix_ms.is_some()`), non-durable events (`LocalOnly`,
///    `Uploading`, `Failed`) are ignored monotonically.
/// 3. Unconfirmed initial records (`confirmed_durable == false`) may transition
///    to `LocalOnly`, `Uploading`, `Failed`, or `Durable`.
///
/// # Errors
///
/// Returns [`CheckpointFsmError::DeletingBlocksDurabilityUpdate`] if `status`
/// is [`CheckpointLifecycleStatus::Deleting`].
pub const fn evaluate_checkpoint_durability_transition(
    status: CheckpointLifecycleStatus,
    confirmed_durable: bool,
    incoming: CheckpointDurabilityKind,
) -> Result<DurabilityTransition, CheckpointFsmError> {
    if matches!(status, CheckpointLifecycleStatus::Deleting) {
        return Err(CheckpointFsmError::DeletingBlocksDurabilityUpdate);
    }
    if confirmed_durable && !incoming.is_durable() {
        return Ok(DurabilityTransition::IgnoreMonotonicRegression);
    }
    Ok(DurabilityTransition::Apply)
}

/// Authoritative pure delete-event transition function shared across all
/// control-plane persistence backends.
///
/// Only checkpoints explicitly marked `Deleting` may be finalized as deleted
/// (preventing forged/stale worker delete events from erasing `Active`
/// checkpoints).
///
/// # Errors
///
/// Returns [`CheckpointFsmError::CannotFinalizeNonDeletingCheckpoint`] if
/// `status` is not [`CheckpointLifecycleStatus::Deleting`].
pub const fn evaluate_checkpoint_delete_event(
    status: CheckpointLifecycleStatus,
    deleted: bool,
) -> Result<CheckpointDeleteOutcome, CheckpointFsmError> {
    if !matches!(status, CheckpointLifecycleStatus::Deleting) {
        return Err(CheckpointFsmError::CannotFinalizeNonDeletingCheckpoint);
    }
    if deleted {
        Ok(CheckpointDeleteOutcome::FinalizeDeleted)
    } else {
        Ok(CheckpointDeleteOutcome::RevertToActiveWithError)
    }
}

/// Authoritative pure local CAS eviction guard (`mabox-storage`).
///
/// A local CAS blob may ONLY be evicted when:
/// - a remote object store is configured (`has_remote`), AND
/// - the blob is NOT referenced by any `LocalOnly` checkpoint, AND
/// - the blob is NOT pinned by an in-flight background upload.
#[must_use]
pub const fn can_evict_local_blob(
    has_remote: bool,
    referenced_by_local_only: bool,
    pinned_by_upload: bool,
) -> bool {
    has_remote && !referenced_by_local_only && !pinned_by_upload
}

/// Pure checkpoint entry in [`CheckpointGcState`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PureCheckpointEntry {
    pub status: CheckpointLifecycleStatus,
    pub durability: CheckpointDurabilityKind,
    pub confirmed_durable: bool,
    pub blob_id: u8,
}

/// Canonical pure state for exhaustive BFS verification of checkpoint
/// durability monotonicity, multi-compat template pinning, and CAS eviction.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct CheckpointGcState {
    pub has_remote: bool,
    pub checkpoints: BTreeMap<u8, PureCheckpointEntry>,
    /// Multi-compat template golden pins `compat_id -> checkpoint_id`.
    pub golden_pins: BTreeMap<u8, u8>,
    /// Active upload pin refcount per blob.
    pub upload_pins: BTreeMap<u8, u8>,
    /// Blobs present locally on disk.
    pub local_blobs: BTreeSet<u8>,
    /// Blobs confirmed present in remote object store.
    pub remote_blobs: BTreeSet<u8>,
}

/// Events accepted by [`CheckpointFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CheckpointEvent {
    DurabilityUpdate {
        cp_id: u8,
        incoming: CheckpointDurabilityKind,
    },
    RequestDelete {
        cp_id: u8,
    },
    CompleteDelete {
        cp_id: u8,
        deleted: bool,
    },
    UnpinCompatTemplate {
        compat_id: u8,
    },
    FinishUpload {
        cp_id: u8,
        succeeded: bool,
    },
    EvictLocalBlob {
        blob_id: u8,
    },
}

/// Side effects emitted by [`CheckpointFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckpointEffect {
    DispatchDelete { cp_id: u8 },
    EmitAuditDeleted { cp_id: u8 },
    RemoveLocalBlob { blob_id: u8 },
}

/// Authoritative pure Sans-I/O Checkpoint Durability & CAS GC FSM.
pub struct CheckpointFsm;

impl CheckpointFsm {
    fn is_pinned(state: &CheckpointGcState, cp_id: u8) -> bool {
        state.golden_pins.values().any(|&pinned| pinned == cp_id)
    }

    fn is_referenced_local_only(state: &CheckpointGcState, blob_id: u8) -> bool {
        state.checkpoints.values().any(|cp| {
            cp.blob_id == blob_id
                && matches!(
                    cp.durability,
                    CheckpointDurabilityKind::LocalOnly | CheckpointDurabilityKind::Uploading
                )
        })
    }
}

impl PureStateMachine for CheckpointFsm {
    type State = CheckpointGcState;
    type Event = CheckpointEvent;
    type Effect = CheckpointEffect;
    type Error = CheckpointFsmError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match *event {
            CheckpointEvent::DurabilityUpdate { cp_id, incoming } => {
                let Some(cp) = next.checkpoints.get_mut(&cp_id) else {
                    return Err(CheckpointFsmError::NotFound);
                };
                match evaluate_checkpoint_durability_transition(
                    cp.status,
                    cp.confirmed_durable,
                    incoming,
                )? {
                    DurabilityTransition::IgnoreMonotonicRegression => {}
                    DurabilityTransition::Apply => {
                        if incoming == CheckpointDurabilityKind::Durable
                            && (!next.has_remote || !next.remote_blobs.contains(&cp.blob_id))
                        {
                            // Cannot report Durable unless blob is actually in remote store.
                            return Err(CheckpointFsmError::CannotEvictUnbackedOrPinnedBlob);
                        }
                        if matches!(
                            incoming,
                            CheckpointDurabilityKind::LocalOnly
                                | CheckpointDurabilityKind::Uploading
                        ) && !next.local_blobs.contains(&cp.blob_id)
                        {
                            // Cannot transition to LocalOnly/Uploading when local blob is absent.
                            return Err(CheckpointFsmError::CannotEvictUnbackedOrPinnedBlob);
                        }
                        cp.durability = incoming;
                        if incoming.is_durable() {
                            cp.confirmed_durable = true;
                        }
                    }
                }
            }
            CheckpointEvent::RequestDelete { cp_id } => {
                if Self::is_pinned(&next, cp_id) {
                    return Err(CheckpointFsmError::PinnedByTemplateOrSandbox);
                }
                let Some(cp) = next.checkpoints.get_mut(&cp_id) else {
                    return Err(CheckpointFsmError::NotFound);
                };
                cp.status = CheckpointLifecycleStatus::Deleting;
                effects.push(CheckpointEffect::DispatchDelete { cp_id });
            }
            CheckpointEvent::CompleteDelete { cp_id, deleted } => {
                let Some(cp) = next.checkpoints.get(&cp_id) else {
                    return Err(CheckpointFsmError::NotFound);
                };
                match evaluate_checkpoint_delete_event(cp.status, deleted)? {
                    CheckpointDeleteOutcome::FinalizeDeleted => {
                        let removed = next.checkpoints.remove(&cp_id);
                        if let Some(rm) = removed {
                            let still_used =
                                next.checkpoints.values().any(|c| c.blob_id == rm.blob_id);
                            let pinned_up =
                                next.upload_pins.get(&rm.blob_id).copied().unwrap_or(0) > 0;
                            if !still_used && !pinned_up {
                                next.remote_blobs.remove(&rm.blob_id);
                            }
                        }
                        effects.push(CheckpointEffect::EmitAuditDeleted { cp_id });
                    }
                    CheckpointDeleteOutcome::RevertToActiveWithError => {
                        if let Some(cp_mut) = next.checkpoints.get_mut(&cp_id) {
                            cp_mut.status = CheckpointLifecycleStatus::Active;
                        }
                    }
                }
            }
            CheckpointEvent::UnpinCompatTemplate { compat_id } => {
                if next.golden_pins.remove(&compat_id).is_none() {
                    return Err(CheckpointFsmError::NotFound);
                }
            }
            CheckpointEvent::FinishUpload { cp_id, succeeded } => {
                let Some(cp) = next.checkpoints.get(&cp_id).cloned() else {
                    return Err(CheckpointFsmError::NotFound);
                };
                if cp.durability != CheckpointDurabilityKind::Uploading {
                    return Err(CheckpointFsmError::NotFound);
                }
                let blob_id = cp.blob_id;
                if let Some(count) = next.upload_pins.get_mut(&blob_id) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        next.upload_pins.remove(&blob_id);
                    }
                }
                if succeeded && next.has_remote {
                    next.remote_blobs.insert(blob_id);
                    if let Some(cp_mut) = next.checkpoints.get_mut(&cp_id)
                        && cp_mut.status == CheckpointLifecycleStatus::Active
                    {
                        cp_mut.durability = CheckpointDurabilityKind::Durable;
                        cp_mut.confirmed_durable = true;
                    }
                } else if let Some(cp_mut) = next.checkpoints.get_mut(&cp_id)
                    && cp_mut.status == CheckpointLifecycleStatus::Active
                    && !cp_mut.confirmed_durable
                {
                    cp_mut.durability = CheckpointDurabilityKind::Failed;
                }
            }
            CheckpointEvent::EvictLocalBlob { blob_id } => {
                if !next.local_blobs.contains(&blob_id) {
                    return Err(CheckpointFsmError::NotFound);
                }
                let ref_local = Self::is_referenced_local_only(&next, blob_id);
                let pinned = next.upload_pins.get(&blob_id).copied().unwrap_or(0) > 0;
                if !can_evict_local_blob(next.has_remote, ref_local, pinned)
                    || !next.remote_blobs.contains(&blob_id)
                {
                    return Err(CheckpointFsmError::CannotEvictUnbackedOrPinnedBlob);
                }
                next.local_blobs.remove(&blob_id);
                effects.push(CheckpointEffect::RemoveLocalBlob { blob_id });
            }
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        // 1. NoPinnedCompatSnapshotDeleted: every compat golden pin points to an Active checkpoint.
        for &pinned_cp in state.golden_pins.values() {
            let Some(cp) = state.checkpoints.get(&pinned_cp) else {
                return Err("NoPinnedCompatSnapshotDeleted");
            };
            if cp.status != CheckpointLifecycleStatus::Active {
                return Err("NoPinnedCompatSnapshotMarkedDeleting");
            }
        }

        // 2. DurableIsMonotonic & NoUnbackedActiveCheckpoint.
        for cp in state.checkpoints.values() {
            if cp.confirmed_durable && !cp.durability.is_durable() {
                return Err("DurableIsMonotonic");
            }
            if cp.status == CheckpointLifecycleStatus::Active {
                let backed_local = state.local_blobs.contains(&cp.blob_id);
                let backed_remote = state.remote_blobs.contains(&cp.blob_id);
                if cp.durability.is_durable() && !backed_remote {
                    return Err("DurableCheckpointBackedRemotely");
                }
                if matches!(
                    cp.durability,
                    CheckpointDurabilityKind::LocalOnly | CheckpointDurabilityKind::Uploading
                ) && !backed_local
                {
                    return Err("NoUnbackedBlobEviction");
                }
            }
        }

        // 3. Pinned upload blobs remain present locally.
        for (&blob_id, &count) in &state.upload_pins {
            if count > 0 && !state.local_blobs.contains(&blob_id) {
                return Err("UploadPinnedBlobPresentLocally");
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CheckpointDurabilityKind, CheckpointEvent, CheckpointFsm, CheckpointGcState,
        CheckpointLifecycleStatus, PureCheckpointEntry,
    };
    use crate::fsm::bfs_verify;

    #[test]
    fn exhaustive_bfs_proves_checkpoint_durability_pins_and_eviction_invariants() {
        let mut init = CheckpointGcState {
            has_remote: true,
            ..CheckpointGcState::default()
        };
        init.local_blobs.insert(1);
        init.local_blobs.insert(2);
        init.upload_pins.insert(1, 1);
        init.checkpoints.insert(
            1,
            PureCheckpointEntry {
                status: CheckpointLifecycleStatus::Active,
                durability: CheckpointDurabilityKind::Uploading,
                confirmed_durable: false,
                blob_id: 1,
            },
        );
        init.checkpoints.insert(
            2,
            PureCheckpointEntry {
                status: CheckpointLifecycleStatus::Active,
                durability: CheckpointDurabilityKind::LocalOnly,
                confirmed_durable: false,
                blob_id: 2,
            },
        );
        init.golden_pins.insert(10, 1);
        init.golden_pins.insert(20, 2);

        let report = bfs_verify::<CheckpointFsm, _>(
            init,
            |_s| {
                vec![
                    CheckpointEvent::DurabilityUpdate {
                        cp_id: 1,
                        incoming: CheckpointDurabilityKind::LocalOnly,
                    },
                    CheckpointEvent::DurabilityUpdate {
                        cp_id: 1,
                        incoming: CheckpointDurabilityKind::Failed,
                    },
                    CheckpointEvent::DurabilityUpdate {
                        cp_id: 1,
                        incoming: CheckpointDurabilityKind::Durable,
                    },
                    CheckpointEvent::FinishUpload {
                        cp_id: 1,
                        succeeded: true,
                    },
                    CheckpointEvent::FinishUpload {
                        cp_id: 1,
                        succeeded: false,
                    },
                    CheckpointEvent::UnpinCompatTemplate { compat_id: 10 },
                    CheckpointEvent::UnpinCompatTemplate { compat_id: 20 },
                    CheckpointEvent::RequestDelete { cp_id: 1 },
                    CheckpointEvent::RequestDelete { cp_id: 2 },
                    CheckpointEvent::CompleteDelete {
                        cp_id: 1,
                        deleted: true,
                    },
                    CheckpointEvent::CompleteDelete {
                        cp_id: 1,
                        deleted: false,
                    },
                    CheckpointEvent::CompleteDelete {
                        cp_id: 2,
                        deleted: true,
                    },
                    CheckpointEvent::EvictLocalBlob { blob_id: 1 },
                    CheckpointEvent::EvictLocalBlob { blob_id: 2 },
                ]
            },
            10_000,
        )
        .expect("CheckpointFsm must satisfy all safety invariants");

        assert!(report.states_explored >= 40);
        assert!(report.transitions_checked >= 500);
        assert!(!report.truncated);
    }
}
