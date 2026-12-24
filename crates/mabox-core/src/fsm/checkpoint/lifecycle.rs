//! Pure Sans-I/O Checkpoint Durability, Multi-Compat Golden Pinning, and CAS
//! Garbage-Collection FSM (mirrors `CheckpointVolumeGC.tla`).
//!
//! Directly delegated by:
//! - `crates/mabox-control/src/{lib.rs, lsm_store.rs, normalized_postgres.rs, normalized_ops.rs, checkpoints.rs}`
//! - `crates/mabox-storage/src/lib.rs` (`enforce_cache_capacity` local CAS eviction guard)

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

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
    /// Deletion failed on the worker; keep the monotonic `Deleting` tombstone
    /// and record the error for retry (never resurrecting a partially deleted
    /// checkpoint back to `Active`).
    KeepDeletingWithError,
}

/// Active pin category that blocks deleting a checkpoint (`INV-S4`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CheckpointPinKind {
    Template,
    ActiveSandbox,
    ActiveSandboxTemplate,
    InFlightRestore,
}

/// Pure rejection errors for checkpoint lifecycle transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CheckpointFsmError {
    NotFound,
    DeletingBlocksDurabilityUpdate,
    DeletingBlocksResolve,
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
/// Only checkpoints explicitly marked `Deleting` may accept delete completion
/// or delete-failure events (preventing forged/stale worker events from erasing
/// or mutating `Active` checkpoints), and failures keep `Deleting` monotonic.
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
        Ok(CheckpointDeleteOutcome::KeepDeletingWithError)
    }
}

/// Authoritative pure checkpoint resolution guard shared across all control-plane
/// persistence backends when resolving a checkpoint for `Restore` or `Fork`.
///
/// # Errors
///
/// Returns [`CheckpointFsmError::DeletingBlocksResolve`] when `status` is
/// [`CheckpointLifecycleStatus::Deleting`].
pub const fn evaluate_checkpoint_resolvable(
    status: CheckpointLifecycleStatus,
) -> Result<(), CheckpointFsmError> {
    if matches!(status, CheckpointLifecycleStatus::Deleting) {
        return Err(CheckpointFsmError::DeletingBlocksResolve);
    }
    Ok(())
}

/// Authoritative pure pin-safety guard shared across control-plane backends
/// when evaluating a `request_delete_checkpoint` request (`INV-S4`).
///
/// # Errors
///
/// Returns the highest-precedence active [`CheckpointPinKind`] blocking deletion.
#[allow(clippy::fn_params_excessive_bools)]
pub const fn evaluate_checkpoint_delete_pins(
    pinned_by_template: bool,
    pinned_by_active_sandbox: bool,
    pinned_by_sandbox_template: bool,
    pinned_by_in_flight_restore: bool,
) -> Result<(), CheckpointPinKind> {
    if pinned_by_template {
        return Err(CheckpointPinKind::Template);
    }
    if pinned_by_active_sandbox {
        return Err(CheckpointPinKind::ActiveSandbox);
    }
    if pinned_by_sandbox_template {
        return Err(CheckpointPinKind::ActiveSandboxTemplate);
    }
    if pinned_by_in_flight_restore {
        return Err(CheckpointPinKind::InFlightRestore);
    }
    Ok(())
}

/// Authoritative pure local CAS eviction guard delegated by `mabox-storage`.
///
/// A local CAS blob may ONLY be evicted when:
/// - a remote object store is configured (`has_remote`), AND
/// - the blob is NOT referenced by any `LocalOnly` checkpoint, AND
/// - the blob is NOT pinned/protected (in-flight upload, migration lease, hot tier, or recent write).
#[must_use]
pub const fn can_evict_local_blob(
    has_remote: bool,
    referenced_by_local_only: bool,
    pinned_by_upload: bool,
) -> bool {
    has_remote && !referenced_by_local_only && !pinned_by_upload
}

/// Default automatic host filesystem free-space safety watermark percentage
/// (`10%`, capped by [`DEFAULT_HOST_DISK_MIN_FREE_CAP_BYTES`]).
pub const DEFAULT_HOST_DISK_MIN_FREE_PCT: u8 = 10;

/// Default ceiling (`10 GiB`) for the automatic host filesystem free-space
/// watermark so multi-TiB volumes do not over-reserve while 20-120 GiB
/// production hosts always trigger LRU cache eviction well before `ENOSPC`.
pub const DEFAULT_HOST_DISK_MIN_FREE_CAP_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Authoritative pure host filesystem free-space (`statvfs`) watermark
/// calculation delegated by `mabox-storage` (mirrors
/// `formal/ilvm/storage_gc_watermark.ilvm` `INV_WATERMARK_EVICTION_SAFE`).
///
/// When `explicit_min_free_bytes > 0`, the safety floor is
/// `min(explicit_min_free_bytes, total_bytes)`. Otherwise, the automatic floor
/// is `min(total_bytes * min(min_free_pct, 95) / 100, max_auto_free_bytes, total_bytes)`.
///
/// Returns the exact number of cached bytes to evict (`0` when `avail_bytes`
/// already meets or exceeds the safety floor, or when `total_bytes == 0`).
#[must_use]
pub fn compute_host_disk_watermark_reclaim_bytes(
    total_bytes: u64,
    avail_bytes: u64,
    explicit_min_free_bytes: u64,
    min_free_pct: u8,
    max_auto_free_bytes: u64,
) -> u64 {
    if total_bytes == 0 {
        return 0;
    }
    let target_free = if explicit_min_free_bytes > 0 {
        explicit_min_free_bytes.min(total_bytes)
    } else {
        let pct = u64::from(min_free_pct.min(95));
        let pct_floor = total_bytes.saturating_mul(pct) / 100;
        pct_floor.min(max_auto_free_bytes)
    };
    target_free.saturating_sub(avail_bytes)
}

/// Returns `true` when `checkpoint_id` uses one of mabox's system/ephemeral
/// pause checkpoint prefixes (`pause-`, `autopause-`, `defrag-pause-`,
/// `rebalance-pause-`, `peer-drain-`).
#[must_use]
pub fn is_ephemeral_pause_checkpoint_id(checkpoint_id: &str) -> bool {
    checkpoint_id.starts_with("pause-")
        || checkpoint_id.starts_with("autopause-")
        || checkpoint_id.starts_with("defrag-pause-")
        || checkpoint_id.starts_with("rebalance-pause-")
        || checkpoint_id.starts_with("peer-drain-")
}

/// Returns `true` when `checkpoint_id` uses the system/ephemeral live-fork
/// checkpoint prefix (`fork-`, Issue #312).
#[must_use]
pub fn is_ephemeral_fork_checkpoint_id(checkpoint_id: &str) -> bool {
    checkpoint_id.starts_with("fork-")
}

/// Returns `true` when checkpoint origin metadata marks an ephemeral
/// system-managed checkpoint (`"pause"` or `"fork"`).
#[must_use]
pub fn is_ephemeral_checkpoint_origin(origin: Option<&str>) -> bool {
    matches!(origin, Some("pause" | "fork"))
}

/// Returns `true` when a checkpoint is an ephemeral pause or live-fork
/// checkpoint eligible for automatic zero-orphan reclamation once all
/// referencing sandboxes stop.
#[must_use]
pub fn is_ephemeral_checkpoint(checkpoint_id: &str, origin: Option<&str>) -> bool {
    is_ephemeral_pause_checkpoint_id(checkpoint_id)
        || is_ephemeral_fork_checkpoint_id(checkpoint_id)
        || is_ephemeral_checkpoint_origin(origin)
}

/// Authoritative pure destroy-time ephemeral pause/fork checkpoint reclamation
/// guard (mirrors `formal/ilvm/storage_gc_watermark.ilvm`
/// `INV_DESTROY_PAUSE_RECLAIM_SAFE`).
///
/// Reclamation is allowed strictly when:
/// 1. The owning sandbox is destroyed (`sandbox_destroyed == true`),
/// 2. No active forked child sandbox references the checkpoint
///    (`fork_child_active == false`),
/// 3. The checkpoint is an ephemeral pause/fork checkpoint (`is_ephemeral == true`), AND
/// 4. No template, active sandbox, or in-flight restore externally pins it
///    (`pinned_externally == false`).
#[must_use]
#[allow(clippy::fn_params_excessive_bools)]
pub const fn should_reclaim_ephemeral_checkpoint_on_destroy(
    sandbox_destroyed: bool,
    fork_child_active: bool,
    is_ephemeral: bool,
    pinned_externally: bool,
) -> bool {
    sandbox_destroyed && !fork_child_active && is_ephemeral && !pinned_externally
}

/// Authoritative pure destroy-time pause checkpoint reclamation guard
/// (mirrors `formal/ilvm/storage_gc_watermark.ilvm`
/// `INV_DESTROY_PAUSE_RECLAIM_SAFE`).
///
/// Reclamation is allowed strictly when:
/// 1. The owning sandbox is destroyed (`sandbox_destroyed == true`),
/// 2. The checkpoint is an ephemeral pause checkpoint (`is_ephemeral_pause == true`), AND
/// 3. No template, active sandbox, or in-flight restore externally pins it
///    (`pinned_externally == false`).
#[must_use]
pub const fn should_reclaim_pause_checkpoint_on_destroy(
    sandbox_destroyed: bool,
    is_ephemeral_pause: bool,
    pinned_externally: bool,
) -> bool {
    should_reclaim_ephemeral_checkpoint_on_destroy(
        sandbox_destroyed,
        false,
        is_ephemeral_pause,
        pinned_externally,
    )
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
                if evaluate_checkpoint_delete_pins(
                    Self::is_pinned(&next, cp_id),
                    false,
                    false,
                    false,
                )
                .is_err()
                {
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
                                next.upload_pins.get(&rm.blob_id).copied().unwrap_or(0) != 0;
                            if !still_used && !pinned_up {
                                next.remote_blobs.remove(&rm.blob_id);
                            }
                        }
                        effects.push(CheckpointEffect::EmitAuditDeleted { cp_id });
                    }
                    CheckpointDeleteOutcome::KeepDeletingWithError => {
                        // Monotonic tombstone: status stays `Deleting` for retry.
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
                let pinned = next.upload_pins.get(&blob_id).copied().unwrap_or(0) != 0;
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
            if count != 0 && !state.local_blobs.contains(&blob_id) {
                return Err("UploadPinnedBlobPresentLocally");
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::{PureStateMachine, bfs_verify};

    #[test]
    fn host_disk_watermark_and_destroy_pause_reclaim_guards() {
        const GIB: u64 = 1024 * 1024 * 1024;
        const MIB: u64 = 1024 * 1024;

        // 120 GiB GCP soak host dipping to 7,848 MiB free -> 10 GiB automatic floor triggers eviction.
        let reclaim = compute_host_disk_watermark_reclaim_bytes(
            120 * GIB,
            7_848 * MIB,
            0,
            DEFAULT_HOST_DISK_MIN_FREE_PCT,
            DEFAULT_HOST_DISK_MIN_FREE_CAP_BYTES,
        );
        assert_eq!(reclaim, 10 * GIB - 7_848 * MIB);

        // Large 831 GiB host with 17 GiB free -> capped at 10 GiB -> 0 bytes evicted.
        assert_eq!(
            compute_host_disk_watermark_reclaim_bytes(
                831 * GIB,
                17 * GIB,
                0,
                DEFAULT_HOST_DISK_MIN_FREE_PCT,
                DEFAULT_HOST_DISK_MIN_FREE_CAP_BYTES,
            ),
            0
        );

        // Small 20 GiB VM with 1 GiB free -> 10% = 2 GiB floor -> 1 GiB evicted.
        assert_eq!(
            compute_host_disk_watermark_reclaim_bytes(
                20 * GIB,
                GIB,
                0,
                DEFAULT_HOST_DISK_MIN_FREE_PCT,
                DEFAULT_HOST_DISK_MIN_FREE_CAP_BYTES,
            ),
            GIB
        );

        // Explicit min_free_bytes override takes precedence over percentage and cap.
        assert_eq!(
            compute_host_disk_watermark_reclaim_bytes(
                100 * GIB,
                12 * GIB,
                20 * GIB,
                DEFAULT_HOST_DISK_MIN_FREE_PCT,
                DEFAULT_HOST_DISK_MIN_FREE_CAP_BYTES,
            ),
            8 * GIB
        );

        // Explicit override above total_bytes clamps to total_bytes.
        assert_eq!(
            compute_host_disk_watermark_reclaim_bytes(
                100 * GIB,
                10 * GIB,
                200 * GIB,
                DEFAULT_HOST_DISK_MIN_FREE_PCT,
                DEFAULT_HOST_DISK_MIN_FREE_CAP_BYTES,
            ),
            90 * GIB
        );

        // Automatic percentage above 95% clamps to 95%.
        assert_eq!(
            compute_host_disk_watermark_reclaim_bytes(100 * GIB, 10 * GIB, 0, 99, u64::MAX),
            85 * GIB
        );

        // Zero total or disabled watermark (0% + 0 explicit) never evicts.
        assert_eq!(
            compute_host_disk_watermark_reclaim_bytes(0, 0, 10 * GIB, 10, 10 * GIB),
            0
        );
        assert_eq!(
            compute_host_disk_watermark_reclaim_bytes(100 * GIB, 5 * GIB, 0, 0, 10 * GIB),
            0
        );

        // Ephemeral pause checkpoint naming & destroy-time reclaim safety guard.
        for id in [
            "pause-op-1",
            "autopause-t1-sb1-r3",
            "defrag-pause-sb1-g1-r2",
            "rebalance-pause-sb1-g1-r2",
            "peer-drain-sb1",
        ] {
            assert!(
                is_ephemeral_pause_checkpoint_id(id),
                "expected ephemeral: {id}"
            );
        }
        for id in ["cp-golden", "snap-release-1", "backup-daily", "v1"] {
            assert!(
                !is_ephemeral_pause_checkpoint_id(id),
                "expected standalone snapshot: {id}"
            );
        }

        assert!(should_reclaim_pause_checkpoint_on_destroy(
            true, true, false
        ));
        assert!(!should_reclaim_pause_checkpoint_on_destroy(
            false, true, false
        ));
        assert!(!should_reclaim_pause_checkpoint_on_destroy(
            true, false, false
        ));
        assert!(!should_reclaim_pause_checkpoint_on_destroy(
            true, true, true
        ));
    }

    #[test]
    fn checkpoint_guards_cover_delete_resolve_pins_and_cas_eviction_boundaries() {
        assert_eq!(
            evaluate_checkpoint_durability_transition(
                CheckpointLifecycleStatus::Deleting,
                false,
                CheckpointDurabilityKind::Durable,
            ),
            Err(CheckpointFsmError::DeletingBlocksDurabilityUpdate)
        );
        assert_eq!(
            evaluate_checkpoint_durability_transition(
                CheckpointLifecycleStatus::Active,
                true,
                CheckpointDurabilityKind::Failed,
            ),
            Ok(DurabilityTransition::IgnoreMonotonicRegression)
        );
        assert_eq!(
            evaluate_checkpoint_durability_transition(
                CheckpointLifecycleStatus::Active,
                true,
                CheckpointDurabilityKind::Durable,
            ),
            Ok(DurabilityTransition::Apply)
        );
        assert_eq!(
            evaluate_checkpoint_durability_transition(
                CheckpointLifecycleStatus::Active,
                false,
                CheckpointDurabilityKind::LocalOnly,
            ),
            Ok(DurabilityTransition::Apply)
        );

        assert_eq!(
            evaluate_checkpoint_delete_event(CheckpointLifecycleStatus::Active, true),
            Err(CheckpointFsmError::CannotFinalizeNonDeletingCheckpoint)
        );
        assert_eq!(
            evaluate_checkpoint_delete_event(CheckpointLifecycleStatus::Active, false),
            Err(CheckpointFsmError::CannotFinalizeNonDeletingCheckpoint)
        );
        assert_eq!(
            evaluate_checkpoint_delete_event(CheckpointLifecycleStatus::Deleting, true),
            Ok(CheckpointDeleteOutcome::FinalizeDeleted)
        );
        assert_eq!(
            evaluate_checkpoint_delete_event(CheckpointLifecycleStatus::Deleting, false),
            Ok(CheckpointDeleteOutcome::KeepDeletingWithError)
        );

        assert_eq!(
            evaluate_checkpoint_resolvable(CheckpointLifecycleStatus::Active),
            Ok(())
        );
        assert_eq!(
            evaluate_checkpoint_resolvable(CheckpointLifecycleStatus::Deleting),
            Err(CheckpointFsmError::DeletingBlocksResolve)
        );

        assert_eq!(
            evaluate_checkpoint_delete_pins(false, false, false, false),
            Ok(())
        );
        assert_eq!(
            evaluate_checkpoint_delete_pins(true, true, true, true),
            Err(CheckpointPinKind::Template)
        );
        assert_eq!(
            evaluate_checkpoint_delete_pins(false, true, true, true),
            Err(CheckpointPinKind::ActiveSandbox)
        );
        assert_eq!(
            evaluate_checkpoint_delete_pins(false, false, true, true),
            Err(CheckpointPinKind::ActiveSandboxTemplate)
        );
        assert_eq!(
            evaluate_checkpoint_delete_pins(false, false, false, true),
            Err(CheckpointPinKind::InFlightRestore)
        );

        assert!(can_evict_local_blob(true, false, false));
        assert!(!can_evict_local_blob(false, false, false));
        assert!(!can_evict_local_blob(true, true, false));
        assert!(!can_evict_local_blob(true, false, true));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn checkpoint_fsm_transitions_and_anti_vacuity_invariants() {
        let mut st = CheckpointGcState {
            has_remote: true,
            ..CheckpointGcState::default()
        };
        st.local_blobs.extend([1, 2]);
        st.remote_blobs.insert(1);
        st.checkpoints.insert(
            1,
            PureCheckpointEntry {
                status: CheckpointLifecycleStatus::Active,
                durability: CheckpointDurabilityKind::Durable,
                confirmed_durable: true,
                blob_id: 1,
            },
        );
        st.checkpoints.insert(
            2,
            PureCheckpointEntry {
                status: CheckpointLifecycleStatus::Active,
                durability: CheckpointDurabilityKind::LocalOnly,
                confirmed_durable: false,
                blob_id: 2,
            },
        );
        // Blob 1 is NOT referenced local-only (cp 1 is Durable, cp 2 uses blob 2); blob 2 IS.
        assert!(!CheckpointFsm::is_referenced_local_only(&st, 1));
        assert!(CheckpointFsm::is_referenced_local_only(&st, 2));

        // EvictLocalBlob: absent blob -> NotFound.
        assert_eq!(
            CheckpointFsm::step(&st, &CheckpointEvent::EvictLocalBlob { blob_id: 99 }),
            Err(CheckpointFsmError::NotFound)
        );
        // EvictLocalBlob: blob 2 is LocalOnly & not remote -> blocked.
        assert_eq!(
            CheckpointFsm::step(&st, &CheckpointEvent::EvictLocalBlob { blob_id: 2 }),
            Err(CheckpointFsmError::CannotEvictUnbackedOrPinnedBlob)
        );
        // EvictLocalBlob: blob 1 without remote copy -> blocked.
        let mut no_remote_copy = st.clone();
        no_remote_copy.remote_blobs.remove(&1);
        assert_eq!(
            CheckpointFsm::step(
                &no_remote_copy,
                &CheckpointEvent::EvictLocalBlob { blob_id: 1 },
            ),
            Err(CheckpointFsmError::CannotEvictUnbackedOrPinnedBlob)
        );
        // EvictLocalBlob: blob 1 with upload pin -> blocked.
        let mut pinned_blob = st.clone();
        pinned_blob.upload_pins.insert(1, 1);
        assert_eq!(
            CheckpointFsm::step(
                &pinned_blob,
                &CheckpointEvent::EvictLocalBlob { blob_id: 1 },
            ),
            Err(CheckpointFsmError::CannotEvictUnbackedOrPinnedBlob)
        );
        // EvictLocalBlob: durable + remote + unpinned blob 1 succeeds!
        let evicted = CheckpointFsm::step(&st, &CheckpointEvent::EvictLocalBlob { blob_id: 1 })
            .expect("evict durable backed blob 1");
        assert!(!evicted.state.local_blobs.contains(&1));
        assert_eq!(
            evicted.effects,
            vec![CheckpointEffect::RemoveLocalBlob { blob_id: 1 }]
        );

        // DurabilityUpdate: Durable rejected when !has_remote or !remote_blobs.contains;
        // LocalOnly/Uploading rejected when !local_blobs.contains; Failed allowed without local blob.
        let mut du = CheckpointGcState {
            has_remote: false,
            ..CheckpointGcState::default()
        };
        du.remote_blobs.insert(5);
        du.checkpoints.insert(
            5,
            PureCheckpointEntry {
                status: CheckpointLifecycleStatus::Active,
                durability: CheckpointDurabilityKind::Failed,
                confirmed_durable: false,
                blob_id: 5,
            },
        );
        assert_eq!(
            CheckpointFsm::step(
                &du,
                &CheckpointEvent::DurabilityUpdate {
                    cp_id: 5,
                    incoming: CheckpointDurabilityKind::Durable,
                },
            ),
            Err(CheckpointFsmError::CannotEvictUnbackedOrPinnedBlob)
        );
        let mut du_no_blob = du.clone();
        du_no_blob.has_remote = true;
        du_no_blob.remote_blobs.clear();
        assert_eq!(
            CheckpointFsm::step(
                &du_no_blob,
                &CheckpointEvent::DurabilityUpdate {
                    cp_id: 5,
                    incoming: CheckpointDurabilityKind::Durable,
                },
            ),
            Err(CheckpointFsmError::CannotEvictUnbackedOrPinnedBlob)
        );
        assert_eq!(
            CheckpointFsm::step(
                &du_no_blob,
                &CheckpointEvent::DurabilityUpdate {
                    cp_id: 5,
                    incoming: CheckpointDurabilityKind::LocalOnly,
                },
            ),
            Err(CheckpointFsmError::CannotEvictUnbackedOrPinnedBlob)
        );
        let du_failed_ok = CheckpointFsm::step(
            &du_no_blob,
            &CheckpointEvent::DurabilityUpdate {
                cp_id: 5,
                incoming: CheckpointDurabilityKind::Failed,
            },
        )
        .expect("Failed update does not require local blob");
        assert_eq!(
            du_failed_ok.state.checkpoints[&5].durability,
            CheckpointDurabilityKind::Failed
        );
        let mut du_backed = du.clone();
        du_backed.has_remote = true;
        du_backed.local_blobs.insert(5);
        let du_local_ok = CheckpointFsm::step(
            &du_backed,
            &CheckpointEvent::DurabilityUpdate {
                cp_id: 5,
                incoming: CheckpointDurabilityKind::Uploading,
            },
        )
        .unwrap();
        assert_eq!(
            du_local_ok.state.checkpoints[&5].durability,
            CheckpointDurabilityKind::Uploading
        );
        let du_durable_ok = CheckpointFsm::step(
            &du_local_ok.state,
            &CheckpointEvent::DurabilityUpdate {
                cp_id: 5,
                incoming: CheckpointDurabilityKind::Durable,
            },
        )
        .unwrap();
        assert!(du_durable_ok.state.checkpoints[&5].confirmed_durable);

        // CompleteDelete remote blob retention:
        // 1) Shared by another checkpoint -> remote blob kept.
        // 2) Pinned by upload_pins -> remote blob kept.
        // 3) Neither shared nor pinned -> remote blob removed.
        let mut del_shared = st.clone();
        del_shared.checkpoints.get_mut(&1).unwrap().status = CheckpointLifecycleStatus::Deleting;
        del_shared.checkpoints.insert(
            3,
            PureCheckpointEntry {
                status: CheckpointLifecycleStatus::Active,
                durability: CheckpointDurabilityKind::Durable,
                confirmed_durable: true,
                blob_id: 1,
            },
        );
        let after_shared = CheckpointFsm::step(
            &del_shared,
            &CheckpointEvent::CompleteDelete {
                cp_id: 1,
                deleted: true,
            },
        )
        .unwrap();
        assert!(after_shared.state.remote_blobs.contains(&1));

        let mut del_pinned = st.clone();
        del_pinned.checkpoints.get_mut(&1).unwrap().status = CheckpointLifecycleStatus::Deleting;
        del_pinned.upload_pins.insert(1, 1);
        let after_pinned = CheckpointFsm::step(
            &del_pinned,
            &CheckpointEvent::CompleteDelete {
                cp_id: 1,
                deleted: true,
            },
        )
        .unwrap();
        assert!(after_pinned.state.remote_blobs.contains(&1));

        let mut del_last = st.clone();
        del_last.checkpoints.get_mut(&1).unwrap().status = CheckpointLifecycleStatus::Deleting;
        let after_last = CheckpointFsm::step(
            &del_last,
            &CheckpointEvent::CompleteDelete {
                cp_id: 1,
                deleted: true,
            },
        )
        .unwrap();
        assert!(!after_last.state.remote_blobs.contains(&1));

        // FinishUpload: rejects non-Uploading, decrements pin 2->1->removed, checks has_remote/status/confirmed_durable.
        assert_eq!(
            CheckpointFsm::step(
                &st,
                &CheckpointEvent::FinishUpload {
                    cp_id: 1,
                    succeeded: true,
                },
            ),
            Err(CheckpointFsmError::NotFound)
        );
        let mut up = CheckpointGcState {
            has_remote: true,
            ..CheckpointGcState::default()
        };
        up.local_blobs.insert(1);
        up.upload_pins.insert(1, 2);
        up.checkpoints.insert(
            1,
            PureCheckpointEntry {
                status: CheckpointLifecycleStatus::Active,
                durability: CheckpointDurabilityKind::Uploading,
                confirmed_durable: false,
                blob_id: 1,
            },
        );
        let up_ok = CheckpointFsm::step(
            &up,
            &CheckpointEvent::FinishUpload {
                cp_id: 1,
                succeeded: true,
            },
        )
        .unwrap()
        .state;
        assert_eq!(up_ok.upload_pins.get(&1).copied(), Some(1));
        assert_eq!(
            up_ok.checkpoints[&1].durability,
            CheckpointDurabilityKind::Durable
        );

        // FinishUpload when !has_remote marks Active unconfirmed checkpoint Failed instead of Durable.
        let mut up_no_remote = up.clone();
        up_no_remote.has_remote = false;
        up_no_remote.upload_pins.insert(1, 1);
        let up_fail_remote = CheckpointFsm::step(
            &up_no_remote,
            &CheckpointEvent::FinishUpload {
                cp_id: 1,
                succeeded: true,
            },
        )
        .unwrap()
        .state;
        assert!(!up_fail_remote.upload_pins.contains_key(&1));
        assert_eq!(
            up_fail_remote.checkpoints[&1].durability,
            CheckpointDurabilityKind::Failed
        );

        // FinishUpload on Deleting checkpoint must NOT overwrite durability on either success or failure.
        let mut up_deleting = up.clone();
        up_deleting.checkpoints.get_mut(&1).unwrap().status = CheckpointLifecycleStatus::Deleting;
        let up_del_ok = CheckpointFsm::step(
            &up_deleting,
            &CheckpointEvent::FinishUpload {
                cp_id: 1,
                succeeded: true,
            },
        )
        .unwrap()
        .state;
        assert_eq!(
            up_del_ok.checkpoints[&1].durability,
            CheckpointDurabilityKind::Uploading
        );
        let up_del_fail = CheckpointFsm::step(
            &up_deleting,
            &CheckpointEvent::FinishUpload {
                cp_id: 1,
                succeeded: false,
            },
        )
        .unwrap()
        .state;
        assert_eq!(
            up_del_fail.checkpoints[&1].durability,
            CheckpointDurabilityKind::Uploading
        );

        // FinishUpload failure on already confirmed_durable entry must NOT regress durability.
        let mut up_confirmed = up;
        up_confirmed
            .checkpoints
            .get_mut(&1)
            .unwrap()
            .confirmed_durable = true;
        let up_conf_fail = CheckpointFsm::step(
            &up_confirmed,
            &CheckpointEvent::FinishUpload {
                cp_id: 1,
                succeeded: false,
            },
        )
        .unwrap()
        .state;
        assert_eq!(
            up_conf_fail.checkpoints[&1].durability,
            CheckpointDurabilityKind::Uploading
        );

        // Anti-vacuity checks on CheckpointFsm::check_invariants.
        assert!(CheckpointFsm::check_invariants(&st).is_ok());

        let mut bad_pin_missing = st.clone();
        bad_pin_missing.golden_pins.insert(10, 99);
        assert!(CheckpointFsm::check_invariants(&bad_pin_missing).is_err());

        let mut bad_pin_deleting = st.clone();
        bad_pin_deleting.golden_pins.insert(10, 1);
        bad_pin_deleting.checkpoints.get_mut(&1).unwrap().status =
            CheckpointLifecycleStatus::Deleting;
        assert!(CheckpointFsm::check_invariants(&bad_pin_deleting).is_err());

        let mut bad_monotonic = st.clone();
        bad_monotonic.checkpoints.get_mut(&1).unwrap().durability =
            CheckpointDurabilityKind::Failed;
        assert!(CheckpointFsm::check_invariants(&bad_monotonic).is_err());

        let mut bad_durable_unbacked = st.clone();
        bad_durable_unbacked.remote_blobs.remove(&1);
        assert!(CheckpointFsm::check_invariants(&bad_durable_unbacked).is_err());

        let mut bad_local_unbacked = st.clone();
        bad_local_unbacked.local_blobs.remove(&2);
        assert!(CheckpointFsm::check_invariants(&bad_local_unbacked).is_err());

        // Deleting unbacked checkpoint is valid (only Active checkpoints must be backed).
        let mut ok_deleting_unbacked = st.clone();
        ok_deleting_unbacked.checkpoints.get_mut(&1).unwrap().status =
            CheckpointLifecycleStatus::Deleting;
        ok_deleting_unbacked.remote_blobs.remove(&1);
        assert!(CheckpointFsm::check_invariants(&ok_deleting_unbacked).is_ok());

        let mut bad_upload_pin = st.clone();
        bad_upload_pin.upload_pins.insert(9, 1);
        assert!(CheckpointFsm::check_invariants(&bad_upload_pin).is_err());

        let mut ok_zero_upload_pin = st;
        ok_zero_upload_pin.upload_pins.insert(9, 0);
        assert!(CheckpointFsm::check_invariants(&ok_zero_upload_pin).is_ok());
    }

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

    #[test]
    fn ephemeral_fork_and_pause_checkpoint_reclaim_guards_issue_312() {
        assert!(is_ephemeral_fork_checkpoint_id("fork-1234"));
        assert!(!is_ephemeral_fork_checkpoint_id("pause-1234"));
        assert!(!is_ephemeral_fork_checkpoint_id("user-cp-1"));

        assert!(is_ephemeral_checkpoint_origin(Some("pause")));
        assert!(is_ephemeral_checkpoint_origin(Some("fork")));
        assert!(!is_ephemeral_checkpoint_origin(Some("user")));
        assert!(!is_ephemeral_checkpoint_origin(None));

        assert!(is_ephemeral_checkpoint("pause-1", None));
        assert!(is_ephemeral_checkpoint("fork-1", None));
        assert!(is_ephemeral_checkpoint("custom-id", Some("fork")));
        assert!(is_ephemeral_checkpoint("custom-id", Some("pause")));
        assert!(!is_ephemeral_checkpoint("user-cp-1", None));
        assert!(!is_ephemeral_checkpoint("user-cp-1", Some("manual")));

        // Exhaustive 16-state truth table for should_reclaim_ephemeral_checkpoint_on_destroy
        for sandbox_destroyed in [false, true] {
            for fork_child_active in [false, true] {
                for is_ephemeral in [false, true] {
                    for pinned_externally in [false, true] {
                        let expected = sandbox_destroyed
                            && !fork_child_active
                            && is_ephemeral
                            && !pinned_externally;
                        assert_eq!(
                            should_reclaim_ephemeral_checkpoint_on_destroy(
                                sandbox_destroyed,
                                fork_child_active,
                                is_ephemeral,
                                pinned_externally,
                            ),
                            expected,
                            "mismatch for ({sandbox_destroyed}, {fork_child_active}, {is_ephemeral}, {pinned_externally})"
                        );
                    }
                }
            }
        }
        assert!(should_reclaim_pause_checkpoint_on_destroy(
            true, true, false
        ));
        assert!(!should_reclaim_pause_checkpoint_on_destroy(
            false, true, false
        ));
        assert!(!should_reclaim_pause_checkpoint_on_destroy(
            true, false, false
        ));
        assert!(!should_reclaim_pause_checkpoint_on_destroy(
            true, true, true
        ));
    }
}
