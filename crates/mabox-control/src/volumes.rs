//! Unified pluggable `/v1/volumes` control-plane domain model and pure
//! transition helpers (Issue #191, `INV-S23`, `INV-L10`).
//!
//! All four [`crate::ControlRepository`] backends (`ControlPlane`/Memory/File,
//! `LsmStore`, `SqliteStore`, and `NormalizedPostgresStore`) share these exact
//! helpers and delegate RWO/RWX exclusivity, tenant non-interference, monotonic
//! epoch fencing, and delete safety to [`mabox_core::fsm::volume`].

use std::collections::BTreeMap;

pub use mabox_core::fsm::shared_posix::{
    SharedPosixDurability, SharedPosixError, SharedPosixFailoverInput, SharedPosixPhase,
    SharedPosixPlacementInput, evaluate_shared_posix_failover, evaluate_shared_posix_placement,
    validate_shared_posix_mount_epoch, validate_shared_posix_subpath,
};
pub use mabox_core::fsm::volume::{
    VolumeAccessMode, VolumeDriverKind, VolumeFsmError, VolumePhase, evaluate_volume_attach,
    evaluate_volume_delete, evaluate_volume_detach, validate_driver_access_mode,
    validate_volume_epoch_fresh,
};
use serde::{Deserialize, Serialize};

use crate::ControlError;

/// Default persistent volume size (`4 GiB`) when omitted on creation.
pub const DEFAULT_VOLUME_SIZE_MIB: u64 = 4096;
/// Minimum allowed persistent volume size (`64 MiB`, fits ext4 journal + metadata).
pub const MIN_VOLUME_SIZE_MIB: u64 = 64;
/// Maximum allowed persistent volume size (`1 TiB`).
pub const MAX_VOLUME_SIZE_MIB: u64 = 1_048_576;

/// Host-side cleanup instruction dispatched to the owning worker node when a
/// persistent `BlockUblk` or co-located `SharedPosix` volume is deleted via
/// `DELETE /v1/volumes/{id}`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeVolumeDeleteDispatch {
    pub tenant: String,
    pub volume_id: String,
}

/// Host-side live `#88` `CoW` fork instruction dispatched to the owning worker
/// node when `POST /v1/volumes/{id}/fork` branches an active co-located
/// `SharedPosix` workspace (#144).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeVolumeForkDispatch {
    pub tenant: String,
    pub source_volume_id: String,
    pub target_volume_id: String,
    pub size_mib: u64,
}

/// Pluggable configuration seam for single-host co-located multi-writer POSIX
/// workspaces (`#144`, `endpoint == None`, backed by host-mounted `mabox-ublk`
/// `CoW` `ext4`) and the optional external PD-disaggregated POSIX FS product
/// (`VolumeDriverKind::SharedPosix`, ADR-022 + ADR-023 + #144/#147).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SharedPosixVolumeConfig {
    /// Optional external POSIX FS endpoint (e.g. UDS / TCP / virtiofs daemon).
    /// When `None`, the volume runs as a single-host co-located `mabox-ublk`
    /// multi-writer POSIX workspace pinned to `(owner_node, epoch)` (#144).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Optional external filesystem identifier in the standalone POSIX FS product.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_id: Option<String>,
    /// Optional relative subpath inside the shared POSIX filesystem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    /// Durability & failover mode (`LocalNvme` zero-config default vs
    /// `QuorumWal` `#121` `RPO = 0` cross-host failover).
    #[serde(default)]
    pub durability: SharedPosixDurability,
}

/// Configuration embedded in [`crate::MountSpec`] for `MountKind::Volume`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VolumeMountConfig {
    /// First-class `/v1/volumes` identifier owned by the same tenant.
    pub volume_id: String,
    /// Storage driver hydrated authoritatively by the control plane.
    #[serde(default)]
    pub driver: VolumeDriverKind,
    /// Logical volume capacity in MiB hydrated by the control plane.
    #[serde(default)]
    pub size_mib: u64,
    /// Authoritative fencing epoch granted to this sandbox attachment.
    #[serde(default)]
    pub epoch: u64,
    /// Last durable `mabox-wal` LSN known to the control plane at attach time.
    #[serde(default)]
    pub durable_lsn: u64,
    /// Optional `SharedPosix` driver config hydrated from the `VolumeRecord`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_posix: Option<SharedPosixVolumeConfig>,
    /// Optional source volume identifier hydrated from `labels["mabox.forked_from"]`
    /// so a worker node can lazily materialize a live `#88` `CoW` branch even if
    /// mounted before the async fork dispatch arrives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forked_from: Option<String>,
}

/// Active attachment of a volume to a sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VolumeAttachment {
    pub sandbox_id: String,
    pub mount_path: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub epoch: u64,
    pub attached_unix_ms: u64,
}

/// Durable control-plane record for a tenant-scoped persistent volume.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VolumeRecord {
    pub tenant: String,
    pub volume_id: String,
    #[serde(default)]
    pub driver: VolumeDriverKind,
    #[serde(default)]
    pub access_mode: VolumeAccessMode,
    pub size_mib: u64,
    #[serde(default)]
    pub status: VolumePhase,
    #[serde(default)]
    pub epoch: u64,
    #[serde(default)]
    pub durable_lsn: u64,
    /// Last host that materialized the local block backing file (used as soft
    /// placement affinity when `mabox-wal` cluster failover is not configured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_node: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<VolumeAttachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_posix: Option<SharedPosixVolumeConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    pub created_unix_ms: u64,
    pub updated_unix_ms: u64,
}

/// Request payload for `POST /v1/volumes`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateVolumeRequest {
    pub tenant: String,
    pub volume_id: String,
    #[serde(default)]
    pub driver: VolumeDriverKind,
    #[serde(default)]
    pub access_mode: Option<VolumeAccessMode>,
    #[serde(default)]
    pub size_mib: Option<u64>,
    #[serde(default)]
    pub shared_posix: Option<SharedPosixVolumeConfig>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub now_unix_ms: u64,
}

/// Request payload for attaching a volume to a sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AttachVolumeRequest {
    pub tenant: String,
    pub volume_id: String,
    pub sandbox_id: String,
    pub mount_path: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub node_id: Option<String>,
    pub now_unix_ms: u64,
}

/// Request payload for detaching a volume from a sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DetachVolumeRequest {
    pub tenant: String,
    pub volume_id: String,
    pub sandbox_id: String,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub durable_lsn: Option<u64>,
    pub now_unix_ms: u64,
}

/// Request payload for explicitly fencing & rebinding a co-located `SharedPosix`
/// workspace to a healthy target host (`POST /v1/volumes/{id}/fence`, #144).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FenceVolumeRequest {
    pub tenant: String,
    pub volume_id: String,
    pub target_node_id: String,
    #[serde(default)]
    pub target_role: crate::NodeRole,
    #[serde(default)]
    pub lease_expired: bool,
    #[serde(default)]
    pub force_fence: bool,
    pub now_unix_ms: u64,
}

/// Request payload for creating a live `#88` `CoW` branch from an existing
/// co-located `SharedPosix` workspace (`POST /v1/volumes/{id}/fork`, #144).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForkVolumeRequest {
    pub tenant: String,
    pub source_volume_id: String,
    pub target_volume_id: String,
    pub now_unix_ms: u64,
}

/// Returns `true` when `record` is a single-host co-located `SharedPosix`
/// workspace backed by host-mounted `mabox-ublk` (`endpoint == None`, #144).
#[must_use]
pub fn is_colocated_shared_posix(record: &VolumeRecord) -> bool {
    record.driver == VolumeDriverKind::SharedPosix
        && record
            .shared_posix
            .as_ref()
            .and_then(|c| c.endpoint.as_deref())
            .is_none_or(|e| e.trim().is_empty())
}

/// Returns `true` when a [`VolumeMountConfig`] represents a single-host
/// co-located `SharedPosix` workspace (`#144`).
#[must_use]
pub fn is_colocated_shared_posix_mount(cfg: &VolumeMountConfig) -> bool {
    cfg.driver == VolumeDriverKind::SharedPosix
        && cfg
            .shared_posix
            .as_ref()
            .and_then(|c| c.endpoint.as_deref())
            .is_none_or(|e| e.trim().is_empty())
}

/// Maps a pure [`SharedPosixError`] into the appropriate [`ControlError`].
#[allow(clippy::needless_pass_by_value)]
#[must_use]
pub fn map_shared_posix_error(err: SharedPosixError) -> ControlError {
    match err {
        SharedPosixError::CrossTenantAccess => ControlError::InvalidIdentity(err.to_string()),
        SharedPosixError::InvalidSubpath(_) | SharedPosixError::InvalidTargetNode => {
            ControlError::InvalidSpec(err.to_string())
        }
        SharedPosixError::CacheOnlyNodeRejected
        | SharedPosixError::ConflictingAntiAffinity
        | SharedPosixError::WrongCoLocationNode { .. }
        | SharedPosixError::OwnerNodeCapacityExhausted { .. }
        | SharedPosixError::PriorOwnerLeaseStillLive { .. }
        | SharedPosixError::SameOwnerNode
        | SharedPosixError::InvalidPhase { .. }
        | SharedPosixError::ReconcilePending
        | SharedPosixError::WorkspaceInUse { .. }
        | SharedPosixError::NotAttached
        | SharedPosixError::NoSnapshotPin
        | SharedPosixError::StaleZombieEpoch { .. } => {
            ControlError::VolumeConflict(err.to_string())
        }
    }
}

/// Maps a pure [`VolumeFsmError`] into the appropriate [`ControlError`].
#[must_use]
pub fn map_volume_fsm_error(err: VolumeFsmError) -> ControlError {
    match err {
        VolumeFsmError::CrossTenantAccess => ControlError::InvalidIdentity(err.to_string()),
        VolumeFsmError::InvalidAccessMode => ControlError::InvalidSpec(err.to_string()),
        VolumeFsmError::VolumeConflict
        | VolumeFsmError::VolumeInUse
        | VolumeFsmError::VolumeDeleted
        | VolumeFsmError::NotAttached
        | VolumeFsmError::StaleEpoch { .. } => ControlError::VolumeConflict(err.to_string()),
    }
}

/// Validates a path-safe volume identifier (`1..=96` ASCII `[a-zA-Z0-9._-]`,
/// no leading `.` or `-`, no `..`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `id` is empty or unsafe.
pub fn validate_volume_id(id: &str) -> Result<(), ControlError> {
    if id.is_empty() || id.len() > 96 {
        return Err(ControlError::InvalidSpec(format!(
            "volume_id {id:?} must be 1..=96 characters"
        )));
    }
    let bytes = id.as_bytes();
    if matches!(bytes.first(), Some(b'.' | b'-')) || id.contains("..") {
        return Err(ControlError::InvalidSpec(format!(
            "volume_id {id:?} must not start with '.'/'-' or contain '..'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
    {
        return Err(ControlError::InvalidSpec(format!(
            "volume_id {id:?} must contain only ASCII [a-zA-Z0-9._-]"
        )));
    }
    Ok(())
}

/// Validates a volume capacity in MiB.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] if outside `[MIN_VOLUME_SIZE_MIB, MAX_VOLUME_SIZE_MIB]`.
pub fn validate_volume_size_mib(size_mib: u64) -> Result<(), ControlError> {
    if !(MIN_VOLUME_SIZE_MIB..=MAX_VOLUME_SIZE_MIB).contains(&size_mib) {
        return Err(ControlError::InvalidSpec(format!(
            "volume size_mib {size_mib} must be within {MIN_VOLUME_SIZE_MIB}..={MAX_VOLUME_SIZE_MIB}"
        )));
    }
    Ok(())
}

/// Validates and builds (or idempotently returns) a [`VolumeRecord`].
///
/// Returns `(record, created_new)`.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] on invalid fields or [`ControlError::Conflict`]
/// if an existing volume with the same `(tenant, volume_id)` has mismatched parameters.
pub fn apply_create_volume(
    existing: Option<&VolumeRecord>,
    request: &CreateVolumeRequest,
) -> Result<(VolumeRecord, bool), ControlError> {
    if request.tenant.trim().is_empty() {
        return Err(ControlError::InvalidSpec(
            "volume tenant must not be empty".to_owned(),
        ));
    }
    validate_volume_id(&request.volume_id)?;
    let access_mode = request
        .access_mode
        .unwrap_or_else(|| request.driver.default_access_mode());
    validate_driver_access_mode(request.driver, access_mode).map_err(map_volume_fsm_error)?;
    let size_mib = request.size_mib.unwrap_or(DEFAULT_VOLUME_SIZE_MIB);
    validate_volume_size_mib(size_mib)?;
    if let Some(subpath) = request
        .shared_posix
        .as_ref()
        .and_then(|cfg| cfg.subpath.as_deref())
    {
        validate_shared_posix_subpath(subpath).map_err(map_shared_posix_error)?;
    }

    if let Some(found) = existing {
        if found.tenant != request.tenant {
            return Err(ControlError::InvalidIdentity(
                "cross-tenant volume access denied".to_owned(),
            ));
        }
        if found.driver != request.driver
            || found.access_mode != access_mode
            || found.size_mib != size_mib
        {
            return Err(ControlError::VolumeConflict(format!(
                "volume {}/{} already exists with different driver/access_mode/size_mib",
                request.tenant, request.volume_id
            )));
        }
        return Ok((found.clone(), false));
    }

    let record = VolumeRecord {
        tenant: request.tenant.clone(),
        volume_id: request.volume_id.clone(),
        driver: request.driver,
        access_mode,
        size_mib,
        status: VolumePhase::Available,
        epoch: 0,
        durable_lsn: 0,
        owner_node: None,
        attachments: Vec::new(),
        shared_posix: request.shared_posix.clone(),
        labels: request.labels.clone(),
        created_unix_ms: request.now_unix_ms,
        updated_unix_ms: request.now_unix_ms,
    };
    Ok((record, true))
}

/// Applies a tenant-scoped sandbox attachment transition onto `record`.
///
/// Returns `Ok(true)` if a new attachment was added (epoch bumped) or
/// `Ok(false)` on idempotent replay for the same `sandbox_id`.
///
/// # Errors
///
/// Returns [`ControlError`] on cross-tenant access, invalid mount path, or RWO conflict.
pub fn apply_attach_volume(
    record: &mut VolumeRecord,
    request: &AttachVolumeRequest,
) -> Result<bool, ControlError> {
    if request.sandbox_id.trim().is_empty() {
        return Err(ControlError::InvalidSpec(
            "sandbox_id must not be empty".to_owned(),
        ));
    }
    if !request.mount_path.starts_with('/') || request.mount_path == "/" {
        return Err(ControlError::InvalidSpec(format!(
            "volume mount_path {:?} must be an absolute non-root path",
            request.mount_path
        )));
    }
    let colocated_shared_posix = is_colocated_shared_posix(record);
    if colocated_shared_posix
        && let Some(req_node) = request.node_id.as_deref()
        && let Some(owner) = record.owner_node.as_deref()
        && owner != req_node
    {
        return Err(ControlError::VolumeConflict(format!(
            "co-located shared posix volume {}/{} is pinned to owner_node {:?} and cannot attach on {:?} (dual-host split-brain forbidden)",
            record.tenant, record.volume_id, owner, req_node
        )));
    }
    let existing_sandboxes: Vec<&str> = record
        .attachments
        .iter()
        .map(|a| a.sandbox_id.as_str())
        .collect();
    let (new_epoch, added) = evaluate_volume_attach(
        record.status,
        record.driver,
        record.access_mode,
        &record.tenant,
        &request.tenant,
        &existing_sandboxes,
        &request.sandbox_id,
        record.epoch,
    )
    .map_err(map_volume_fsm_error)?;

    if !added {
        if let Some(att) = record
            .attachments
            .iter_mut()
            .find(|a| a.sandbox_id == request.sandbox_id)
            && request.node_id.is_some()
        {
            att.node_id.clone_from(&request.node_id);
            if record.driver == VolumeDriverKind::BlockUblk || colocated_shared_posix {
                record.owner_node.clone_from(&request.node_id);
            }
            record.updated_unix_ms = request.now_unix_ms;
        }
        return Ok(false);
    }

    record.epoch = new_epoch;
    record.status = VolumePhase::Attached;
    if let Some(node) = &request.node_id
        && (record.driver == VolumeDriverKind::BlockUblk || colocated_shared_posix)
    {
        record.owner_node = Some(node.clone());
    }
    record.attachments.push(VolumeAttachment {
        sandbox_id: request.sandbox_id.clone(),
        mount_path: request.mount_path.clone(),
        read_only: request.read_only,
        node_id: request.node_id.clone(),
        epoch: new_epoch,
        attached_unix_ms: request.now_unix_ms,
    });
    record.updated_unix_ms = request.now_unix_ms;
    Ok(true)
}

/// Applies an explicit detach transition onto `record`.
///
/// # Errors
///
/// Returns [`ControlError`] on cross-tenant access or when the sandbox is not attached.
pub fn apply_detach_volume(
    record: &mut VolumeRecord,
    request: &DetachVolumeRequest,
) -> Result<(), ControlError> {
    let existing_sandboxes: Vec<&str> = record
        .attachments
        .iter()
        .map(|a| a.sandbox_id.as_str())
        .collect();
    let (new_epoch, next_phase) = evaluate_volume_detach(
        record.status,
        &record.tenant,
        &request.tenant,
        &existing_sandboxes,
        &request.sandbox_id,
        record.epoch,
    )
    .map_err(map_volume_fsm_error)?;

    record.epoch = new_epoch;
    record.status = next_phase;
    record
        .attachments
        .retain(|a| a.sandbox_id != request.sandbox_id);
    if let Some(lsn) = request.durable_lsn {
        record.durable_lsn = record.durable_lsn.max(lsn);
    }
    if let Some(node) = &request.node_id
        && (record.driver == VolumeDriverKind::BlockUblk || is_colocated_shared_posix(record))
    {
        record.owner_node = Some(node.clone());
    }
    record.updated_unix_ms = request.now_unix_ms;
    Ok(())
}

/// Detaches `sandbox_id` from `record` during terminal sandbox cleanup
/// (`Stopped` / `Failed` / `Destroyed`), bumping `epoch` monotonically (`INV-L10`).
///
/// Returns `true` if `record` was mutated.
pub fn apply_detach_sandbox_from_volume(
    record: &mut VolumeRecord,
    sandbox_id: &str,
    node_id: Option<&str>,
    now_unix_ms: u64,
) -> bool {
    let before_len = record.attachments.len();
    record.attachments.retain(|a| a.sandbox_id != sandbox_id);
    if record.attachments.len() == before_len {
        return false;
    }
    record.epoch = record.epoch.saturating_add(1);
    record.status = if record.attachments.is_empty() {
        VolumePhase::Available
    } else {
        VolumePhase::Attached
    };
    if let Some(node) = node_id
        && (record.driver == VolumeDriverKind::BlockUblk || is_colocated_shared_posix(record))
    {
        record.owner_node = Some(node.to_owned());
    }
    record.updated_unix_ms = now_unix_ms;
    true
}

/// Verifies fail-closed that `record` can be deleted by `caller_tenant`.
///
/// # Errors
///
/// Returns [`ControlError::CrossTenantAccess`] or [`ControlError::Conflict`] if in use.
pub fn ensure_volume_deletable(
    record: &VolumeRecord,
    caller_tenant: &str,
) -> Result<(), ControlError> {
    evaluate_volume_delete(
        record.status,
        &record.tenant,
        caller_tenant,
        record.attachments.len(),
    )
    .map_err(map_volume_fsm_error)
}

/// Fences the previous `owner_node` of a co-located `SharedPosix` workspace,
/// advances `epoch` monotonically, clears stale attachments from the fenced host,
/// and rebinds `owner_node` to `request.target_node_id` (`INV-S45`, `INV-L33`).
///
/// # Errors
///
/// Fails closed on cross-tenant access, non-`SharedPosix` volumes, `CacheOnly`
/// targets, or `LocalNvme` failover without `lease_expired && force_fence`.
pub fn apply_fence_volume(
    record: &mut VolumeRecord,
    request: &FenceVolumeRequest,
) -> Result<(), ControlError> {
    if record.tenant != request.tenant {
        return Err(ControlError::InvalidIdentity(
            "cross-tenant volume access denied".to_owned(),
        ));
    }
    if record.status == VolumePhase::Deleted {
        return Err(ControlError::VolumeConflict(
            "volume has already been deleted".to_owned(),
        ));
    }
    if !is_colocated_shared_posix(record) {
        return Err(ControlError::InvalidSpec(format!(
            "volume {}/{} is not a single-host co-located shared_posix workspace",
            record.tenant, record.volume_id
        )));
    }
    if request.target_node_id.trim().is_empty() {
        return Err(ControlError::InvalidSpec(
            "target_node_id must not be empty".to_owned(),
        ));
    }
    let durability = record
        .shared_posix
        .as_ref()
        .map_or(SharedPosixDurability::LocalNvme, |c| c.durability);
    let target_role = if request.target_role.is_cache_only() {
        mabox_core::fsm::postgres_ha::PlacementNodeRole::CacheOnly
    } else {
        mabox_core::fsm::postgres_ha::PlacementNodeRole::Compute
    };
    let next_epoch = evaluate_shared_posix_failover(SharedPosixFailoverInput {
        workspace_tenant: &record.tenant,
        caller_tenant: &request.tenant,
        current_owner: record.owner_node.as_deref(),
        target_node: &request.target_node_id,
        target_role,
        current_epoch: record.epoch,
        durability,
        prior_owner_lease_expired: request.lease_expired,
        force_fence: request.force_fence,
    })
    .map_err(map_shared_posix_error)?;

    record.epoch = next_epoch.max(1);
    record.owner_node = Some(request.target_node_id.clone());
    record.attachments.clear();
    record.status = VolumePhase::Available;
    record.updated_unix_ms = request.now_unix_ms;
    Ok(())
}

/// Creates a live `#88` `CoW` branch [`VolumeRecord`] from an existing
/// co-located `SharedPosix` workspace without interrupting active writers on
/// `source` (`INV-S45`).
///
/// # Errors
///
/// Fails closed on cross-tenant access, non-`SharedPosix` source, invalid
/// target id, or conflicting existing target volume.
pub fn apply_fork_volume(
    source: &VolumeRecord,
    existing_target: Option<&VolumeRecord>,
    request: &ForkVolumeRequest,
) -> Result<(VolumeRecord, bool), ControlError> {
    if source.tenant != request.tenant {
        return Err(ControlError::InvalidIdentity(
            "cross-tenant volume access denied".to_owned(),
        ));
    }
    if source.status == VolumePhase::Deleted {
        return Err(ControlError::VolumeConflict(
            "volume has already been deleted".to_owned(),
        ));
    }
    if !is_colocated_shared_posix(source) {
        return Err(ControlError::InvalidSpec(format!(
            "volume {}/{} is not a single-host co-located shared_posix workspace",
            source.tenant, source.volume_id
        )));
    }
    validate_volume_id(&request.target_volume_id)?;
    if request.target_volume_id == source.volume_id {
        return Err(ControlError::InvalidSpec(
            "target_volume_id must differ from source_volume_id".to_owned(),
        ));
    }
    if let Some(found) = existing_target {
        if found.tenant != request.tenant {
            return Err(ControlError::InvalidIdentity(
                "cross-tenant volume access denied".to_owned(),
            ));
        }
        if found.labels.get("mabox.forked_from").map(String::as_str)
            == Some(source.volume_id.as_str())
            && found.driver == source.driver
            && found.owner_node == source.owner_node
        {
            return Ok((found.clone(), false));
        }
        return Err(ControlError::VolumeConflict(format!(
            "target volume {}/{} already exists",
            request.tenant, request.target_volume_id
        )));
    }
    let mut labels = source.labels.clone();
    labels.insert("mabox.forked_from".to_owned(), source.volume_id.clone());
    let record = VolumeRecord {
        tenant: source.tenant.clone(),
        volume_id: request.target_volume_id.clone(),
        driver: source.driver,
        access_mode: source.access_mode,
        size_mib: source.size_mib,
        status: VolumePhase::Available,
        epoch: 0,
        durable_lsn: source.durable_lsn,
        owner_node: source.owner_node.clone(),
        attachments: Vec::new(),
        shared_posix: source.shared_posix.clone(),
        labels,
        created_unix_ms: request.now_unix_ms,
        updated_unix_ms: request.now_unix_ms,
    };
    Ok((record, true))
}

/// Hydrates a [`VolumeMountConfig`] from an authoritative [`VolumeRecord`].
#[must_use]
pub fn volume_mount_config_from_record(record: &VolumeRecord, epoch: u64) -> VolumeMountConfig {
    VolumeMountConfig {
        volume_id: record.volume_id.clone(),
        driver: record.driver,
        size_mib: record.size_mib,
        epoch,
        durable_lsn: record.durable_lsn,
        shared_posix: record.shared_posix.clone(),
        forked_from: record.labels.get("mabox.forked_from").cloned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn shared_posix_volume_helpers_cover_colocation_fencing_fork_and_error_mapping() {
        let mut req = CreateVolumeRequest {
            tenant: "acme".to_owned(),
            volume_id: "ws-1".to_owned(),
            driver: VolumeDriverKind::SharedPosix,
            access_mode: None,
            size_mib: Some(256),
            shared_posix: Some(SharedPosixVolumeConfig {
                endpoint: None,
                fs_id: None,
                subpath: Some("src/app".to_owned()),
                durability: SharedPosixDurability::LocalNvme,
            }),
            labels: BTreeMap::new(),
            now_unix_ms: 1_000,
        };
        let (mut vol, created) = apply_create_volume(None, &req).expect("create shared_posix");
        assert!(created);
        assert!(is_colocated_shared_posix(&vol));
        assert_eq!(vol.access_mode, VolumeAccessMode::ReadWriteMany);

        // External endpoint is NOT a single-host co-located workspace.
        req.shared_posix.as_mut().unwrap().endpoint = Some("unix:///ext.sock".to_owned());
        let (ext_vol, _) = apply_create_volume(None, &req).expect("create ext");
        assert!(!is_colocated_shared_posix(&ext_vol));
        assert!(!is_colocated_shared_posix_mount(
            &volume_mount_config_from_record(&ext_vol, 1)
        ));

        // Remote SharedPosix (`endpoint.is_some()`) MUST NOT pin `owner_node` on attach, detach, or sandbox detach.
        let mut ext_att = ext_vol.clone();
        let ext_attach_req = AttachVolumeRequest {
            tenant: "acme".to_owned(),
            volume_id: "ws-1".to_owned(),
            sandbox_id: "sb-ext".to_owned(),
            mount_path: "/mnt/ext".to_owned(),
            read_only: false,
            node_id: Some("node-ext".to_owned()),
            now_unix_ms: 1_100,
        };
        assert!(apply_attach_volume(&mut ext_att, &ext_attach_req).expect("attach ext"));
        assert!(ext_att.owner_node.is_none());
        // Re-attaching same sandbox with node_id still leaves remote SharedPosix owner_node = None.
        assert!(!apply_attach_volume(&mut ext_att, &ext_attach_req).expect("reattach ext"));
        assert!(ext_att.owner_node.is_none());
        apply_detach_volume(
            &mut ext_att,
            &DetachVolumeRequest {
                tenant: "acme".to_owned(),
                volume_id: "ws-1".to_owned(),
                sandbox_id: "sb-ext".to_owned(),
                node_id: Some("node-ext".to_owned()),
                durable_lsn: None,
                now_unix_ms: 1_150,
            },
        )
        .expect("detach ext");
        assert!(ext_att.owner_node.is_none());
        assert!(apply_attach_volume(&mut ext_att, &ext_attach_req).expect("attach ext 2"));
        assert!(apply_detach_sandbox_from_volume(
            &mut ext_att,
            "sb-ext",
            Some("node-ext"),
            1_160
        ));
        assert!(ext_att.owner_node.is_none());

        // BlockUblk volume DOES update `owner_node` on attach, detach, and sandbox detach.
        let (mut blk_vol, _) = apply_create_volume(
            None,
            &CreateVolumeRequest {
                tenant: "acme".to_owned(),
                volume_id: "blk-1".to_owned(),
                driver: VolumeDriverKind::BlockUblk,
                access_mode: None,
                size_mib: Some(64),
                shared_posix: None,
                labels: BTreeMap::new(),
                now_unix_ms: 1_000,
            },
        )
        .expect("create blk");
        let blk_att_req = AttachVolumeRequest {
            tenant: "acme".to_owned(),
            volume_id: "blk-1".to_owned(),
            sandbox_id: "sb-blk".to_owned(),
            mount_path: "/data".to_owned(),
            read_only: false,
            node_id: Some("node-blk-1".to_owned()),
            now_unix_ms: 1_100,
        };
        assert!(apply_attach_volume(&mut blk_vol, &blk_att_req).expect("attach blk"));
        assert_eq!(blk_vol.owner_node.as_deref(), Some("node-blk-1"));
        apply_detach_volume(
            &mut blk_vol,
            &DetachVolumeRequest {
                tenant: "acme".to_owned(),
                volume_id: "blk-1".to_owned(),
                sandbox_id: "sb-blk".to_owned(),
                node_id: Some("node-blk-2".to_owned()),
                durable_lsn: None,
                now_unix_ms: 1_120,
            },
        )
        .expect("detach blk");
        assert_eq!(blk_vol.owner_node.as_deref(), Some("node-blk-2"));
        assert!(apply_attach_volume(&mut blk_vol, &blk_att_req).expect("reattach blk"));
        assert!(apply_detach_sandbox_from_volume(
            &mut blk_vol,
            "sb-blk",
            Some("node-blk-3"),
            1_130
        ));
        assert_eq!(blk_vol.owner_node.as_deref(), Some("node-blk-3"));

        // Attach on node-a pins owner_node; split-brain onto node-b fails closed.
        let att_a = AttachVolumeRequest {
            tenant: "acme".to_owned(),
            volume_id: "ws-1".to_owned(),
            sandbox_id: "sb-1".to_owned(),
            mount_path: "/workspace".to_owned(),
            read_only: false,
            node_id: Some("node-a".to_owned()),
            now_unix_ms: 1_100,
        };
        assert!(apply_attach_volume(&mut vol, &att_a).expect("attach sb-1"));
        assert_eq!(vol.owner_node.as_deref(), Some("node-a"));

        let att_split = AttachVolumeRequest {
            sandbox_id: "sb-2".to_owned(),
            node_id: Some("node-b".to_owned()),
            ..att_a.clone()
        };
        assert!(apply_attach_volume(&mut vol, &att_split).is_err());

        // Detach preserves/updates owner_node for co-located SharedPosix (both explicit and sandbox detach).
        apply_detach_volume(
            &mut vol,
            &DetachVolumeRequest {
                tenant: "acme".to_owned(),
                volume_id: "ws-1".to_owned(),
                sandbox_id: "sb-1".to_owned(),
                node_id: Some("node-a".to_owned()),
                durable_lsn: Some(42),
                now_unix_ms: 1_200,
            },
        )
        .expect("detach");
        assert_eq!(vol.owner_node.as_deref(), Some("node-a"));
        assert_eq!(vol.durable_lsn, 42);
        assert!(apply_attach_volume(&mut vol, &att_a).expect("reattach sb-1"));
        assert!(apply_detach_sandbox_from_volume(
            &mut vol,
            "sb-1",
            Some("node-a"),
            1_210
        ));
        assert_eq!(vol.owner_node.as_deref(), Some("node-a"));

        // Live fork hydrates `forked_from` on VolumeMountConfig and rejects cross-tenant/deleted/non-shared
        // as well as mismatched existing target (wrong forked_from, wrong driver, or wrong owner_node).
        let fork_req = ForkVolumeRequest {
            tenant: "acme".to_owned(),
            source_volume_id: "ws-1".to_owned(),
            target_volume_id: "ws-branch".to_owned(),
            now_unix_ms: 1_300,
        };
        let (branch, is_new) = apply_fork_volume(&vol, None, &fork_req).expect("fork");
        assert!(is_new);
        let cfg = volume_mount_config_from_record(&branch, 1);
        assert!(is_colocated_shared_posix_mount(&cfg));
        assert_eq!(cfg.forked_from.as_deref(), Some("ws-1"));
        let (replay, replay_new) =
            apply_fork_volume(&vol, Some(&branch), &fork_req).expect("idempotent fork");
        assert!(!replay_new);
        assert_eq!(replay.volume_id, "ws-branch");
        let mut wrong_parent = branch.clone();
        wrong_parent
            .labels
            .insert("mabox.forked_from".to_owned(), "other-src".to_owned());
        assert!(matches!(
            apply_fork_volume(&vol, Some(&wrong_parent), &fork_req),
            Err(ControlError::VolumeConflict(_))
        ));
        let mut wrong_driver = branch.clone();
        wrong_driver.driver = VolumeDriverKind::BlockUblk;
        assert!(matches!(
            apply_fork_volume(&vol, Some(&wrong_driver), &fork_req),
            Err(ControlError::VolumeConflict(_))
        ));
        let mut wrong_owner = branch.clone();
        wrong_owner.owner_node = Some("node-other".to_owned());
        assert!(matches!(
            apply_fork_volume(&vol, Some(&wrong_owner), &fork_req),
            Err(ControlError::VolumeConflict(_))
        ));
        assert!(apply_fork_volume(&ext_vol, None, &fork_req).is_err());
        let mut wrong_tenant_fork = fork_req.clone();
        wrong_tenant_fork.tenant = "mallory".to_owned();
        assert!(matches!(
            apply_fork_volume(&vol, None, &wrong_tenant_fork),
            Err(ControlError::InvalidIdentity(_))
        ));

        // Fence guards: cross-tenant, non-shared, empty target, LocalNvme without force, then valid fence.
        let mut fence_req = FenceVolumeRequest {
            tenant: "mallory".to_owned(),
            volume_id: "ws-1".to_owned(),
            target_node_id: "node-b".to_owned(),
            target_role: crate::NodeRole::Compute,
            lease_expired: true,
            force_fence: true,
            now_unix_ms: 1_400,
        };
        assert!(matches!(
            apply_fence_volume(&mut vol, &fence_req),
            Err(ControlError::InvalidIdentity(_))
        ));
        fence_req.tenant = "acme".to_owned();
        let mut ext_mut = ext_vol.clone();
        assert!(apply_fence_volume(&mut ext_mut, &fence_req).is_err());
        fence_req.target_node_id = " ".to_owned();
        assert!(apply_fence_volume(&mut vol, &fence_req).is_err());
        fence_req.target_node_id = "node-b".to_owned();
        fence_req.lease_expired = false;
        fence_req.force_fence = false;
        assert!(apply_fence_volume(&mut vol, &fence_req).is_err());
        fence_req.lease_expired = true;
        fence_req.force_fence = true;
        let prev_epoch = vol.epoch;
        apply_fence_volume(&mut vol, &fence_req).expect("fence");
        assert_eq!(vol.owner_node.as_deref(), Some("node-b"));
        assert!(vol.epoch > prev_epoch);

        // Error mapping covers all categories deterministically.
        assert!(matches!(
            map_shared_posix_error(SharedPosixError::CrossTenantAccess),
            ControlError::InvalidIdentity(_)
        ));
        assert!(matches!(
            map_shared_posix_error(SharedPosixError::InvalidSubpath("bad".to_owned())),
            ControlError::InvalidSpec(_)
        ));
        assert!(matches!(
            map_shared_posix_error(SharedPosixError::InvalidTargetNode),
            ControlError::InvalidSpec(_)
        ));
        assert!(matches!(
            map_shared_posix_error(SharedPosixError::CacheOnlyNodeRejected),
            ControlError::VolumeConflict(_)
        ));
    }
}
