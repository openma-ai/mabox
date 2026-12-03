//! Durable Persistent Volumes (`VolumeRecord`) and per-sandbox disk sizing
//! helpers for `mabox`.

use serde::{Deserialize, Serialize};

use crate::{
    ControlError, ControlState, MountKind, SandboxStateWire, default_pool_id, is_default_pool_id,
    normalize_pool_id,
};

/// Minimum configurable sandbox rootfs or persistent volume size in MiB.
pub const MIN_DISK_SIZE_MIB: u32 = 64;
/// Maximum configurable sandbox rootfs or persistent volume size in MiB (1 TiB).
pub const MAX_DISK_SIZE_MIB: u32 = 1_048_576;

/// Validates a requested disk or volume size in MiB (`64..=1_048_576`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `size_mib` is out of bounds.
pub fn validate_disk_size_mib(size_mib: u32) -> Result<(), ControlError> {
    if !(MIN_DISK_SIZE_MIB..=MAX_DISK_SIZE_MIB).contains(&size_mib) {
        return Err(ControlError::InvalidSpec(format!(
            "disk_size_mib {size_mib} must be between {MIN_DISK_SIZE_MIB} and {MAX_DISK_SIZE_MIB}"
        )));
    }
    Ok(())
}

/// Validates a persistent volume identifier so it is safe for URLs, SQL keys,
/// Firecracker drive IDs, and object-store paths.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the identifier is empty, too long,
/// or contains disallowed characters or path traversal segments.
pub fn validate_volume_id(id: &str) -> Result<(), ControlError> {
    if id.is_empty() || id.len() > 64 {
        return Err(ControlError::InvalidSpec(format!(
            "volume_id {id:?} must be 1..=64 characters"
        )));
    }
    if id == "."
        || id == ".."
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ControlError::InvalidSpec(format!(
            "volume_id {id:?} must contain only ASCII [a-zA-Z0-9._-] without '..'"
        )));
    }
    Ok(())
}

/// Lifecycle state of a durable persistent volume.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeStatus {
    /// Provisioned and ready to attach to sandboxes in its pool.
    #[default]
    Available,
    /// Currently attached to one writable sandbox or one-or-more read-only sandboxes.
    Attached,
    /// Marked for asynchronous cleanup on worker nodes and object storage.
    Deleting,
}

impl VolumeStatus {
    /// Returns the wire/SQL string representation of this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Attached => "attached",
            Self::Deleting => "deleting",
        }
    }

    /// Parses a wire/SQL string into [`VolumeStatus`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] for unrecognized statuses.
    pub fn parse(raw: &str) -> Result<Self, ControlError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "available" => Ok(Self::Available),
            "attached" => Ok(Self::Attached),
            "deleting" => Ok(Self::Deleting),
            other => Err(ControlError::InvalidSpec(format!(
                "invalid volume status: {other:?}"
            ))),
        }
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

/// Active binding of a persistent volume to one sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VolumeAttachment {
    pub sandbox: String,
    pub mount_path: String,
    #[serde(default)]
    pub read_only: bool,
    /// When `true`, the sandbox mounts an isolated `CoW` clone of the volume's
    /// last committed `storage_digest` (writable inside the guest, never synced
    /// back to durable storage). Enables concurrent CI PR builds alongside a
    /// `main` read-write cache writer.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ephemeral: bool,
    pub attached_unix_ms: u64,
}

/// First-class durable persistent volume managed by the control plane.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VolumeRecord {
    pub tenant: String,
    pub volume_id: String,
    pub size_mib: u32,
    #[serde(
        default = "default_pool_id",
        skip_serializing_if = "is_default_pool_id"
    )]
    pub pool: String,
    #[serde(default)]
    pub status: VolumeStatus,
    /// Latest durable CAS/object-store SHA-256 digest of the volume's ext4 image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<VolumeAttachment>,
    pub created_unix_ms: u64,
    pub updated_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Volume deletion work dispatched to a worker node on `/v1/node/poll`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeVolumeDeleteDispatch {
    pub tenant: String,
    pub volume_id: String,
    #[serde(
        default = "default_pool_id",
        skip_serializing_if = "is_default_pool_id"
    )]
    pub pool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_digest: Option<String>,
}

/// Worker callback event posted to `POST /v1/volumes/event` after syncing a
/// writable volume image back to durable storage or deleting a volume.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VolumeSyncEvent {
    pub tenant: String,
    pub volume_id: String,
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_digest: Option<String>,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub at_unix_ms: u64,
}

/// Validates whether `attachment` can bind `volume` in `sandbox_pool`.
///
/// Enforces single-writer exclusivity for durable attachments while allowing
/// concurrent [`VolumeAttachment::ephemeral`] `CoW` cache clones:
/// - An `ephemeral` attachment clones the volume's last committed immutable
///   digest and never writes back, so multiple ephemeral sandboxes may attach
///   concurrently alongside read-only readers or a single read-write writer.
/// - A durable read-write attachment (`!read_only && !ephemeral`) requires zero
///   other durable (non-ephemeral) attachments.
/// - A durable read-only attachment (`read_only && !ephemeral`) is allowed
///   concurrently with other readers/ephemeral clones as long as no durable
///   writer is active.
///
/// # Errors
///
/// Returns [`ControlError::InvalidNodeState`] on pool mismatch, deleting state,
/// or writer/reader attach conflict.
pub fn check_volume_attachment_allowed(
    volume: &VolumeRecord,
    attachment: &VolumeAttachment,
    sandbox_pool: &str,
) -> Result<(), ControlError> {
    if volume.status == VolumeStatus::Deleting {
        return Err(ControlError::InvalidNodeState(format!(
            "volume {} is being deleted",
            volume.volume_id
        )));
    }
    let vol_pool = normalize_pool_id(&volume.pool);
    let sb_pool = normalize_pool_id(sandbox_pool);
    if vol_pool != sb_pool {
        return Err(ControlError::InvalidNodeState(format!(
            "cross-pool volume attach rejected: volume {} belongs to pool {vol_pool}, sandbox {} requires pool {sb_pool}",
            volume.volume_id, attachment.sandbox
        )));
    }
    if attachment.ephemeral {
        return Ok(());
    }
    let durable_others: Vec<&VolumeAttachment> = volume
        .attachments
        .iter()
        .filter(|att| att.sandbox != attachment.sandbox && !att.ephemeral)
        .collect();
    if !attachment.read_only && !durable_others.is_empty() {
        let holders: Vec<&str> = durable_others.iter().map(|a| a.sandbox.as_str()).collect();
        return Err(ControlError::InvalidNodeState(format!(
            "volume {} is already attached to sandbox(es) {}",
            volume.volume_id,
            holders.join(", ")
        )));
    }
    if attachment.read_only
        && let Some(writer) = durable_others.iter().find(|a| !a.read_only)
    {
        return Err(ControlError::InvalidNodeState(format!(
            "volume {} is attached read-write by sandbox {}",
            volume.volume_id, writer.sandbox
        )));
    }
    Ok(())
}

/// Validates whether `volume` can be attached to `sandbox` in `sandbox_pool`
/// with the requested durable `read_only` mode (`ephemeral = false`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidNodeState`] on pool mismatch, deleting state,
/// or writer/reader attach conflict.
pub fn check_volume_attach_allowed(
    volume: &VolumeRecord,
    sandbox: &str,
    read_only: bool,
    sandbox_pool: &str,
) -> Result<(), ControlError> {
    let attachment = VolumeAttachment {
        sandbox: sandbox.to_owned(),
        mount_path: String::new(),
        read_only,
        ephemeral: false,
        attached_unix_ms: 0,
    };
    check_volume_attachment_allowed(volume, &attachment, sandbox_pool)
}

/// Verifies that `volume` is not attached to or referenced by any active
/// (non-`Stopped`) sandbox before permitting deletion.
///
/// # Errors
///
/// Returns [`ControlError::InvalidNodeState`] when the volume is still attached
/// or pinned by an active sandbox.
pub fn check_volume_delete_safety(
    volume: &VolumeRecord,
    state: &ControlState,
) -> Result<(), ControlError> {
    if let Some(att) = volume.attachments.first() {
        return Err(ControlError::InvalidNodeState(format!(
            "volume {} is pinned by active attachment on sandbox {}",
            volume.volume_id, att.sandbox
        )));
    }
    for sb in &state.sandboxes {
        if sb.tenant == volume.tenant
            && sb.observed != SandboxStateWire::Stopped
            && sb
                .policy
                .mounts
                .iter()
                .any(|m| m.kind == MountKind::Volume && m.source == volume.volume_id)
        {
            return Err(ControlError::InvalidNodeState(format!(
                "volume {} is pinned by active sandbox {}",
                volume.volume_id, sb.sandbox
            )));
        }
    }
    Ok(())
}

/// Computes total allocated disk MiB for `tenant` across all non-`Stopped`
/// sandboxes (using `policy.disk_size_mib`) and all non-`Deleting` persistent
/// volumes.
#[must_use]
pub fn tenant_allocated_disk_mib(state: &ControlState, tenant: &str) -> u64 {
    let sandbox_disk: u64 = state
        .sandboxes
        .iter()
        .filter(|sb| sb.tenant == tenant && sb.observed != SandboxStateWire::Stopped)
        .map(|sb| u64::from(sb.policy.disk_size_mib.unwrap_or(0)))
        .sum();
    let volume_disk: u64 = state
        .volumes
        .iter()
        .filter(|v| v.tenant == tenant && v.status != VolumeStatus::Deleting)
        .map(|v| u64::from(v.size_mib))
        .sum();
    sandbox_disk.saturating_add(volume_disk)
}
