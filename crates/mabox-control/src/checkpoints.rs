//! Durable sandbox checkpoint/snapshot catalog, deletion safety checks, and
//! worker GC reclamation dispatch for `mabox`.

use std::collections::BTreeMap;

use mabox_core::fsm::node::GpuCheckpointCompatSpec;
use serde::{Deserialize, Serialize};

use crate::{
    CheckpointRef, ControlError, ControlState, NodeCommandKind, OperationPhase, PersistedSandbox,
    SandboxStateWire, TemplateStatus, default_pool_id, is_default_pool_id,
};

/// Desired persistence durability for checkpoints created by a sandbox.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointDurability {
    /// Publish checkpoints to remote object storage (or cluster shared store)
    /// so any compatible worker node can restore/fork them.
    #[default]
    Remote,
    /// Keep checkpoints strictly in node-local `NVMe` CAS with zero remote PUTs
    /// and zero background remote uploads. Restores and forks are pinned to
    /// the owning node via hard node affinity (unless intra-cluster peer
    /// transfer is enabled).
    LocalOnly,
}

impl CheckpointDurability {
    /// Returns `true` when this setting is the default [`Self::Remote`].
    #[must_use]
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub const fn is_remote(&self) -> bool {
        matches!(self, Self::Remote)
    }

    /// Returns the wire/CLI string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Remote => "remote",
            Self::LocalOnly => "local_only",
        }
    }

    /// Parses a durability policy string (`remote`, `local_only`, `local-only`, `local`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] on unrecognized values.
    pub fn parse(raw: &str) -> Result<Self, ControlError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "remote" => Ok(Self::Remote),
            "local_only" | "local-only" | "local" => Ok(Self::LocalOnly),
            other => Err(ControlError::InvalidSpec(format!(
                "invalid checkpoint_durability {other:?}; use remote or local_only"
            ))),
        }
    }
}

/// Remote durability state of a locally committed checkpoint (ADR-013 PR C).
///
/// Defaults to [`Self::Durable`] so legacy persisted records without this field
/// remain 100% compatible across Memory, SQLite, LSM, and PostgreSQL stores.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CheckpointRemoteState {
    /// Committed locally in immutable CAS on `owner_node_id` and queued for
    /// background remote S3/GCS publication. Same-node restore/fork is ready
    /// immediately; cross-node placement must wait for [`Self::Durable`].
    Uploading { owner_node_id: String },
    /// Committed strictly in node-local `NVMe` CAS on `owner_node_id` with no
    /// remote object-store publication (ephemeral / `LocalOnly` durability).
    /// Same-node restore/fork is pinned to `owner_node_id` via hard affinity.
    LocalOnly { owner_node_id: String },
    /// Durably published to remote object storage (or local-only single-node mode)
    /// and restorable from any compatible node in the pool.
    #[default]
    Durable,
    /// Background remote publication failed after exhausting retries (or the
    /// owner node was permanently lost before upload finished).
    Failed { reason: String },
}

impl CheckpointRemoteState {
    /// Returns `true` when this checkpoint is durably available across nodes.
    #[must_use]
    pub const fn is_durable(&self) -> bool {
        matches!(self, Self::Durable)
    }

    /// Returns `true` when this checkpoint is intentionally local-only.
    #[must_use]
    pub const fn is_local_only(&self) -> bool {
        matches!(self, Self::LocalOnly { .. })
    }

    /// Returns the owning node ID while remote upload is still in progress.
    #[must_use]
    pub fn uploading_owner(&self) -> Option<&str> {
        match self {
            Self::Uploading { owner_node_id } => Some(owner_node_id.as_str()),
            Self::LocalOnly { .. } | Self::Durable | Self::Failed { .. } => None,
        }
    }

    /// Returns the owning node ID when this checkpoint is strictly local-only.
    #[must_use]
    pub fn local_only_owner(&self) -> Option<&str> {
        match self {
            Self::LocalOnly { owner_node_id } => Some(owner_node_id.as_str()),
            Self::Uploading { .. } | Self::Durable | Self::Failed { .. } => None,
        }
    }

    /// Returns the owning node ID whenever this checkpoint only resides on a
    /// single worker node (either `Uploading` or `LocalOnly`).
    #[must_use]
    pub fn pinned_owner(&self) -> Option<&str> {
        match self {
            Self::Uploading { owner_node_id } | Self::LocalOnly { owner_node_id } => {
                Some(owner_node_id.as_str())
            }
            Self::Durable | Self::Failed { .. } => None,
        }
    }
    /// Projects this durability state onto the pure Sans-I/O FVDD kernel type.
    #[must_use]
    pub const fn as_fsm_kind(&self) -> mabox_core::fsm::checkpoint::CheckpointDurabilityKind {
        match self {
            Self::LocalOnly { .. } => {
                mabox_core::fsm::checkpoint::CheckpointDurabilityKind::LocalOnly
            }
            Self::Uploading { .. } => {
                mabox_core::fsm::checkpoint::CheckpointDurabilityKind::Uploading
            }
            Self::Durable => mabox_core::fsm::checkpoint::CheckpointDurabilityKind::Durable,
            Self::Failed { .. } => mabox_core::fsm::checkpoint::CheckpointDurabilityKind::Failed,
        }
    }
}

/// Lifecycle state of a tracked sandbox checkpoint.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointStatus {
    /// Committed and available for `restore` and `fork`.
    #[default]
    Active,
    /// Marked for asynchronous manifest removal and CAS blob GC on a worker node.
    Deleting,
}

impl CheckpointStatus {
    /// Projects this lifecycle status onto the pure Sans-I/O FVDD kernel type.
    #[must_use]
    pub const fn as_fsm_status(self) -> mabox_core::fsm::checkpoint::CheckpointLifecycleStatus {
        match self {
            Self::Active => mabox_core::fsm::checkpoint::CheckpointLifecycleStatus::Active,
            Self::Deleting => mabox_core::fsm::checkpoint::CheckpointLifecycleStatus::Deleting,
        }
    }

    /// Returns the wire/SQL string representation of this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Deleting => "deleting",
        }
    }

    /// Parses a wire/SQL string into [`CheckpointStatus`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] for unrecognized statuses.
    pub fn parse(raw: &str) -> Result<Self, ControlError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Ok(Self::Active),
            "deleting" => Ok(Self::Deleting),
            other => Err(ControlError::InvalidSpec(format!(
                "invalid checkpoint status: {other:?}"
            ))),
        }
    }
}

/// Durable metadata record for one committed sandbox checkpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CheckpointRecord {
    pub tenant: String,
    /// Owning sandbox namespace (`source_sandbox`) under which the checkpoint manifest lives.
    pub sandbox: String,
    pub checkpoint_id: String,
    #[serde(default)]
    pub status: CheckpointStatus,
    #[serde(
        default = "default_pool_id",
        skip_serializing_if = "is_default_pool_id"
    )]
    pub pool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compat_class_id: Option<String>,
    /// Optional NVIDIA GPU checkpoint compatibility metadata (driver major/minor,
    /// GPU architecture e.g. `sm_89`/`sm_90`, VRAM footprint, GPU count) recorded
    /// when pausing/snapshotting an L2 gVisor `--nvproxy` GPU sandbox (#93 / ADR-012).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_compat: Option<GpuCheckpointCompatSpec>,
    pub created_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "CheckpointRemoteState::is_durable")]
    pub remote_state: CheckpointRemoteState,
    /// Timestamp when the worker confirmed remote object-store durability.
    /// Prevents out-of-order `Uploading` reports from regressing a confirmed
    /// `Durable` checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durable_unix_ms: Option<u64>,
    /// Whether this checkpoint captures full VM/container memory + disk state
    /// (`full_memory_and_disk`, default) or a crash-consistent live disk-only
    /// snapshot (`disk_only`).
    #[serde(
        default,
        skip_serializing_if = "mabox_core::CheckpointKind::is_full_memory_and_disk"
    )]
    pub snapshot_kind: mabox_core::CheckpointKind,
    /// Arbitrary caller-supplied key-value metadata attached to this checkpoint
    /// (e.g., `backup_label`, database WAL LSN, logical backup timestamp).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    /// Optional host-signed execution attestation receipt for this checkpoint
    /// (RFC-0003 §11.1 #3 / GitHub issue #125).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<crate::SignedExecutionAttestation>,
}

/// Checkpoint deletion work dispatched to a worker node on `/v1/node/poll`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeCheckpointDeleteDispatch {
    pub tenant: String,
    pub source_sandbox: String,
    pub checkpoint_id: String,
    #[serde(
        default = "default_pool_id",
        skip_serializing_if = "is_default_pool_id"
    )]
    pub pool: String,
    /// When set, ONLY this specific worker node executes the delete (e.g., to
    /// release a source node's temporary peer-migration checkpoint after the
    /// destination node confirms `Running`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node_id: Option<String>,
    /// When `true`, removes only the local manifest/pin on the worker without
    /// modifying any remote object store.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_only: bool,
}

/// Worker callback event posted to `POST /v1/checkpoints/event` after removing
/// a checkpoint manifest from `LayerStore` (and running GC).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CheckpointDeleteEvent {
    pub tenant: String,
    pub source_sandbox: String,
    pub checkpoint_id: String,
    pub node_id: String,
    pub deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gc_deleted_blobs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub at_unix_ms: u64,
}

/// Worker callback event posted to `POST /v1/checkpoints/durability` when a
/// locally committed checkpoint starts or finishes background remote upload.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CheckpointDurabilityEvent {
    pub tenant: String,
    pub source_sandbox: String,
    pub checkpoint_id: String,
    pub node_id: String,
    pub remote_state: CheckpointRemoteState,
    pub at_unix_ms: u64,
}

/// Resolves the tracked [`CheckpointRemoteState`] for the checkpoint that
/// `sandbox` will restore/fork from, when a matching [`CheckpointRecord`] exists.
#[must_use]
pub fn resolve_checkpoint_remote_state(
    state: &ControlState,
    sandbox: &PersistedSandbox,
    override_checkpoint_id: Option<&str>,
) -> Option<(CheckpointRef, CheckpointRemoteState)> {
    let target = if let Some(req_id) = override_checkpoint_id {
        if let Some(rec) = state.checkpoints.iter().find(|cp| {
            cp.tenant == sandbox.tenant
                && cp.sandbox == sandbox.sandbox
                && cp.checkpoint_id == req_id
        }) {
            return Some((
                CheckpointRef {
                    source_sandbox: rec.sandbox.clone(),
                    checkpoint_id: rec.checkpoint_id.clone(),
                },
                rec.remote_state.clone(),
            ));
        }
        sandbox
            .checkpoint
            .as_ref()
            .filter(|cp| cp.checkpoint_id == req_id)
            .cloned()
    } else {
        sandbox.checkpoint.clone()
    }?;

    let rec = state.checkpoints.iter().find(|cp| {
        cp.tenant == sandbox.tenant
            && cp.sandbox == target.source_sandbox
            && cp.checkpoint_id == target.checkpoint_id
    })?;
    Some((target, rec.remote_state.clone()))
}

/// Resolves the tracked [`mabox_core::CheckpointKind`] for the checkpoint that
/// `sandbox` will restore/fork from, when a matching [`CheckpointRecord`] exists.
#[must_use]
pub fn resolve_checkpoint_snapshot_kind(
    state: &ControlState,
    sandbox: &PersistedSandbox,
    override_checkpoint_id: Option<&str>,
) -> Option<mabox_core::CheckpointKind> {
    let target = if let Some(req_id) = override_checkpoint_id {
        if let Some(rec) = state.checkpoints.iter().find(|cp| {
            cp.tenant == sandbox.tenant
                && cp.sandbox == sandbox.sandbox
                && cp.checkpoint_id == req_id
        }) {
            return Some(rec.snapshot_kind);
        }
        sandbox
            .checkpoint
            .as_ref()
            .filter(|cp| cp.checkpoint_id == req_id)
            .cloned()
    } else {
        sandbox.checkpoint.clone()
    }?;

    let rec = state.checkpoints.iter().find(|cp| {
        cp.tenant == sandbox.tenant
            && cp.sandbox == target.source_sandbox
            && cp.checkpoint_id == target.checkpoint_id
    })?;
    Some(rec.snapshot_kind)
}

/// Maximum number of caller-supplied metadata entries per checkpoint.
pub const MAX_CHECKPOINT_METADATA_ENTRIES: usize = 64;
/// Maximum byte length of a checkpoint metadata key.
pub const MAX_CHECKPOINT_METADATA_KEY_BYTES: usize = 128;
/// Maximum byte length of a checkpoint metadata value.
pub const MAX_CHECKPOINT_METADATA_VALUE_BYTES: usize = 4096;

/// Validates caller-supplied checkpoint metadata tags (bounds and NUL rejection).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when entry count or key/value limits are
/// exceeded or when a key is empty or contains NUL bytes.
pub fn validate_checkpoint_metadata(
    metadata: &BTreeMap<String, String>,
) -> Result<(), ControlError> {
    if metadata.len() > MAX_CHECKPOINT_METADATA_ENTRIES {
        return Err(ControlError::InvalidSpec(format!(
            "checkpoint metadata has {} entries, exceeding maximum {}",
            metadata.len(),
            MAX_CHECKPOINT_METADATA_ENTRIES
        )));
    }
    for (key, value) in metadata {
        if key.is_empty() || key.len() > MAX_CHECKPOINT_METADATA_KEY_BYTES {
            return Err(ControlError::InvalidSpec(format!(
                "checkpoint metadata key {key:?} must be 1..={MAX_CHECKPOINT_METADATA_KEY_BYTES} bytes"
            )));
        }
        if key.contains('\0') {
            return Err(ControlError::InvalidSpec(format!(
                "checkpoint metadata key {key:?} must not contain NUL bytes"
            )));
        }
        if value.len() > MAX_CHECKPOINT_METADATA_VALUE_BYTES {
            return Err(ControlError::InvalidSpec(format!(
                "checkpoint metadata value for key {key:?} is {} bytes, exceeding maximum {MAX_CHECKPOINT_METADATA_VALUE_BYTES}",
                value.len()
            )));
        }
        if value.contains('\0') {
            return Err(ControlError::InvalidSpec(format!(
                "checkpoint metadata value for key {key:?} must not contain NUL bytes"
            )));
        }
    }
    Ok(())
}

/// Resolves any [`GpuCheckpointCompatSpec`] associated with the checkpoint or
/// GPU Golden Snapshot that `sandbox` will restore/fork/launch from.
#[must_use]
pub fn resolve_checkpoint_gpu_compat(
    state: &ControlState,
    sandbox: &PersistedSandbox,
    override_checkpoint_id: Option<&str>,
) -> Option<GpuCheckpointCompatSpec> {
    if let Some(req_id) = override_checkpoint_id
        && let Some(rec) = state.checkpoints.iter().find(|cp| {
            cp.tenant == sandbox.tenant
                && cp.sandbox == sandbox.sandbox
                && cp.checkpoint_id == req_id
        })
        && let Some(compat) = &rec.gpu_compat
    {
        return Some(compat.clone());
    }

    let target = if let Some(req_id) = override_checkpoint_id {
        sandbox
            .checkpoint
            .as_ref()
            .filter(|cp| cp.checkpoint_id == req_id)
            .cloned()
    } else {
        sandbox.checkpoint.clone()
    };

    if let Some(cp_ref) = target
        && let Some(rec) = state.checkpoints.iter().find(|cp| {
            cp.tenant == sandbox.tenant
                && cp.sandbox == cp_ref.source_sandbox
                && cp.checkpoint_id == cp_ref.checkpoint_id
        })
        && let Some(compat) = &rec.gpu_compat
    {
        return Some(compat.clone());
    }

    if let Some(golden) = &sandbox.policy.template_snapshot {
        if let Some(rec) = state.checkpoints.iter().find(|cp| {
            cp.tenant == sandbox.tenant
                && cp.sandbox == golden.source_sandbox
                && cp.checkpoint_id == golden.checkpoint_id
        }) && let Some(compat) = &rec.gpu_compat
        {
            return Some(compat.clone());
        }
        if let Some(tmpl) = state.templates.iter().find(|t| {
            t.tenant == sandbox.tenant
                && (t.golden_snapshot.as_ref() == Some(golden)
                    || t.golden_snapshots_by_compat.values().any(|g| g == golden))
        }) && let Some(compat) = &tmpl.golden_gpu_compat
        {
            return Some(compat.clone());
        }
    }

    None
}

/// Validates a checkpoint identifier so it is safe for URLs, SQL keys, and
/// `mabox-storage` manifest paths.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the identifier is empty, too long,
/// or contains disallowed characters or path traversal sequences.
pub fn validate_checkpoint_id(id: &str) -> Result<(), ControlError> {
    if id.is_empty() || id.len() > 128 {
        return Err(ControlError::InvalidSpec(format!(
            "checkpoint_id {id:?} must be 1..=128 characters"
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
            "checkpoint_id {id:?} must contain only ASCII alphanumeric, '-', '_', or '.' characters"
        )));
    }
    Ok(())
}

/// Fails closed when `(source_sandbox, checkpoint_id)` is still pinned by any
/// active template, non-`Stopped` sandbox, or in-flight `Restore` operation.
///
/// # Errors
///
/// Returns [`ControlError::InvalidNodeState`] describing the active pin.
pub fn check_checkpoint_delete_safety(
    state: &ControlState,
    source_sandbox: &str,
    checkpoint_id: &str,
) -> Result<(), ControlError> {
    check_checkpoint_delete_safety_scoped(state, None, source_sandbox, checkpoint_id)
}

/// Tenant-scoped variant of [`check_checkpoint_delete_safety`], checking all
/// templates (both legacy `golden_snapshot` and `golden_snapshots_by_compat`),
/// active sandboxes, and in-flight `Restore` operations belonging to `tenant`.
///
/// # Errors
///
/// Returns [`ControlError::InvalidNodeState`] describing the active pin.
pub fn check_checkpoint_delete_safety_for_tenant(
    state: &ControlState,
    tenant: &str,
    source_sandbox: &str,
    checkpoint_id: &str,
) -> Result<(), ControlError> {
    check_checkpoint_delete_safety_scoped(state, Some(tenant), source_sandbox, checkpoint_id)
}

fn check_checkpoint_delete_safety_scoped(
    state: &ControlState,
    tenant: Option<&str>,
    source_sandbox: &str,
    checkpoint_id: &str,
) -> Result<(), ControlError> {
    let template_pin = state.templates.iter().find_map(|tmpl| {
        if tenant.is_some_and(|t| tmpl.tenant != t) || tmpl.status == TemplateStatus::Deleting {
            return None;
        }
        let pinned_primary = tmpl.golden_snapshot.as_ref().is_some_and(|golden| {
            golden.source_sandbox == source_sandbox && golden.checkpoint_id == checkpoint_id
        });
        let pinned_compat = tmpl.golden_snapshots_by_compat.values().any(|golden| {
            golden.source_sandbox == source_sandbox && golden.checkpoint_id == checkpoint_id
        });
        (pinned_primary || pinned_compat).then_some(tmpl.template_id.as_str())
    });

    let active_sandbox_pin = state.sandboxes.iter().find_map(|sb| {
        if tenant.is_some_and(|t| sb.tenant != t) || sb.observed == SandboxStateWire::Stopped {
            return None;
        }
        sb.checkpoint
            .as_ref()
            .is_some_and(|cp| {
                cp.source_sandbox == source_sandbox && cp.checkpoint_id == checkpoint_id
            })
            .then_some(sb.sandbox.as_str())
    });

    let active_sandbox_template_pin = state.sandboxes.iter().find_map(|sb| {
        if tenant.is_some_and(|t| sb.tenant != t) || sb.observed == SandboxStateWire::Stopped {
            return None;
        }
        sb.policy
            .template_snapshot
            .as_ref()
            .is_some_and(|golden| {
                golden.source_sandbox == source_sandbox && golden.checkpoint_id == checkpoint_id
            })
            .then_some(sb.sandbox.as_str())
    });

    let in_flight_restore_pin = state.operations.iter().find_map(|op| {
        if tenant.is_some_and(|t| op.tenant != t) {
            return None;
        }
        (matches!(op.phase, OperationPhase::Pending | OperationPhase::Running)
            && matches!(
                &op.command,
                Some(NodeCommandKind::Restore { checkpoint })
                    if checkpoint.source_sandbox == source_sandbox
                        && checkpoint.checkpoint_id == checkpoint_id
            ))
        .then_some(op.id.as_str())
    });

    match mabox_core::fsm::checkpoint::evaluate_checkpoint_delete_pins(
        template_pin.is_some(),
        active_sandbox_pin.is_some(),
        active_sandbox_template_pin.is_some(),
        in_flight_restore_pin.is_some(),
    ) {
        Ok(()) => Ok(()),
        Err(mabox_core::fsm::checkpoint::CheckpointPinKind::Template) => {
            Err(ControlError::InvalidNodeState(format!(
                "checkpoint {source_sandbox}/{checkpoint_id} is pinned by template {}",
                template_pin.unwrap_or_default()
            )))
        }
        Err(mabox_core::fsm::checkpoint::CheckpointPinKind::ActiveSandbox) => {
            Err(ControlError::InvalidNodeState(format!(
                "checkpoint {source_sandbox}/{checkpoint_id} is pinned by active sandbox {}",
                active_sandbox_pin.unwrap_or_default()
            )))
        }
        Err(mabox_core::fsm::checkpoint::CheckpointPinKind::ActiveSandboxTemplate) => {
            Err(ControlError::InvalidNodeState(format!(
                "checkpoint {source_sandbox}/{checkpoint_id} is pinned by active sandbox {} template snapshot",
                active_sandbox_template_pin.unwrap_or_default()
            )))
        }
        Err(mabox_core::fsm::checkpoint::CheckpointPinKind::InFlightRestore) => {
            Err(ControlError::InvalidNodeState(format!(
                "checkpoint {source_sandbox}/{checkpoint_id} is referenced by in-flight restore operation {}",
                in_flight_restore_pin.unwrap_or_default()
            )))
        }
    }
}

/// Resolves a requested `checkpoint_id` against the sandbox's tracked history
/// (and backward-compatible latest `sandbox.checkpoint`), rejecting checkpoints
/// that are missing or marked `Deleting`.
///
/// # Errors
///
/// Returns [`ControlError::MissingCheckpoint`] or [`ControlError::InvalidNodeState`].
pub fn resolve_sandbox_checkpoint_in_state(
    state: &ControlState,
    tenant: &str,
    sandbox_id: &str,
    current_checkpoint: Option<&CheckpointRef>,
    requested_checkpoint_id: Option<&str>,
) -> Result<CheckpointRef, ControlError> {
    if let Some(req_id) = requested_checkpoint_id {
        validate_checkpoint_id(req_id)?;
        // First look up an explicit record owned by this sandbox.
        if let Some(rec) = state.checkpoints.iter().find(|cp| {
            cp.tenant == tenant && cp.sandbox == sandbox_id && cp.checkpoint_id == req_id
        }) {
            if mabox_core::fsm::checkpoint::evaluate_checkpoint_resolvable(
                rec.status.as_fsm_status(),
            )
            .is_err()
            {
                return Err(ControlError::InvalidNodeState(format!(
                    "checkpoint {sandbox_id}/{req_id} is being deleted"
                )));
            }
            return Ok(CheckpointRef {
                source_sandbox: rec.sandbox.clone(),
                checkpoint_id: rec.checkpoint_id.clone(),
            });
        }
        // Fallback: if this sandbox was forked from another source_sandbox whose
        // latest checkpoint matches `req_id`, allow restoring/forking it unless
        // that source checkpoint is Deleting.
        if let Some(cur) = current_checkpoint
            && cur.checkpoint_id == req_id
        {
            if state.checkpoints.iter().any(|cp| {
                cp.tenant == tenant
                    && cp.sandbox == cur.source_sandbox
                    && cp.checkpoint_id == cur.checkpoint_id
                    && mabox_core::fsm::checkpoint::evaluate_checkpoint_resolvable(
                        cp.status.as_fsm_status(),
                    )
                    .is_err()
            }) {
                return Err(ControlError::InvalidNodeState(format!(
                    "checkpoint {}/{} is being deleted",
                    cur.source_sandbox, cur.checkpoint_id
                )));
            }
            return Ok(cur.clone());
        }
        let key = crate::SandboxKey::new(
            tenant,
            mabox_core::SandboxId::new(sandbox_id.to_owned())
                .map_err(|e| ControlError::InvalidSpec(e.to_string()))?,
        )?;
        return Err(ControlError::MissingCheckpoint(key));
    }

    let Some(cur) = current_checkpoint else {
        let key = crate::SandboxKey::new(
            tenant,
            mabox_core::SandboxId::new(sandbox_id.to_owned())
                .map_err(|e| ControlError::InvalidSpec(e.to_string()))?,
        )?;
        return Err(ControlError::MissingCheckpoint(key));
    };
    if state.checkpoints.iter().any(|cp| {
        cp.tenant == tenant
            && cp.sandbox == cur.source_sandbox
            && cp.checkpoint_id == cur.checkpoint_id
            && mabox_core::fsm::checkpoint::evaluate_checkpoint_resolvable(
                cp.status.as_fsm_status(),
            )
            .is_err()
    }) {
        return Err(ControlError::InvalidNodeState(format!(
            "checkpoint {}/{} is being deleted",
            cur.source_sandbox, cur.checkpoint_id
        )));
    }
    Ok(cur.clone())
}
