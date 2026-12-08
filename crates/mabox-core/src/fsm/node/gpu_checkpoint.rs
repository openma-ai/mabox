//! Pure Sans-I/O GPU VRAM Checkpoint Lifecycle, Fail-Safe Rollback, and
//! Compatibility Matching FSM (`crates/mabox-node/src/gvisor.rs`,
//! `crates/mabox-control/src/lib.rs`, `INV-S14`, Issue #93, ADR-012).
//!
//! Models the exact 2-phase pause/checkpoint/scale-to-zero and restore/wake
//! lifecycle for L2 gVisor `--nvproxy` GPU sandboxes using NVIDIA
//! `cuda-checkpoint`:
//!
//! ```text
//! Pause / Checkpoint:
//!   Running -> Fenced -> CudaLocked -> CudaCheckpointed
//!           -> ContainerCheckpointed -> PausedGpuReleased
//!
//! Fail-safe rollback on ANY pause/checkpoint failure:
//!   Fenced                + FenceFailed/CudaLockFailed       -> Running (unfence iff Open; keep GPU)
//!   CudaLocked            + CudaCheckpointFailed             -> Running (unlock CUDA, unfence iff Open; keep GPU)
//!   CudaCheckpointed      + ContainerCheckpointFailed        -> Running (restore+unlock CUDA, unfence iff Open; keep GPU)
//!   ContainerCheckpointed + ContainerCheckpointFailed        -> Running (restore+unlock CUDA, unfence iff Open; keep GPU)
//!
//! Restore / Wake (same-node or cross-node):
//!   PausedGpuReleased -> RestoringGpuAllocated -> RestoringContainerUp
//!                     -> RestoringCudaRestored -> Running
//!   Any restore error immediately releases newly allocated GPU slots and
//!   returns cleanly to `PausedGpuReleased` with zero leaked physical GPUs.
//! ```
//!
//! Non-negotiable invariants proven exhaustively via `bfs_verify`:
//! 1. **Zero GPU hold while Paused**: `PausedGpuReleased` ALWAYS holds `0`
//!    physical GPU slots (`held_gpu_slots == 0`) and has a committed checkpoint.
//! 2. **Exact GPU slot conservation**: every active or transitioning state
//!    holds exactly `required_gpu_slots` (`>= 1`); destroyed holds `0`.
//! 3. **Zero hung GPU contexts**: returning to `Running` after any failure
//!    emits exact `UnlockCuda` (from `CudaLocked`) or `RestoreCuda` +
//!    `UnlockCuda` (from `CudaCheckpointed` / `ContainerCheckpointed`).
//! 4. **Strict egress quarantine preservation (`INV-SEC4`)**: a failed GPU
//!    pause NEVER drops a `PreExistingQuarantine` egress fence.
//! 5. **Strict compatibility fencing (`ADR-012`)**:
//!    [`evaluate_gpu_checkpoint_compat`] fails closed on missing
//!    `GpuMemoryCheckpoint` capability, missing `cuda-checkpoint`, GPU arch
//!    mismatch (`sm_80` vs `sm_90`), older/unsupported NVIDIA driver (`< 550`
//!    or older `(major, minor)`), insufficient VRAM, or insufficient GPU slots.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Minimum NVIDIA Linux host driver major version supporting `cuda-checkpoint`.
pub const MIN_CUDA_CHECKPOINT_DRIVER_MAJOR: u32 = 550;

const fn default_gpu_count() -> u8 {
    1
}

/// Parsed numeric NVIDIA host driver version (`major.minor[.patch]`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct NvidiaDriverVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl NvidiaDriverVersion {
    /// Parses a dotted NVIDIA driver string such as `"550.54.15"` or `"550.54"`.
    ///
    /// Rejects empty, single-component, or non-numeric strings fail-closed.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut parts = trimmed.split('.');
        let major = parts.next()?.parse::<u32>().ok()?;
        let minor = parts.next()?.parse::<u32>().ok()?;
        let patch = match parts.next() {
            Some(seg) => seg.parse::<u32>().ok()?,
            None => 0,
        };
        if parts.next().is_some() || major == 0 {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
        })
    }

    /// Returns `true` when this NVIDIA driver supports `cuda-checkpoint` (R550+).
    #[must_use]
    pub const fn supports_cuda_checkpoint(self) -> bool {
        self.major >= MIN_CUDA_CHECKPOINT_DRIVER_MAJOR
    }

    /// Returns `true` when a restore host running `self` can safely restore a
    /// `cuda-checkpoint` captured under `(checkpoint_major, checkpoint_minor)`.
    ///
    /// Both source and target must be R550+ and the target host driver must be
    /// the same or newer `(major, minor)` version (older drivers fail closed).
    #[must_use]
    pub const fn satisfies_checkpoint(self, checkpoint_major: u32, checkpoint_minor: u32) -> bool {
        self.major >= MIN_CUDA_CHECKPOINT_DRIVER_MAJOR
            && checkpoint_major >= MIN_CUDA_CHECKPOINT_DRIVER_MAJOR
            && (self.major > checkpoint_major
                || (self.major == checkpoint_major && self.minor >= checkpoint_minor))
    }
}

impl fmt::Display for NvidiaDriverVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.patch > 0 {
            write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
        } else {
            write!(f, "{}.{}", self.major, self.minor)
        }
    }
}

/// Normalizes a CUDA compute capability or SM architecture token into canonical
/// lowercase `"sm_<major><minor>"` form (e.g. `"8.9"` -> `"sm_89"`,
/// `"9.0"` -> `"sm_90"`, `"SM_89"` -> `"sm_89"`, `"compute_90"` -> `"sm_90"`).
///
/// Returns `None` on empty, non-numeric, zero, or malformed values (fail-closed).
#[must_use]
pub fn normalize_gpu_arch(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((maj_s, min_s)) = trimmed.split_once('.') {
        let maj = maj_s.trim().parse::<u32>().ok()?;
        let min = min_s.trim().parse::<u32>().ok()?;
        if maj == 0 || min > 9 {
            return None;
        }
        return Some(format!("sm_{maj}{min}"));
    }
    let digits = trimmed
        .strip_prefix("sm_")
        .or_else(|| trimmed.strip_prefix("compute_"))
        .or_else(|| trimmed.strip_prefix("sm"))?;
    if digits.len() < 2 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let numeric = digits.parse::<u32>().ok()?;
    if numeric < 10 {
        return None;
    }
    Some(format!("sm_{numeric}"))
}

/// Canonical NVIDIA GPU checkpoint compatibility descriptor persisted inside
/// `RuntimeCompatFingerprint` and `CheckpointRecord` (`ADR-012` / #93).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct GpuCheckpointCompatSpec {
    /// Host NVIDIA driver major version recorded when checkpointing (must be >= 550).
    pub driver_major: u32,
    /// Host NVIDIA driver minor version recorded when checkpointing.
    pub driver_minor: u32,
    /// Canonical GPU compute architecture (e.g. `"sm_89"`, `"sm_90"`).
    pub gpu_arch: String,
    /// GPU VRAM footprint in MiB required on the restore target GPU.
    #[serde(default)]
    pub vram_mib: u32,
    /// Physical GPU slot count captured in this GPU checkpoint.
    #[serde(default = "default_gpu_count")]
    pub gpu_count: u8,
}

impl GpuCheckpointCompatSpec {
    /// Constructs a normalized [`GpuCheckpointCompatSpec`] from raw driver and
    /// architecture strings, returning `None` if malformed or unsupported.
    #[must_use]
    pub fn from_raw(
        driver_version: &str,
        gpu_arch: &str,
        vram_mib: u32,
        gpu_count: u8,
    ) -> Option<Self> {
        let drv = NvidiaDriverVersion::parse(driver_version)?;
        if !drv.supports_cuda_checkpoint() {
            return None;
        }
        let normalized_arch = normalize_gpu_arch(gpu_arch)?;
        Some(Self {
            driver_major: drv.major,
            driver_minor: drv.minor,
            gpu_arch: normalized_arch,
            vram_mib,
            gpu_count: gpu_count.max(1),
        })
    }
}

/// Target worker node GPU profile evaluated fail-closed before restoring or
/// forking a GPU VRAM checkpoint.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct GpuNodeCompatCandidate {
    /// Whether the node advertises `RuntimeCapability::GpuMemoryCheckpoint`.
    pub has_gpu_memory_checkpoint_cap: bool,
    /// Whether the host verified `cuda-checkpoint` availability at probe time.
    pub cuda_checkpoint_available: bool,
    /// Target host NVIDIA driver version string (e.g. `"550.54.15"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    /// Target host GPU compute architecture (e.g. `"sm_89"`, `"sm_90"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_arch: Option<String>,
    /// Per-GPU VRAM capacity on the target host in MiB.
    #[serde(default)]
    pub gpu_vram_mib: u32,
    /// Currently free physical GPU slots on the target host.
    #[serde(default)]
    pub available_gpus: u32,
}

/// Deterministic fail-closed rejection reason when a target node cannot safely
/// restore a GPU VRAM checkpoint.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum GpuCompatMismatch {
    MissingGpuMemoryCheckpointCapability,
    InsufficientGpuSlots {
        required: u32,
        available: u32,
    },
    MissingCheckpointGpuArch,
    MissingNodeGpuArch {
        required: String,
    },
    GpuArchMismatch {
        required: String,
        actual: String,
    },
    UnsupportedCheckpointDriver {
        major: u32,
        minor: u32,
    },
    MissingOrInvalidNodeDriver {
        required_major: u32,
        required_minor: u32,
    },
    NodeDriverTooOld {
        required_major: u32,
        required_minor: u32,
        actual_major: u32,
        actual_minor: u32,
    },
    InsufficientVram {
        required_mib: u32,
        available_mib: u32,
    },
}

impl fmt::Display for GpuCompatMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingGpuMemoryCheckpointCapability => f.write_str(
                "target node lacks RuntimeCapability::GpuMemoryCheckpoint or host cuda-checkpoint support",
            ),
            Self::InsufficientGpuSlots {
                required,
                available,
            } => write!(
                f,
                "target node has insufficient GPU slots for restore (required={required}, available={available})"
            ),
            Self::MissingCheckpointGpuArch => {
                f.write_str("GPU checkpoint metadata is missing a valid gpu_arch")
            }
            Self::MissingNodeGpuArch { required } => write!(
                f,
                "target node does not advertise a valid gpu_arch (checkpoint requires {required})"
            ),
            Self::GpuArchMismatch { required, actual } => write!(
                f,
                "GPU architecture mismatch: checkpoint requires {required}, target node has {actual}"
            ),
            Self::UnsupportedCheckpointDriver { major, minor } => write!(
                f,
                "checkpoint driver {major}.{minor} is below minimum cuda-checkpoint driver {MIN_CUDA_CHECKPOINT_DRIVER_MAJOR}.0"
            ),
            Self::MissingOrInvalidNodeDriver {
                required_major,
                required_minor,
            } => write!(
                f,
                "target node has missing or invalid NVIDIA driver version (checkpoint requires >= {required_major}.{required_minor})"
            ),
            Self::NodeDriverTooOld {
                required_major,
                required_minor,
                actual_major,
                actual_minor,
            } => write!(
                f,
                "target node NVIDIA driver {actual_major}.{actual_minor} is older than checkpoint driver {required_major}.{required_minor}"
            ),
            Self::InsufficientVram {
                required_mib,
                available_mib,
            } => write!(
                f,
                "target node GPU VRAM is insufficient for checkpoint restore (required={required_mib} MiB, available={available_mib} MiB)"
            ),
        }
    }
}

impl std::error::Error for GpuCompatMismatch {}

/// Pure, fail-closed GPU checkpoint compatibility evaluator shared by both
/// `mabox-control` scheduler placement and `mabox-node` `GVisorRuntime::restore`
/// (`ADR-012` / `INV-S14`).
///
/// # Errors
///
/// Returns [`GpuCompatMismatch`] if ANY compatibility invariant fails:
/// - `GpuMemoryCheckpoint` capability or `cuda-checkpoint` binary unavailable;
/// - insufficient free GPU slots;
/// - missing or mismatched GPU compute architecture (`sm_80` != `sm_90`);
/// - unsupported (`< 550`) or older NVIDIA host driver version;
/// - insufficient GPU VRAM (`vram_mib > node.gpu_vram_mib`).
pub fn evaluate_gpu_checkpoint_compat(
    checkpoint: &GpuCheckpointCompatSpec,
    node: &GpuNodeCompatCandidate,
) -> Result<(), GpuCompatMismatch> {
    if !node.has_gpu_memory_checkpoint_cap || !node.cuda_checkpoint_available {
        return Err(GpuCompatMismatch::MissingGpuMemoryCheckpointCapability);
    }

    let required_gpus = u32::from(checkpoint.gpu_count.max(1));
    if node.available_gpus < required_gpus {
        return Err(GpuCompatMismatch::InsufficientGpuSlots {
            required: required_gpus,
            available: node.available_gpus,
        });
    }

    let Some(required_arch) = normalize_gpu_arch(&checkpoint.gpu_arch) else {
        return Err(GpuCompatMismatch::MissingCheckpointGpuArch);
    };
    let Some(actual_arch) = node.gpu_arch.as_deref().and_then(normalize_gpu_arch) else {
        return Err(GpuCompatMismatch::MissingNodeGpuArch {
            required: required_arch,
        });
    };
    if actual_arch != required_arch {
        return Err(GpuCompatMismatch::GpuArchMismatch {
            required: required_arch,
            actual: actual_arch,
        });
    }

    if checkpoint.driver_major < MIN_CUDA_CHECKPOINT_DRIVER_MAJOR {
        return Err(GpuCompatMismatch::UnsupportedCheckpointDriver {
            major: checkpoint.driver_major,
            minor: checkpoint.driver_minor,
        });
    }
    let Some(node_driver) = node
        .driver_version
        .as_deref()
        .and_then(NvidiaDriverVersion::parse)
    else {
        return Err(GpuCompatMismatch::MissingOrInvalidNodeDriver {
            required_major: checkpoint.driver_major,
            required_minor: checkpoint.driver_minor,
        });
    };
    if !node_driver.satisfies_checkpoint(checkpoint.driver_major, checkpoint.driver_minor) {
        return Err(GpuCompatMismatch::NodeDriverTooOld {
            required_major: checkpoint.driver_major,
            required_minor: checkpoint.driver_minor,
            actual_major: node_driver.major,
            actual_minor: node_driver.minor,
        });
    }

    if checkpoint.vram_mib > 0 && node.gpu_vram_mib < checkpoint.vram_mib {
        return Err(GpuCompatMismatch::InsufficientVram {
            required_mib: checkpoint.vram_mib,
            available_mib: node.gpu_vram_mib,
        });
    }

    Ok(())
}

/// Exact 2-phase lifecycle phase of a GPU-attached L2 gVisor `--nvproxy` sandbox
/// undergoing `cuda-checkpoint` pause/checkpoint/scale-to-zero and restore/wake.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum GpuCheckpointPhase {
    /// Active sandbox holding `required_gpu_slots` physical GPUs with CUDA running.
    #[default]
    Running,
    /// Ingress/egress fenced; ready to lock CUDA context.
    Fenced,
    /// `cuda-checkpoint --action lock` succeeded; CUDA context locked on GPU.
    CudaLocked,
    /// `cuda-checkpoint --action checkpoint` succeeded; VRAM migrated to host RAM.
    CudaCheckpointed,
    /// `runsc checkpoint` captured host CPU RAM (with migrated VRAM) + rootfs;
    /// ready to commit manifest and release physical GPU slots.
    ContainerCheckpointed,
    /// Sandbox is `Paused` with **zero physical GPU slots held** (`held_gpu_slots == 0`).
    PausedGpuReleased,
    /// Wake/restore phase 1: compatible physical GPU slot(s) allocated prior to `runsc restore`.
    RestoringGpuAllocated,
    /// Wake/restore phase 2: `runsc restore` started container with updated `--nvproxy` GPU map.
    RestoringContainerUp,
    /// Wake/restore phase 3: `cuda-checkpoint --action restore` DMA-restored VRAM pages.
    RestoringCudaRestored,
    /// Sandbox destroyed with zero physical GPU slots held (absorbing terminal state).
    Destroyed,
}

/// Tracks whether host egress was explicitly quarantined prior to pause so a
/// failed GPU pause NEVER lifts pre-existing quarantine (`INV-SEC4`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum EgressQuarantineMode {
    #[default]
    Open,
    PreExistingQuarantine,
}

/// Whether a durable GPU checkpoint image has been committed for this sandbox.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum CheckpointImageStatus {
    #[default]
    None,
    Committed,
}

/// Pure Sans-I/O state snapshot for [`GpuCheckpointFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct GpuCheckpointState {
    pub phase: GpuCheckpointPhase,
    pub required_gpu_slots: u8,
    pub held_gpu_slots: u8,
    pub quarantine: EgressQuarantineMode,
    pub checkpoint_image: CheckpointImageStatus,
}

impl GpuCheckpointState {
    /// Creates an initial `Running` state holding `required_gpu_slots` physical GPUs.
    ///
    /// # Errors
    ///
    /// Returns [`GpuCheckpointError::InvalidGpuSlotCount`] when `required_gpu_slots == 0`.
    pub const fn new_running(
        required_gpu_slots: u8,
        pre_existing_quarantine: bool,
    ) -> Result<Self, GpuCheckpointError> {
        if required_gpu_slots == 0 {
            return Err(GpuCheckpointError::InvalidGpuSlotCount);
        }
        Ok(Self {
            phase: GpuCheckpointPhase::Running,
            required_gpu_slots,
            held_gpu_slots: required_gpu_slots,
            quarantine: if pre_existing_quarantine {
                EgressQuarantineMode::PreExistingQuarantine
            } else {
                EgressQuarantineMode::Open
            },
            checkpoint_image: CheckpointImageStatus::None,
        })
    }

    /// Creates a `PausedGpuReleased` state for a committed GPU checkpoint
    /// holding zero physical GPU slots (e.g. cross-node restore entry state).
    ///
    /// # Errors
    ///
    /// Returns [`GpuCheckpointError::InvalidGpuSlotCount`] when `required_gpu_slots == 0`.
    pub const fn new_paused_released(required_gpu_slots: u8) -> Result<Self, GpuCheckpointError> {
        if required_gpu_slots == 0 {
            return Err(GpuCheckpointError::InvalidGpuSlotCount);
        }
        Ok(Self {
            phase: GpuCheckpointPhase::PausedGpuReleased,
            required_gpu_slots,
            held_gpu_slots: 0,
            quarantine: EgressQuarantineMode::Open,
            checkpoint_image: CheckpointImageStatus::Committed,
        })
    }

    /// Returns `true` iff the CUDA process context is currently locked or checkpointed.
    #[must_use]
    pub const fn is_cuda_locked(self) -> bool {
        matches!(
            self.phase,
            GpuCheckpointPhase::CudaLocked
                | GpuCheckpointPhase::CudaCheckpointed
                | GpuCheckpointPhase::ContainerCheckpointed
                | GpuCheckpointPhase::RestoringContainerUp
                | GpuCheckpointPhase::RestoringCudaRestored
        )
    }

    /// Returns `true` iff GPU VRAM has been migrated into host process RAM.
    #[must_use]
    pub const fn is_cuda_checkpointed(self) -> bool {
        matches!(
            self.phase,
            GpuCheckpointPhase::CudaCheckpointed
                | GpuCheckpointPhase::ContainerCheckpointed
                | GpuCheckpointPhase::PausedGpuReleased
                | GpuCheckpointPhase::RestoringGpuAllocated
                | GpuCheckpointPhase::RestoringContainerUp
        )
    }

    /// Returns `true` iff outbound egress is currently fenced.
    #[must_use]
    pub const fn is_egress_fenced(self) -> bool {
        match self.phase {
            GpuCheckpointPhase::Running => {
                matches!(self.quarantine, EgressQuarantineMode::PreExistingQuarantine)
            }
            GpuCheckpointPhase::Destroyed
            | GpuCheckpointPhase::Fenced
            | GpuCheckpointPhase::CudaLocked
            | GpuCheckpointPhase::CudaCheckpointed
            | GpuCheckpointPhase::ContainerCheckpointed
            | GpuCheckpointPhase::PausedGpuReleased
            | GpuCheckpointPhase::RestoringGpuAllocated
            | GpuCheckpointPhase::RestoringContainerUp
            | GpuCheckpointPhase::RestoringCudaRestored => true,
        }
    }

    /// Returns `true` iff the sandbox is paused with zero physical GPU slots held.
    #[must_use]
    pub const fn is_gpu_released(self) -> bool {
        matches!(self.phase, GpuCheckpointPhase::PausedGpuReleased) && self.held_gpu_slots == 0
    }
}

/// Input events driving [`GpuCheckpointFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum GpuCheckpointEvent {
    /// Explicitly quarantine egress while running (`INV-SEC4`).
    QuarantineEgress,
    /// Start GPU-aware pause: fence ingress/egress and lock CUDA context.
    BeginPause,
    /// Host egress fencing failed prior to locking CUDA.
    FenceFailed,
    /// `cuda-checkpoint --action lock --pid <pid>` succeeded.
    CudaLockSucceeded,
    /// `cuda-checkpoint --action lock --pid <pid>` failed.
    CudaLockFailed,
    /// `cuda-checkpoint --action checkpoint --pid <pid>` succeeded.
    CudaCheckpointSucceeded,
    /// `cuda-checkpoint --action checkpoint --pid <pid>` failed.
    CudaCheckpointFailed,
    /// `runsc checkpoint` captured host RAM (with VRAM) + rootfs cleanly.
    ContainerCheckpointSucceeded,
    /// `runsc checkpoint` or manifest commit failed mid-transition.
    ContainerCheckpointFailed,
    /// Container evicted and physical GPU slot(s) released back to allocator.
    GpuSlotsReleased,
    /// Begin wake/restore onto a target node after compatibility and slot check.
    BeginRestore {
        compat_ok: bool,
        gpu_slots_available: bool,
    },
    /// `runsc restore --detach` started the container with `--nvproxy` GPU mapping.
    RunscRestoreSucceeded,
    /// `runsc restore --detach` failed (must release newly allocated GPU slots).
    RunscRestoreFailed,
    /// `cuda-checkpoint --action restore --pid <pid>` DMA-restored VRAM pages.
    CudaRestoreSucceeded,
    /// `cuda-checkpoint --action restore --pid <pid>` failed.
    CudaRestoreFailed,
    /// `cuda-checkpoint --action unlock --pid <pid>` resumed CUDA execution.
    CudaUnlockSucceeded,
    /// `cuda-checkpoint --action unlock --pid <pid>` failed.
    CudaUnlockFailed,
    /// Permanently destroy sandbox and release any held GPU slots.
    Destroy,
}

/// Declarative side-effect intents emitted by [`GpuCheckpointFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum GpuCheckpointEffect {
    FenceEgress,
    UnfenceEgress,
    LockCuda,
    CheckpointCuda,
    RunscCheckpoint,
    CommitCheckpointManifest,
    ReleaseGpuSlots,
    MarkPaused,
    AllocateGpuSlots,
    RunscRestoreWithNvproxy,
    RestoreCuda,
    UnlockCuda,
    TeardownRestoringContainer,
    MarkRunning,
    TeardownActiveContainer,
}

/// Deterministic rejection reasons returned by [`GpuCheckpointFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum GpuCheckpointError {
    InvalidGpuSlotCount,
    InvalidTransition { phase: GpuCheckpointPhase },
    IncompatibleGpuTarget,
    InsufficientGpuSlots,
    MissingCommittedCheckpoint,
    AlreadyDestroyed,
}

impl fmt::Display for GpuCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGpuSlotCount => {
                f.write_str("GPU sandbox must require at least 1 GPU slot")
            }
            Self::InvalidTransition { phase } => {
                write!(f, "invalid GPU checkpoint transition from phase {phase:?}")
            }
            Self::IncompatibleGpuTarget => {
                f.write_str("target node failed fail-closed GPU checkpoint compatibility check")
            }
            Self::InsufficientGpuSlots => {
                f.write_str("target node lacks free physical GPU slots for restore")
            }
            Self::MissingCommittedCheckpoint => {
                f.write_str("cannot restore GPU sandbox without a committed checkpoint image")
            }
            Self::AlreadyDestroyed => f.write_str("GPU sandbox has already been destroyed"),
        }
    }
}

impl std::error::Error for GpuCheckpointError {}

/// Pure Sans-I/O 2-phase GPU VRAM checkpoint, fail-safe rollback, and
/// scale-to-zero lifecycle FSM (`INV-S14`).
pub struct GpuCheckpointFsm;

impl PureStateMachine for GpuCheckpointFsm {
    type State = GpuCheckpointState;
    type Event = GpuCheckpointEvent;
    type Effect = GpuCheckpointEffect;
    type Error = GpuCheckpointError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        if state.phase == GpuCheckpointPhase::Destroyed {
            return Err(GpuCheckpointError::AlreadyDestroyed);
        }

        let mut next = *state;
        let mut effects = Vec::new();

        match (state.phase, *event) {
            (GpuCheckpointPhase::Running, GpuCheckpointEvent::QuarantineEgress) => {
                if next.quarantine == EgressQuarantineMode::Open {
                    next.quarantine = EgressQuarantineMode::PreExistingQuarantine;
                    effects.push(GpuCheckpointEffect::FenceEgress);
                }
            }
            (GpuCheckpointPhase::Running, GpuCheckpointEvent::BeginPause) => {
                next.phase = GpuCheckpointPhase::Fenced;
                if state.quarantine == EgressQuarantineMode::Open {
                    effects.push(GpuCheckpointEffect::FenceEgress);
                }
                effects.push(GpuCheckpointEffect::LockCuda);
            }
            (
                GpuCheckpointPhase::Fenced,
                GpuCheckpointEvent::FenceFailed | GpuCheckpointEvent::CudaLockFailed,
            ) => {
                next.phase = GpuCheckpointPhase::Running;
                if state.quarantine == EgressQuarantineMode::Open {
                    effects.push(GpuCheckpointEffect::UnfenceEgress);
                }
            }
            (GpuCheckpointPhase::Fenced, GpuCheckpointEvent::CudaLockSucceeded) => {
                next.phase = GpuCheckpointPhase::CudaLocked;
                effects.push(GpuCheckpointEffect::CheckpointCuda);
            }
            (GpuCheckpointPhase::CudaLocked, GpuCheckpointEvent::CudaCheckpointSucceeded) => {
                next.phase = GpuCheckpointPhase::CudaCheckpointed;
                effects.push(GpuCheckpointEffect::RunscCheckpoint);
            }
            (GpuCheckpointPhase::CudaLocked, GpuCheckpointEvent::CudaCheckpointFailed) => {
                next.phase = GpuCheckpointPhase::Running;
                effects.push(GpuCheckpointEffect::UnlockCuda);
                if state.quarantine == EgressQuarantineMode::Open {
                    effects.push(GpuCheckpointEffect::UnfenceEgress);
                }
            }
            (
                GpuCheckpointPhase::CudaCheckpointed,
                GpuCheckpointEvent::ContainerCheckpointSucceeded,
            ) => {
                next.phase = GpuCheckpointPhase::ContainerCheckpointed;
                effects.push(GpuCheckpointEffect::CommitCheckpointManifest);
                effects.push(GpuCheckpointEffect::ReleaseGpuSlots);
            }
            (
                GpuCheckpointPhase::CudaCheckpointed | GpuCheckpointPhase::ContainerCheckpointed,
                GpuCheckpointEvent::ContainerCheckpointFailed,
            ) => {
                next.phase = GpuCheckpointPhase::Running;
                effects.push(GpuCheckpointEffect::RestoreCuda);
                effects.push(GpuCheckpointEffect::UnlockCuda);
                if state.quarantine == EgressQuarantineMode::Open {
                    effects.push(GpuCheckpointEffect::UnfenceEgress);
                }
            }
            (GpuCheckpointPhase::ContainerCheckpointed, GpuCheckpointEvent::GpuSlotsReleased) => {
                next.phase = GpuCheckpointPhase::PausedGpuReleased;
                next.held_gpu_slots = 0;
                next.checkpoint_image = CheckpointImageStatus::Committed;
                effects.push(GpuCheckpointEffect::MarkPaused);
            }
            (
                GpuCheckpointPhase::PausedGpuReleased,
                GpuCheckpointEvent::BeginRestore {
                    compat_ok,
                    gpu_slots_available,
                },
            ) => {
                if state.checkpoint_image != CheckpointImageStatus::Committed {
                    return Err(GpuCheckpointError::MissingCommittedCheckpoint);
                }
                if !compat_ok {
                    return Err(GpuCheckpointError::IncompatibleGpuTarget);
                }
                if !gpu_slots_available {
                    return Err(GpuCheckpointError::InsufficientGpuSlots);
                }
                next.phase = GpuCheckpointPhase::RestoringGpuAllocated;
                next.held_gpu_slots = state.required_gpu_slots;
                effects.push(GpuCheckpointEffect::AllocateGpuSlots);
                effects.push(GpuCheckpointEffect::RunscRestoreWithNvproxy);
            }
            (
                GpuCheckpointPhase::RestoringGpuAllocated,
                GpuCheckpointEvent::RunscRestoreSucceeded,
            ) => {
                next.phase = GpuCheckpointPhase::RestoringContainerUp;
                effects.push(GpuCheckpointEffect::RestoreCuda);
            }
            (GpuCheckpointPhase::RestoringGpuAllocated, GpuCheckpointEvent::RunscRestoreFailed) => {
                next.phase = GpuCheckpointPhase::PausedGpuReleased;
                next.held_gpu_slots = 0;
                effects.push(GpuCheckpointEffect::ReleaseGpuSlots);
            }
            (
                GpuCheckpointPhase::RestoringContainerUp,
                GpuCheckpointEvent::CudaRestoreSucceeded,
            ) => {
                next.phase = GpuCheckpointPhase::RestoringCudaRestored;
                effects.push(GpuCheckpointEffect::UnlockCuda);
            }
            (GpuCheckpointPhase::RestoringContainerUp, GpuCheckpointEvent::CudaRestoreFailed)
            | (GpuCheckpointPhase::RestoringCudaRestored, GpuCheckpointEvent::CudaUnlockFailed) => {
                next.phase = GpuCheckpointPhase::PausedGpuReleased;
                next.held_gpu_slots = 0;
                effects.push(GpuCheckpointEffect::TeardownRestoringContainer);
                effects.push(GpuCheckpointEffect::ReleaseGpuSlots);
            }
            (
                GpuCheckpointPhase::RestoringCudaRestored,
                GpuCheckpointEvent::CudaUnlockSucceeded,
            ) => {
                next.phase = GpuCheckpointPhase::Running;
                next.quarantine = EgressQuarantineMode::Open;
                effects.push(GpuCheckpointEffect::UnfenceEgress);
                effects.push(GpuCheckpointEffect::MarkRunning);
            }
            (
                GpuCheckpointPhase::Running | GpuCheckpointPhase::PausedGpuReleased,
                GpuCheckpointEvent::Destroy,
            ) => {
                if state.held_gpu_slots > 0 {
                    effects.push(GpuCheckpointEffect::TeardownActiveContainer);
                    effects.push(GpuCheckpointEffect::ReleaseGpuSlots);
                }
                next.phase = GpuCheckpointPhase::Destroyed;
                next.held_gpu_slots = 0;
            }
            (phase, _) => {
                return Err(GpuCheckpointError::InvalidTransition { phase });
            }
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.required_gpu_slots == 0 {
            return Err("INV-S14: GPU sandbox must require at least 1 GPU slot");
        }
        if state.held_gpu_slots > state.required_gpu_slots {
            return Err("INV-S14: held_gpu_slots must never exceed required_gpu_slots");
        }
        match state.phase {
            GpuCheckpointPhase::PausedGpuReleased => {
                if state.held_gpu_slots != 0 {
                    return Err("INV-S14: Zero GPU hold while Paused violated");
                }
                if state.checkpoint_image != CheckpointImageStatus::Committed {
                    return Err("INV-S14: PausedGpuReleased requires a committed checkpoint");
                }
            }
            GpuCheckpointPhase::Destroyed => {
                if state.held_gpu_slots != 0 {
                    return Err("INV-S14: Destroyed GPU sandbox must hold zero GPU slots");
                }
            }
            GpuCheckpointPhase::Running => {
                if state.held_gpu_slots != state.required_gpu_slots {
                    return Err("INV-S14: Running GPU sandbox must hold its required GPU slots");
                }
                if state.is_cuda_locked() {
                    return Err("INV-S14: Running sandbox must never have a locked CUDA context");
                }
            }
            GpuCheckpointPhase::Fenced
            | GpuCheckpointPhase::CudaLocked
            | GpuCheckpointPhase::CudaCheckpointed
            | GpuCheckpointPhase::ContainerCheckpointed
            | GpuCheckpointPhase::RestoringGpuAllocated
            | GpuCheckpointPhase::RestoringContainerUp
            | GpuCheckpointPhase::RestoringCudaRestored => {
                if state.held_gpu_slots != state.required_gpu_slots {
                    return Err(
                        "INV-S14: Transitioning GPU sandbox must hold exact required GPU slots",
                    );
                }
                if !state.is_egress_fenced() {
                    return Err(
                        "INV-S14: Mid-checkpoint or restoring GPU sandbox must keep egress fenced",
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

    fn all_events() -> Vec<GpuCheckpointEvent> {
        vec![
            GpuCheckpointEvent::QuarantineEgress,
            GpuCheckpointEvent::BeginPause,
            GpuCheckpointEvent::FenceFailed,
            GpuCheckpointEvent::CudaLockSucceeded,
            GpuCheckpointEvent::CudaLockFailed,
            GpuCheckpointEvent::CudaCheckpointSucceeded,
            GpuCheckpointEvent::CudaCheckpointFailed,
            GpuCheckpointEvent::ContainerCheckpointSucceeded,
            GpuCheckpointEvent::ContainerCheckpointFailed,
            GpuCheckpointEvent::GpuSlotsReleased,
            GpuCheckpointEvent::BeginRestore {
                compat_ok: false,
                gpu_slots_available: true,
            },
            GpuCheckpointEvent::BeginRestore {
                compat_ok: true,
                gpu_slots_available: false,
            },
            GpuCheckpointEvent::BeginRestore {
                compat_ok: true,
                gpu_slots_available: true,
            },
            GpuCheckpointEvent::RunscRestoreSucceeded,
            GpuCheckpointEvent::RunscRestoreFailed,
            GpuCheckpointEvent::CudaRestoreSucceeded,
            GpuCheckpointEvent::CudaRestoreFailed,
            GpuCheckpointEvent::CudaUnlockSucceeded,
            GpuCheckpointEvent::CudaUnlockFailed,
            GpuCheckpointEvent::Destroy,
        ]
    }

    #[test]
    fn exhaustive_bfs_verifies_gpu_checkpoint_scale_to_zero_and_rollback() {
        for slots in [1_u8, 2_u8] {
            for pre_quarantined in [false, true] {
                let initial = GpuCheckpointState::new_running(slots, pre_quarantined)
                    .expect("valid initial state");
                let report = bfs_verify::<GpuCheckpointFsm, _>(initial, |_| all_events(), 4_096)
                    .expect("all reachable GPU checkpoint states must preserve INV-S14");
                assert!(!report.truncated);
                assert!(
                    report.states_explored >= 10,
                    "expected full phase graph exploration, got {}",
                    report.states_explored
                );
            }
        }
    }

    #[test]
    fn pause_rollback_emits_exact_cuda_unlock_restore_and_preserves_quarantine() {
        // 1) Failure during cuda-checkpoint --action checkpoint -> must unlock CUDA + unfence.
        let s0 = GpuCheckpointState::new_running(1, false).expect("init");
        let s1 = GpuCheckpointFsm::step(&s0, &GpuCheckpointEvent::BeginPause).expect("begin");
        assert_eq!(s1.state.phase, GpuCheckpointPhase::Fenced);
        assert_eq!(
            s1.effects,
            vec![
                GpuCheckpointEffect::FenceEgress,
                GpuCheckpointEffect::LockCuda
            ]
        );
        let s2 = GpuCheckpointFsm::step(&s1.state, &GpuCheckpointEvent::CudaLockSucceeded)
            .expect("lock ok");
        assert_eq!(s2.state.phase, GpuCheckpointPhase::CudaLocked);
        let rb_locked =
            GpuCheckpointFsm::step(&s2.state, &GpuCheckpointEvent::CudaCheckpointFailed)
                .expect("rollback from CudaLocked");
        assert_eq!(rb_locked.state.phase, GpuCheckpointPhase::Running);
        assert_eq!(rb_locked.state.held_gpu_slots, 1);
        assert_eq!(
            rb_locked.effects,
            vec![
                GpuCheckpointEffect::UnlockCuda,
                GpuCheckpointEffect::UnfenceEgress
            ]
        );

        // 2) Failure during runsc checkpoint -> must restore CUDA + unlock CUDA + keep quarantine!
        let sq0 = GpuCheckpointState::new_running(2, true).expect("init quarantined");
        let sq1 = GpuCheckpointFsm::step(&sq0, &GpuCheckpointEvent::BeginPause).expect("begin");
        assert_eq!(sq1.effects, vec![GpuCheckpointEffect::LockCuda]);
        let sq2 = GpuCheckpointFsm::step(&sq1.state, &GpuCheckpointEvent::CudaLockSucceeded)
            .expect("lock");
        let sq3 = GpuCheckpointFsm::step(&sq2.state, &GpuCheckpointEvent::CudaCheckpointSucceeded)
            .expect("cp");
        let rb_cp =
            GpuCheckpointFsm::step(&sq3.state, &GpuCheckpointEvent::ContainerCheckpointFailed)
                .expect("rollback from CudaCheckpointed");
        assert_eq!(rb_cp.state.phase, GpuCheckpointPhase::Running);
        assert_eq!(rb_cp.state.held_gpu_slots, 2);
        assert_eq!(
            rb_cp.state.quarantine,
            EgressQuarantineMode::PreExistingQuarantine
        );
        assert_eq!(
            rb_cp.effects,
            vec![
                GpuCheckpointEffect::RestoreCuda,
                GpuCheckpointEffect::UnlockCuda
            ]
        );
    }

    #[test]
    fn full_scale_to_zero_and_restore_failure_never_leaks_gpu_slots() {
        let s0 = GpuCheckpointState::new_running(1, false).expect("init");
        let s1 = GpuCheckpointFsm::step(&s0, &GpuCheckpointEvent::BeginPause).unwrap();
        let s2 = GpuCheckpointFsm::step(&s1.state, &GpuCheckpointEvent::CudaLockSucceeded).unwrap();
        let s3 = GpuCheckpointFsm::step(&s2.state, &GpuCheckpointEvent::CudaCheckpointSucceeded)
            .unwrap();
        let s4 =
            GpuCheckpointFsm::step(&s3.state, &GpuCheckpointEvent::ContainerCheckpointSucceeded)
                .unwrap();
        let paused =
            GpuCheckpointFsm::step(&s4.state, &GpuCheckpointEvent::GpuSlotsReleased).unwrap();
        assert!(paused.state.is_gpu_released());
        assert_eq!(paused.state.held_gpu_slots, 0);

        // Incompatible restore target fails closed without allocating any GPU slot.
        assert_eq!(
            GpuCheckpointFsm::step(
                &paused.state,
                &GpuCheckpointEvent::BeginRestore {
                    compat_ok: false,
                    gpu_slots_available: true,
                }
            ),
            Err(GpuCheckpointError::IncompatibleGpuTarget)
        );

        // Restore failure after GPU slot allocation releases GPU slot immediately.
        let r1 = GpuCheckpointFsm::step(
            &paused.state,
            &GpuCheckpointEvent::BeginRestore {
                compat_ok: true,
                gpu_slots_available: true,
            },
        )
        .unwrap();
        assert_eq!(r1.state.held_gpu_slots, 1);
        let r_fail =
            GpuCheckpointFsm::step(&r1.state, &GpuCheckpointEvent::RunscRestoreFailed).unwrap();
        assert_eq!(r_fail.state.phase, GpuCheckpointPhase::PausedGpuReleased);
        assert_eq!(r_fail.state.held_gpu_slots, 0);
        assert_eq!(r_fail.effects, vec![GpuCheckpointEffect::ReleaseGpuSlots]);

        // Full happy-path restore completes to Running.
        let r1 = GpuCheckpointFsm::step(
            &paused.state,
            &GpuCheckpointEvent::BeginRestore {
                compat_ok: true,
                gpu_slots_available: true,
            },
        )
        .unwrap();
        let r2 =
            GpuCheckpointFsm::step(&r1.state, &GpuCheckpointEvent::RunscRestoreSucceeded).unwrap();
        let r3 =
            GpuCheckpointFsm::step(&r2.state, &GpuCheckpointEvent::CudaRestoreSucceeded).unwrap();
        let r4 =
            GpuCheckpointFsm::step(&r3.state, &GpuCheckpointEvent::CudaUnlockSucceeded).unwrap();
        assert_eq!(r4.state.phase, GpuCheckpointPhase::Running);
        assert_eq!(r4.state.held_gpu_slots, 1);
        assert!(!r4.state.is_cuda_locked());
    }

    #[test]
    fn negative_anti_vacuity_catches_paused_gpu_leak() {
        let leaked = GpuCheckpointState {
            phase: GpuCheckpointPhase::PausedGpuReleased,
            required_gpu_slots: 1,
            held_gpu_slots: 1,
            quarantine: EgressQuarantineMode::Open,
            checkpoint_image: CheckpointImageStatus::Committed,
        };
        assert!(GpuCheckpointFsm::check_invariants(&leaked).is_err());
    }

    #[test]
    fn gpu_arch_and_driver_parsing_and_fail_closed_compat_matching() {
        assert_eq!(normalize_gpu_arch("8.9").as_deref(), Some("sm_89"));
        assert_eq!(normalize_gpu_arch("9.0").as_deref(), Some("sm_90"));
        assert_eq!(normalize_gpu_arch("SM_80").as_deref(), Some("sm_80"));
        assert_eq!(normalize_gpu_arch("compute_90").as_deref(), Some("sm_90"));
        assert_eq!(normalize_gpu_arch("10.0").as_deref(), Some("sm_100"));
        assert!(normalize_gpu_arch("").is_none());
        assert!(normalize_gpu_arch("0.0").is_none());
        assert!(normalize_gpu_arch("invalid").is_none());

        let drv550 = NvidiaDriverVersion::parse("550.54.15").expect("550.54.15");
        assert!(drv550.supports_cuda_checkpoint());
        assert!(drv550.satisfies_checkpoint(550, 54));
        assert!(!drv550.satisfies_checkpoint(550, 90));
        let drv555 = NvidiaDriverVersion::parse("555.42").expect("555.42");
        assert!(drv555.satisfies_checkpoint(550, 90));
        let drv535 = NvidiaDriverVersion::parse("535.129.03").expect("535");
        assert!(!drv535.supports_cuda_checkpoint());
        assert!(!drv535.satisfies_checkpoint(550, 54));

        let cp = GpuCheckpointCompatSpec::from_raw("550.54.15", "8.9", 16_384, 1)
            .expect("valid gpu checkpoint compat");
        assert_eq!(cp.gpu_arch, "sm_89");

        let ok_node = GpuNodeCompatCandidate {
            has_gpu_memory_checkpoint_cap: true,
            cuda_checkpoint_available: true,
            driver_version: Some("550.54.15".to_owned()),
            gpu_arch: Some("sm_89".to_owned()),
            gpu_vram_mib: 24_576,
            available_gpus: 1,
        };
        assert_eq!(evaluate_gpu_checkpoint_compat(&cp, &ok_node), Ok(()));

        // Newer minor/major driver succeeds.
        let mut newer_driver = ok_node.clone();
        newer_driver.driver_version = Some("550.90.07".to_owned());
        assert_eq!(evaluate_gpu_checkpoint_compat(&cp, &newer_driver), Ok(()));

        // Older minor driver fails closed.
        let mut older_minor = ok_node.clone();
        older_minor.driver_version = Some("550.40.07".to_owned());
        assert!(matches!(
            evaluate_gpu_checkpoint_compat(&cp, &older_minor),
            Err(GpuCompatMismatch::NodeDriverTooOld { .. })
        ));

        // Driver < 550 fails closed.
        let mut older_major = ok_node.clone();
        older_major.driver_version = Some("535.129.03".to_owned());
        assert!(matches!(
            evaluate_gpu_checkpoint_compat(&cp, &older_major),
            Err(GpuCompatMismatch::NodeDriverTooOld { .. })
        ));

        // Architecture mismatch (`sm_89` vs `sm_90` or `sm_80`) fails closed.
        let mut wrong_arch = ok_node.clone();
        wrong_arch.gpu_arch = Some("sm_90".to_owned());
        assert_eq!(
            evaluate_gpu_checkpoint_compat(&cp, &wrong_arch),
            Err(GpuCompatMismatch::GpuArchMismatch {
                required: "sm_89".to_owned(),
                actual: "sm_90".to_owned(),
            })
        );

        // Insufficient VRAM fails closed.
        let mut low_vram = ok_node.clone();
        low_vram.gpu_vram_mib = 12_288;
        assert_eq!(
            evaluate_gpu_checkpoint_compat(&cp, &low_vram),
            Err(GpuCompatMismatch::InsufficientVram {
                required_mib: 16_384,
                available_mib: 12_288,
            })
        );

        // Missing GpuMemoryCheckpoint capability fails closed.
        let mut no_cap = ok_node.clone();
        no_cap.has_gpu_memory_checkpoint_cap = false;
        assert_eq!(
            evaluate_gpu_checkpoint_compat(&cp, &no_cap),
            Err(GpuCompatMismatch::MissingGpuMemoryCheckpointCapability)
        );

        // Insufficient free GPU slots fails closed.
        let mut no_slots = ok_node;
        no_slots.available_gpus = 0;
        assert_eq!(
            evaluate_gpu_checkpoint_compat(&cp, &no_slots),
            Err(GpuCompatMismatch::InsufficientGpuSlots {
                required: 1,
                available: 0,
            })
        );
    }
}
