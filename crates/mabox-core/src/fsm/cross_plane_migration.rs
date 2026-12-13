//! Pure Sans-I/O Cross-Control-Plane Same-Architecture Migration FSM
//! (Issue #243, `INV-S32`, `INV-L19`, `INV-SEC11`, mirrors
//! `formal/ilvm/cross_plane_migration.ilvm`).

use std::fmt;

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// Requested migration transfer mode.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MigrationTransferMode {
    /// Automatically negotiate `Memory` when `same_arch && same_hypervisor`
    /// supports live memory snapshots, otherwise `Disk` when `same_arch`.
    #[default]
    Auto,
    /// Full live memory + disk migration (requires `same_arch && same_hypervisor`).
    Memory,
    /// Portable disk-only migration (`RestoreMode::Disk`, requires `same_arch`).
    Disk,
}

impl MigrationTransferMode {
    /// Parses a CLI or query string (`auto`, `memory`, `disk`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "memory" | "mem" => Some(Self::Memory),
            "disk" => Some(Self::Disk),
            _ => None,
        }
    }

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Memory => "memory",
            Self::Disk => "disk",
        }
    }
}

/// Concrete negotiated migration mode after capability checks pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedMigrationMode {
    Memory,
    Disk,
}

impl ResolvedMigrationMode {
    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Disk => "disk",
        }
    }
}

/// Normalized runtime/hypervisor family advertised by a control plane.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MigrationRuntimeKind {
    Firecracker,
    AppleVz,
    LinuxNs,
    Wsl,
    Container,
    InMemory,
}

impl MigrationRuntimeKind {
    /// Parses a runtime kind identifier from `/v1/migration/capabilities`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "firecracker" | "kvm" => Some(Self::Firecracker),
            "apple-vz" | "apple_vz" | "vz" => Some(Self::AppleVz),
            "linux-ns" | "linux_ns" => Some(Self::LinuxNs),
            "wsl" | "wsl2" => Some(Self::Wsl),
            "container" | "crun" | "gvisor" => Some(Self::Container),
            "in-memory" | "in_memory" | "memory" => Some(Self::InMemory),
            _ => None,
        }
    }

    /// Canonical kebab-case runtime identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Firecracker => "firecracker",
            Self::AppleVz => "apple-vz",
            Self::LinuxNs => "linux-ns",
            Self::Wsl => "wsl",
            Self::Container => "container",
            Self::InMemory => "in-memory",
        }
    }

    /// Returns true if this runtime supports portable memory snapshot bundles
    /// between identical hypervisor instances.
    #[must_use]
    pub const fn supports_memory_migration(self) -> bool {
        matches!(self, Self::Firecracker | Self::AppleVz | Self::InMemory)
    }
}

/// Normalizes CPU architecture aliases (`aarch64`/`arm64`, `x86_64`/`amd64`).
#[must_use]
pub fn normalize_migration_arch(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "aarch64" | "arm64" => "aarch64",
        "x86_64" | "amd64" => "x86_64",
        _ => "unknown",
    }
}

/// Deterministic fail-closed errors returned by cross-plane migration checks
/// and [`CrossPlaneMigrationFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CrossPlaneMigrationError {
    UnknownArchitecture,
    CrossArchitectureUnsupported,
    CrossHypervisorMemoryUnsupported,
    InvalidPhase,
    PayloadNotVerified,
    SplitBrainBlocked,
    CutoverAlreadyCommitted,
}

impl fmt::Display for CrossPlaneMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownArchitecture => {
                f.write_str("cross-plane migration requires recognized CPU architecture (aarch64 or x86_64)")
            }
            Self::CrossArchitectureUnsupported => {
                f.write_str("cross-architecture block/memory migration fails closed (source and target CPU architectures must match)")
            }
            Self::CrossHypervisorMemoryUnsupported => {
                f.write_str("memory migration requires identical source and target hypervisor runtimes (use --mode disk for cross-hypervisor same-arch migration)")
            }
            Self::InvalidPhase => f.write_str("invalid cross-plane migration phase transition"),
            Self::PayloadNotVerified => {
                f.write_str("cannot hydrate target before sparse payload passes SHA-256 verification")
            }
            Self::SplitBrainBlocked => {
                f.write_str("blocked migration transition that would violate single-writer exclusivity")
            }
            Self::CutoverAlreadyCommitted => {
                f.write_str("cannot roll back after cross-plane cutover has committed")
            }
        }
    }
}

impl std::error::Error for CrossPlaneMigrationError {}

/// Pure fail-closed compatibility gate (`INV-SEC11`, `INV-S32`).
///
/// - Rejects unknown or mismatched CPU architectures (`aarch64 != x86_64`).
/// - Rejects explicit [`MigrationTransferMode::Memory`] across different
///   hypervisors or runtimes lacking memory snapshots.
/// - Under [`MigrationTransferMode::Auto`], selects `Memory` iff
///   `same_arch && same_hypervisor && supports_memory_migration()`, otherwise
///   `Disk`.
///
/// # Errors
///
/// Returns [`CrossPlaneMigrationError`] fail-closed if the migration pair is
/// incompatible.
pub fn evaluate_migration_compat(
    src_arch: &str,
    dst_arch: &str,
    src_runtime: MigrationRuntimeKind,
    dst_runtime: MigrationRuntimeKind,
    requested: MigrationTransferMode,
) -> Result<ResolvedMigrationMode, CrossPlaneMigrationError> {
    let norm_src = normalize_migration_arch(src_arch);
    let norm_dst = normalize_migration_arch(dst_arch);
    if norm_src == "unknown" || norm_dst == "unknown" {
        return Err(CrossPlaneMigrationError::UnknownArchitecture);
    }
    if norm_src != norm_dst {
        return Err(CrossPlaneMigrationError::CrossArchitectureUnsupported);
    }
    let same_hv = src_runtime == dst_runtime && src_runtime.supports_memory_migration();
    match requested {
        MigrationTransferMode::Disk => Ok(ResolvedMigrationMode::Disk),
        MigrationTransferMode::Memory => {
            if same_hv {
                Ok(ResolvedMigrationMode::Memory)
            } else {
                Err(CrossPlaneMigrationError::CrossHypervisorMemoryUnsupported)
            }
        }
        MigrationTransferMode::Auto => {
            if same_hv {
                Ok(ResolvedMigrationMode::Memory)
            } else {
                Ok(ResolvedMigrationMode::Disk)
            }
        }
    }
}

/// Authoritative lifecycle phase of a cross-control-plane migration.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CrossPlaneMigrationPhase {
    #[default]
    SourceActive,
    SourceQuiesced,
    Transferred,
    TargetHydrated,
    CutoverCommitted,
    RolledBack,
}

/// Exclusive write-authority holder across the two control planes.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MigrationWriteAuthority {
    #[default]
    Source,
    QuiescedNone,
    Target,
}

/// Pure state mirroring `formal/ilvm/cross_plane_migration.ilvm`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct CrossPlaneMigrationState {
    pub phase: CrossPlaneMigrationPhase,
    pub writer: MigrationWriteAuthority,
    pub mode: Option<ResolvedMigrationMode>,
    pub same_arch: bool,
    pub same_hypervisor: bool,
    pub source_epoch: u64,
    pub payload_verified: bool,
    pub target_staged: bool,
}

impl CrossPlaneMigrationState {
    /// Creates an initial migration state for a `(same_arch, same_hypervisor)`
    /// control-plane pair with Source holding exclusive write authority.
    #[must_use]
    pub const fn new(same_arch: bool, same_hypervisor: bool) -> Self {
        Self {
            phase: CrossPlaneMigrationPhase::SourceActive,
            writer: MigrationWriteAuthority::Source,
            mode: None,
            same_arch,
            same_hypervisor,
            source_epoch: 1,
            payload_verified: false,
            target_staged: false,
        }
    }
}

/// Events accepted by [`CrossPlaneMigrationFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CrossPlaneMigrationEvent {
    QuiesceSource { mode: MigrationTransferMode },
    TransferVerifiedPayload,
    HydrateTarget,
    CommitCutoverFenceSource,
    RollbackToSource,
}

/// Pure effects emitted by [`CrossPlaneMigrationFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CrossPlaneMigrationEffect {
    PauseAndSnapshotSource { mode: ResolvedMigrationMode, epoch: u64 },
    StageVerifiedVolumesAndBundle,
    RestoreAndStartTarget { mode: ResolvedMigrationMode },
    FenceSourceAndCommit { epoch: u64 },
    PurgeTargetAndResumeSource { epoch: u64 },
}

/// Pure Sans-I/O state machine for cross-control-plane migration (`INV-S32`,
/// `INV-L19`, `INV-SEC11`).
pub struct CrossPlaneMigrationFsm;

impl PureStateMachine for CrossPlaneMigrationFsm {
    type State = CrossPlaneMigrationState;
    type Event = CrossPlaneMigrationEvent;
    type Effect = CrossPlaneMigrationEffect;
    type Error = CrossPlaneMigrationError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match *event {
            CrossPlaneMigrationEvent::QuiesceSource { mode } => {
                if state.phase != CrossPlaneMigrationPhase::SourceActive
                    || state.writer != MigrationWriteAuthority::Source
                {
                    return Err(CrossPlaneMigrationError::InvalidPhase);
                }
                if !state.same_arch {
                    return Err(CrossPlaneMigrationError::CrossArchitectureUnsupported);
                }
                let resolved = match mode {
                    MigrationTransferMode::Disk => ResolvedMigrationMode::Disk,
                    MigrationTransferMode::Memory => {
                        if state.same_hypervisor {
                            ResolvedMigrationMode::Memory
                        } else {
                            return Err(
                                CrossPlaneMigrationError::CrossHypervisorMemoryUnsupported,
                            );
                        }
                    }
                    MigrationTransferMode::Auto => {
                        if state.same_hypervisor {
                            ResolvedMigrationMode::Memory
                        } else {
                            ResolvedMigrationMode::Disk
                        }
                    }
                };
                let epoch = state.source_epoch.saturating_add(1);
                next.phase = CrossPlaneMigrationPhase::SourceQuiesced;
                next.writer = MigrationWriteAuthority::QuiescedNone;
                next.mode = Some(resolved);
                next.source_epoch = epoch;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![CrossPlaneMigrationEffect::PauseAndSnapshotSource {
                        mode: resolved,
                        epoch,
                    }],
                })
            }
            CrossPlaneMigrationEvent::TransferVerifiedPayload => {
                if state.phase != CrossPlaneMigrationPhase::SourceQuiesced
                    || state.writer != MigrationWriteAuthority::QuiescedNone
                {
                    return Err(CrossPlaneMigrationError::InvalidPhase);
                }
                next.phase = CrossPlaneMigrationPhase::Transferred;
                next.payload_verified = true;
                next.target_staged = true;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![CrossPlaneMigrationEffect::StageVerifiedVolumesAndBundle],
                })
            }
            CrossPlaneMigrationEvent::HydrateTarget => {
                if state.phase != CrossPlaneMigrationPhase::Transferred {
                    return Err(CrossPlaneMigrationError::InvalidPhase);
                }
                if state.writer != MigrationWriteAuthority::QuiescedNone {
                    return Err(CrossPlaneMigrationError::SplitBrainBlocked);
                }
                if !state.payload_verified || !state.target_staged {
                    return Err(CrossPlaneMigrationError::PayloadNotVerified);
                }
                let Some(mode) = state.mode else {
                    return Err(CrossPlaneMigrationError::InvalidPhase);
                };
                next.phase = CrossPlaneMigrationPhase::TargetHydrated;
                next.writer = MigrationWriteAuthority::Target;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![CrossPlaneMigrationEffect::RestoreAndStartTarget { mode }],
                })
            }
            CrossPlaneMigrationEvent::CommitCutoverFenceSource => {
                if state.phase != CrossPlaneMigrationPhase::TargetHydrated
                    || state.writer != MigrationWriteAuthority::Target
                {
                    return Err(CrossPlaneMigrationError::InvalidPhase);
                }
                let epoch = state.source_epoch.saturating_add(1);
                next.phase = CrossPlaneMigrationPhase::CutoverCommitted;
                next.source_epoch = epoch;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![CrossPlaneMigrationEffect::FenceSourceAndCommit { epoch }],
                })
            }
            CrossPlaneMigrationEvent::RollbackToSource => {
                if state.phase == CrossPlaneMigrationPhase::CutoverCommitted {
                    return Err(CrossPlaneMigrationError::CutoverAlreadyCommitted);
                }
                if !matches!(
                    state.phase,
                    CrossPlaneMigrationPhase::SourceQuiesced
                        | CrossPlaneMigrationPhase::Transferred
                ) || state.writer != MigrationWriteAuthority::QuiescedNone
                {
                    return Err(CrossPlaneMigrationError::SplitBrainBlocked);
                }
                let epoch = state.source_epoch.saturating_add(1);
                next.phase = CrossPlaneMigrationPhase::RolledBack;
                next.writer = MigrationWriteAuthority::Source;
                next.payload_verified = false;
                next.target_staged = false;
                next.source_epoch = epoch;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![CrossPlaneMigrationEffect::PurgeTargetAndResumeSource { epoch }],
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        match state.phase {
            CrossPlaneMigrationPhase::SourceActive => {
                if state.writer != MigrationWriteAuthority::Source {
                    return Err("INV-S32: SourceActive must hold Source write authority");
                }
            }
            CrossPlaneMigrationPhase::SourceQuiesced => {
                if state.writer != MigrationWriteAuthority::QuiescedNone || state.source_epoch < 2 {
                    return Err("INV-S32: SourceQuiesced must release write authority and advance epoch");
                }
            }
            CrossPlaneMigrationPhase::Transferred => {
                if state.writer != MigrationWriteAuthority::QuiescedNone
                    || !state.payload_verified
                    || !state.target_staged
                {
                    return Err("INV-S32: Transferred requires verified staged payload with zero active writers");
                }
            }
            CrossPlaneMigrationPhase::TargetHydrated => {
                if state.writer != MigrationWriteAuthority::Target
                    || !state.payload_verified
                    || !state.target_staged
                {
                    return Err("INV-S32: TargetHydrated requires verified payload and exclusive Target writer");
                }
            }
            CrossPlaneMigrationPhase::CutoverCommitted => {
                if state.writer != MigrationWriteAuthority::Target || state.source_epoch < 3 {
                    return Err("INV-S32: CutoverCommitted requires exclusive Target writer and fenced source epoch");
                }
            }
            CrossPlaneMigrationPhase::RolledBack => {
                if state.writer != MigrationWriteAuthority::Source || state.target_staged {
                    return Err("INV-S32: RolledBack must restore Source writer and purge target staging");
                }
            }
        }
        if let Some(mode) = state.mode {
            if !state.same_arch {
                return Err("INV-SEC11: cross-architecture migration mode admitted");
            }
            if mode == ResolvedMigrationMode::Memory && !state.same_hypervisor {
                return Err("INV-SEC11: cross-hypervisor memory migration mode admitted");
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
    fn exhaustive_bfs_cross_plane_migration_invariants() {
        let events = |_state: &CrossPlaneMigrationState| {
            vec![
                CrossPlaneMigrationEvent::QuiesceSource {
                    mode: MigrationTransferMode::Auto,
                },
                CrossPlaneMigrationEvent::QuiesceSource {
                    mode: MigrationTransferMode::Memory,
                },
                CrossPlaneMigrationEvent::QuiesceSource {
                    mode: MigrationTransferMode::Disk,
                },
                CrossPlaneMigrationEvent::TransferVerifiedPayload,
                CrossPlaneMigrationEvent::HydrateTarget,
                CrossPlaneMigrationEvent::CommitCutoverFenceSource,
                CrossPlaneMigrationEvent::RollbackToSource,
            ]
        };

        for (same_arch, same_hv, min_states) in [
            (true, true, 10usize),
            (true, false, 6usize),
            (false, false, 1usize),
        ] {
            let report = bfs_verify::<CrossPlaneMigrationFsm, _>(
                CrossPlaneMigrationState::new(same_arch, same_hv),
                events,
                1_000,
            )
            .expect("exhaustive BFS invariants hold");
            assert!(report.states_explored >= min_states);
        }
    }

    #[test]
    fn compat_gate_and_negative_anti_vacuity() {
        // Same-arch + same-hypervisor -> Memory under Auto & Memory.
        assert_eq!(
            evaluate_migration_compat(
                "arm64",
                "aarch64",
                MigrationRuntimeKind::AppleVz,
                MigrationRuntimeKind::AppleVz,
                MigrationTransferMode::Auto,
            ),
            Ok(ResolvedMigrationMode::Memory)
        );
        // Same-arch + cross-hypervisor (AppleVz arm64 -> Firecracker arm64):
        // Auto selects Disk, Memory fails closed.
        assert_eq!(
            evaluate_migration_compat(
                "aarch64",
                "arm64",
                MigrationRuntimeKind::AppleVz,
                MigrationRuntimeKind::Firecracker,
                MigrationTransferMode::Auto,
            ),
            Ok(ResolvedMigrationMode::Disk)
        );
        assert_eq!(
            evaluate_migration_compat(
                "aarch64",
                "aarch64",
                MigrationRuntimeKind::AppleVz,
                MigrationRuntimeKind::Firecracker,
                MigrationTransferMode::Memory,
            ),
            Err(CrossPlaneMigrationError::CrossHypervisorMemoryUnsupported)
        );
        // Cross-arch (arm64 -> x86_64) ALWAYS fails closed.
        assert_eq!(
            evaluate_migration_compat(
                "aarch64",
                "x86_64",
                MigrationRuntimeKind::AppleVz,
                MigrationRuntimeKind::Firecracker,
                MigrationTransferMode::Disk,
            ),
            Err(CrossPlaneMigrationError::CrossArchitectureUnsupported)
        );

        // Negative anti-vacuity: hydrated target without verified payload must fail check_invariants.
        let mut corrupt = CrossPlaneMigrationState::new(true, true);
        corrupt.phase = CrossPlaneMigrationPhase::TargetHydrated;
        corrupt.writer = MigrationWriteAuthority::Target;
        corrupt.payload_verified = false;
        assert!(CrossPlaneMigrationFsm::check_invariants(&corrupt).is_err());

        // Negative anti-vacuity: cross-hypervisor memory mode must fail check_invariants.
        let mut bad_mode = CrossPlaneMigrationState::new(true, false);
        bad_mode.mode = Some(ResolvedMigrationMode::Memory);
        assert!(CrossPlaneMigrationFsm::check_invariants(&bad_mode).is_err());
    }
}
