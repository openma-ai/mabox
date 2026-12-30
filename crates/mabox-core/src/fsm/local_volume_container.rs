//! Pure Sans-I/O Local Persistent RWO Volume, Apple VZ Exclusive Disk-Lock,
//! Blank-Disk Format Safety, and Fail-Closed Docker `HostConfig` FSM
//! (Issue #240, `INV-S38`, `INV-L25`, `INV-SEC10`, mirrors
//! `formal/ilvm/local_volume_and_container_lifecycle.ilvm`).

use std::fmt;

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// Security-relevant fields extracted from a Docker Engine API `HostConfig`
/// payload for fail-closed admission evaluation (`INV-SEC10`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct DockerHostConfigPosture {
    pub privileged: bool,
    pub network_mode: Option<String>,
    pub pid_mode: Option<String>,
    pub ipc_mode: Option<String>,
    pub uts_mode: Option<String>,
    pub has_host_devices: bool,
    pub binds_docker_socket: bool,
    pub requests_sys_admin_cap: bool,
}

/// Deterministic fail-closed rejection reason for unsupported Docker `HostConfig`
/// privilege escalation or host-namespace sharing options.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DockerHostConfigRejection {
    PrivilegedContainer,
    HostNetworkMode,
    HostPidMode,
    HostIpcMode,
    HostUtsMode,
    HostDevices,
    DockerInDockerSocketMount,
    SysAdminCapability,
}

impl fmt::Display for DockerHostConfigRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrivilegedContainer => {
                f.write_str("mabox docker-shim fails closed on HostConfig.Privileged=true")
            }
            Self::HostNetworkMode => {
                f.write_str("mabox docker-shim fails closed on HostConfig.NetworkMode=host")
            }
            Self::HostPidMode => {
                f.write_str("mabox docker-shim fails closed on HostConfig.PidMode=host")
            }
            Self::HostIpcMode => {
                f.write_str("mabox docker-shim fails closed on HostConfig.IpcMode=host")
            }
            Self::HostUtsMode => {
                f.write_str("mabox docker-shim fails closed on HostConfig.UTSMode=host")
            }
            Self::HostDevices => {
                f.write_str("mabox docker-shim fails closed on HostConfig.Devices passthrough")
            }
            Self::DockerInDockerSocketMount => {
                f.write_str("mabox docker-shim fails closed on Docker-in-Docker socket mounts")
            }
            Self::SysAdminCapability => {
                f.write_str("mabox docker-shim fails closed on CAP_SYS_ADMIN / ALL")
            }
        }
    }
}

impl std::error::Error for DockerHostConfigRejection {}

/// Evaluates a Docker container's `HostConfig` security posture fail-closed
/// (`INV-SEC10`).
///
/// # Errors
///
/// Returns a deterministic [`DockerHostConfigRejection`] if any privileged,
/// host-namespace, host-device, or Docker-in-Docker option is requested.
pub fn evaluate_docker_host_config_admission(
    posture: &DockerHostConfigPosture,
) -> Result<(), DockerHostConfigRejection> {
    if posture.privileged {
        return Err(DockerHostConfigRejection::PrivilegedContainer);
    }
    if posture
        .network_mode
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("host"))
    {
        return Err(DockerHostConfigRejection::HostNetworkMode);
    }
    if posture
        .pid_mode
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("host"))
    {
        return Err(DockerHostConfigRejection::HostPidMode);
    }
    if posture
        .ipc_mode
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("host"))
    {
        return Err(DockerHostConfigRejection::HostIpcMode);
    }
    if posture
        .uts_mode
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("host"))
    {
        return Err(DockerHostConfigRejection::HostUtsMode);
    }
    if posture.has_host_devices {
        return Err(DockerHostConfigRejection::HostDevices);
    }
    if posture.binds_docker_socket {
        return Err(DockerHostConfigRejection::DockerInDockerSocketMount);
    }
    if posture.requests_sys_admin_cap {
        return Err(DockerHostConfigRejection::SysAdminCapability);
    }
    Ok(())
}

/// Pure mount-first / blank-disk decision for guest persistent `ext4` block
/// volumes (`HW-240-VZ-2`, `INV-S38`).
///
/// `BusyBox` `blkid <dev>` exits `0` with empty stdout on an unformatted sparse
/// disk image. Guests MUST attempt `mount` first and ONLY format when the mount
/// failed, the volume is writable (`!read_only`), AND `blkid` reported empty
/// filesystem metadata (`!blkid_detected_fs`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum BlockVolumeMountAction {
    /// Existing filesystem mounted cleanly without formatting.
    KeepMounted,
    /// Blank writable sparse image: safe to run `mkfs.ext4` once and mount.
    FormatBlankExt4AndMount,
    /// Read-only mount of an unformatted/unmountable image: fail closed without writing.
    FailClosedReadOnly,
    /// Existing filesystem metadata was detected (`blkid` non-empty) yet mount
    /// failed: MUST fail closed and NEVER reformat user data.
    FailClosedPreserveExistingFilesystem,
}

/// Decides the safe mount/format action for a persistent block volume
/// (`INV-S38`: never reformat an existing filesystem or write to a read-only disk).
#[must_use]
pub const fn evaluate_block_volume_mount_action(
    read_only: bool,
    initial_mount_succeeded: bool,
    blkid_detected_fs: bool,
) -> BlockVolumeMountAction {
    if initial_mount_succeeded {
        return BlockVolumeMountAction::KeepMounted;
    }
    if read_only {
        return BlockVolumeMountAction::FailClosedReadOnly;
    }
    if blkid_detected_fs {
        return BlockVolumeMountAction::FailClosedPreserveExistingFilesystem;
    }
    BlockVolumeMountAction::FormatBlankExt4AndMount
}

/// Owner of a local persistent RWO volume and its exclusive Apple VZ disk lock.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LocalVolumeOwner {
    #[default]
    NoOwner,
    ContainerA,
    ContainerB,
}

/// Authoritative lifecycle phase of a local container backed by a microVM.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LocalContainerPhase {
    #[default]
    Absent,
    Created,
    Running,
    Stopping,
    Destroyed,
}

/// Pure state mirroring `formal/ilvm/local_volume_and_container_lifecycle.ilvm`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct LocalVolumeContainerState {
    pub vol_formatted: bool,
    pub vol_mounted: bool,
    pub vol_rwo_owner: LocalVolumeOwner,
    pub vz_disk_lock_owner: LocalVolumeOwner,
    pub a_phase: LocalContainerPhase,
    pub b_phase: LocalContainerPhase,
    pub a_rev: u64,
    pub b_rev: u64,
    pub a_acked_created: bool,
    pub a_acked_started: bool,
    pub a_acked_stopped: bool,
    pub b_acked_started: bool,
}

impl Default for LocalVolumeContainerState {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalVolumeContainerState {
    /// Creates an initial empty state with a fresh unformatted persistent volume.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            vol_formatted: false,
            vol_mounted: false,
            vol_rwo_owner: LocalVolumeOwner::NoOwner,
            vz_disk_lock_owner: LocalVolumeOwner::NoOwner,
            a_phase: LocalContainerPhase::Absent,
            b_phase: LocalContainerPhase::Absent,
            a_rev: 0,
            b_rev: 0,
            a_acked_created: false,
            a_acked_started: false,
            a_acked_stopped: false,
            b_acked_started: false,
        }
    }
}

/// Events accepted by [`LocalVolumeContainerFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum LocalVolumeContainerEvent {
    CreateContainerA { posture: DockerHostConfigPosture },
    StartContainerA,
    BeginStopA,
    DestroyContainerA { expected_revision: u64 },
    DetachVolumeA,
    AckStopA,
    StartRecreateContainerB { posture: DockerHostConfigPosture },
}

/// Pure effects emitted by [`LocalVolumeContainerFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum LocalVolumeContainerEffect {
    AdmitContainerA {
        revision: u64,
    },
    MountAndFormatBlankVolume {
        owner: LocalVolumeOwner,
    },
    MountExistingFormattedVolume {
        owner: LocalVolumeOwner,
    },
    ReleaseVzDiskLock {
        owner: LocalVolumeOwner,
        revision: u64,
    },
    DetachRwoVolume {
        owner: LocalVolumeOwner,
    },
    AckContainerStop {
        owner: LocalVolumeOwner,
    },
}

/// Deterministic errors rejected fail-closed by [`LocalVolumeContainerFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum LocalVolumeContainerError {
    HostConfigRejected(DockerHostConfigRejection),
    InvalidContainerPhase,
    StaleRevision { expected: u64, actual: u64 },
    VzDiskLockHeld,
    RwoVolumeStillAttached,
    VolumeNotFormattedForRecreate,
}

impl fmt::Display for LocalVolumeContainerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HostConfigRejected(err) => write!(f, "{err}"),
            Self::InvalidContainerPhase => f.write_str("invalid local container lifecycle phase"),
            Self::StaleRevision { expected, actual } => {
                write!(
                    f,
                    "stale container sandbox revision (expected {expected}, got {actual})"
                )
            }
            Self::VzDiskLockHeld => {
                f.write_str("exclusive Apple VZ disk attachment lock is still held")
            }
            Self::RwoVolumeStillAttached => {
                f.write_str("persistent RWO volume is still attached to another container")
            }
            Self::VolumeNotFormattedForRecreate => {
                f.write_str("recreate requires an already-formatted persistent volume")
            }
        }
    }
}

impl std::error::Error for LocalVolumeContainerError {}

/// Checks whether a Docker shim `stop` operation has satisfied the full
/// destroy-and-detach barrier before returning `204 No Content` (`HW-240-VZ-1`).
///
/// # Errors
///
/// Returns [`LocalVolumeContainerError`] if the sandbox destroy has not reached
/// a terminal phase, the expected revision was stale, or any attached RWO
/// volume remains undetached.
pub fn evaluate_stop_ack_barrier(
    sandbox_rev: u64,
    destroy_expected_rev: u64,
    destroy_terminal: bool,
    rwo_volume_detached: bool,
) -> Result<(), LocalVolumeContainerError> {
    if destroy_expected_rev != sandbox_rev {
        return Err(LocalVolumeContainerError::StaleRevision {
            expected: sandbox_rev,
            actual: destroy_expected_rev,
        });
    }
    if !destroy_terminal {
        return Err(LocalVolumeContainerError::VzDiskLockHeld);
    }
    if !rwo_volume_detached {
        return Err(LocalVolumeContainerError::RwoVolumeStillAttached);
    }
    Ok(())
}

/// Pure Sans-I/O state machine for local persistent RWO volume + container
/// lifecycle (`INV-S38`, `INV-L25`, `INV-SEC10`).
pub struct LocalVolumeContainerFsm;

impl PureStateMachine for LocalVolumeContainerFsm {
    type State = LocalVolumeContainerState;
    type Event = LocalVolumeContainerEvent;
    type Effect = LocalVolumeContainerEffect;
    type Error = LocalVolumeContainerError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match event {
            LocalVolumeContainerEvent::CreateContainerA { posture } => {
                evaluate_docker_host_config_admission(posture)
                    .map_err(LocalVolumeContainerError::HostConfigRejected)?;
                if state.a_phase != LocalContainerPhase::Absent {
                    return Err(LocalVolumeContainerError::InvalidContainerPhase);
                }
                next.a_phase = LocalContainerPhase::Created;
                next.a_rev = 1;
                next.a_acked_created = true;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![LocalVolumeContainerEffect::AdmitContainerA { revision: 1 }],
                })
            }
            LocalVolumeContainerEvent::StartContainerA => {
                if state.a_phase != LocalContainerPhase::Created {
                    return Err(LocalVolumeContainerError::InvalidContainerPhase);
                }
                if state.vz_disk_lock_owner != LocalVolumeOwner::NoOwner {
                    return Err(LocalVolumeContainerError::VzDiskLockHeld);
                }
                if state.vol_rwo_owner != LocalVolumeOwner::NoOwner {
                    return Err(LocalVolumeContainerError::RwoVolumeStillAttached);
                }
                let action = evaluate_block_volume_mount_action(
                    false,
                    state.vol_formatted,
                    state.vol_formatted,
                );
                let effect = match action {
                    BlockVolumeMountAction::FormatBlankExt4AndMount => {
                        next.vol_formatted = true;
                        LocalVolumeContainerEffect::MountAndFormatBlankVolume {
                            owner: LocalVolumeOwner::ContainerA,
                        }
                    }
                    BlockVolumeMountAction::KeepMounted => {
                        LocalVolumeContainerEffect::MountExistingFormattedVolume {
                            owner: LocalVolumeOwner::ContainerA,
                        }
                    }
                    BlockVolumeMountAction::FailClosedReadOnly
                    | BlockVolumeMountAction::FailClosedPreserveExistingFilesystem => {
                        return Err(LocalVolumeContainerError::InvalidContainerPhase);
                    }
                };
                next.vol_rwo_owner = LocalVolumeOwner::ContainerA;
                next.vz_disk_lock_owner = LocalVolumeOwner::ContainerA;
                next.vol_mounted = true;
                next.a_phase = LocalContainerPhase::Running;
                next.a_rev = 2;
                next.a_acked_started = true;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![effect],
                })
            }
            LocalVolumeContainerEvent::BeginStopA => {
                if state.a_phase != LocalContainerPhase::Running {
                    return Err(LocalVolumeContainerError::InvalidContainerPhase);
                }
                next.a_phase = LocalContainerPhase::Stopping;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            LocalVolumeContainerEvent::DestroyContainerA { expected_revision } => {
                if state.a_phase != LocalContainerPhase::Stopping {
                    return Err(LocalVolumeContainerError::InvalidContainerPhase);
                }
                if *expected_revision != state.a_rev {
                    return Err(LocalVolumeContainerError::StaleRevision {
                        expected: state.a_rev,
                        actual: *expected_revision,
                    });
                }
                let next_rev = state.a_rev.saturating_add(1);
                next.vol_mounted = false;
                next.vz_disk_lock_owner = LocalVolumeOwner::NoOwner;
                next.a_phase = LocalContainerPhase::Destroyed;
                next.a_rev = next_rev;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![LocalVolumeContainerEffect::ReleaseVzDiskLock {
                        owner: LocalVolumeOwner::ContainerA,
                        revision: next_rev,
                    }],
                })
            }
            LocalVolumeContainerEvent::DetachVolumeA => {
                if state.a_phase != LocalContainerPhase::Destroyed {
                    return Err(LocalVolumeContainerError::InvalidContainerPhase);
                }
                if state.vz_disk_lock_owner != LocalVolumeOwner::NoOwner {
                    return Err(LocalVolumeContainerError::VzDiskLockHeld);
                }
                if state.vol_rwo_owner != LocalVolumeOwner::ContainerA {
                    return Err(LocalVolumeContainerError::RwoVolumeStillAttached);
                }
                next.vol_rwo_owner = LocalVolumeOwner::NoOwner;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![LocalVolumeContainerEffect::DetachRwoVolume {
                        owner: LocalVolumeOwner::ContainerA,
                    }],
                })
            }
            LocalVolumeContainerEvent::AckStopA => {
                evaluate_stop_ack_barrier(
                    3,
                    state.a_rev,
                    state.a_phase == LocalContainerPhase::Destroyed
                        && state.vz_disk_lock_owner != LocalVolumeOwner::ContainerA,
                    state.vol_rwo_owner != LocalVolumeOwner::ContainerA,
                )?;
                next.a_acked_stopped = true;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![LocalVolumeContainerEffect::AckContainerStop {
                        owner: LocalVolumeOwner::ContainerA,
                    }],
                })
            }
            LocalVolumeContainerEvent::StartRecreateContainerB { posture } => {
                evaluate_docker_host_config_admission(posture)
                    .map_err(LocalVolumeContainerError::HostConfigRejected)?;
                if state.b_phase != LocalContainerPhase::Absent
                    || state.a_phase != LocalContainerPhase::Destroyed
                {
                    return Err(LocalVolumeContainerError::InvalidContainerPhase);
                }
                if state.vz_disk_lock_owner != LocalVolumeOwner::NoOwner {
                    return Err(LocalVolumeContainerError::VzDiskLockHeld);
                }
                if state.vol_rwo_owner != LocalVolumeOwner::NoOwner {
                    return Err(LocalVolumeContainerError::RwoVolumeStillAttached);
                }
                if !state.vol_formatted {
                    return Err(LocalVolumeContainerError::VolumeNotFormattedForRecreate);
                }
                next.vol_rwo_owner = LocalVolumeOwner::ContainerB;
                next.vz_disk_lock_owner = LocalVolumeOwner::ContainerB;
                next.vol_mounted = true;
                next.b_phase = LocalContainerPhase::Running;
                next.b_rev = 1;
                next.b_acked_started = true;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![LocalVolumeContainerEffect::MountExistingFormattedVolume {
                        owner: LocalVolumeOwner::ContainerB,
                    }],
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.a_phase == LocalContainerPhase::Running
            && state.b_phase == LocalContainerPhase::Running
        {
            return Err(
                "INV-S38: ContainerA and ContainerB cannot run concurrently on one RWO disk",
            );
        }
        if state.vz_disk_lock_owner == LocalVolumeOwner::ContainerA
            && (state.vol_rwo_owner != LocalVolumeOwner::ContainerA
                || !matches!(
                    state.a_phase,
                    LocalContainerPhase::Running | LocalContainerPhase::Stopping
                ))
        {
            return Err("INV-S38: ContainerA holds VZ disk lock without active RWO ownership");
        }
        if state.vz_disk_lock_owner == LocalVolumeOwner::ContainerB
            && (state.vol_rwo_owner != LocalVolumeOwner::ContainerB
                || state.b_phase != LocalContainerPhase::Running)
        {
            return Err("INV-S38: ContainerB holds VZ disk lock without active RWO ownership");
        }
        if state.vol_mounted
            && (!state.vol_formatted || state.vz_disk_lock_owner == LocalVolumeOwner::NoOwner)
        {
            return Err("INV-S38: mounted volume must be formatted and hold an active disk lock");
        }
        if state.a_phase == LocalContainerPhase::Destroyed && !state.vol_formatted {
            return Err("INV-S38: destroyed container A must preserve formatted volume state");
        }
        // Note: `a_phase == Destroyed` already implies `vz_disk_lock_owner != ContainerA` via the
        // lock-ownership invariant above.
        if state.a_acked_stopped
            && (state.a_phase != LocalContainerPhase::Destroyed
                || state.a_rev != 3
                || state.vol_rwo_owner == LocalVolumeOwner::ContainerA)
        {
            return Err(
                "INV-S38: stop ack requires authoritative destroy, VZ lock release, and RWO detach",
            );
        }
        // Note: `vz_disk_lock_owner == ContainerB` implies `b_phase == Running` &
        // `vol_rwo_owner == ContainerB`, and `vol_mounted` implies `vol_formatted` via the
        // invariants above.
        if state.b_acked_started
            && (state.vz_disk_lock_owner != LocalVolumeOwner::ContainerB || !state.vol_mounted)
        {
            return Err(
                "INV-S38: recreate start ack requires ContainerB running on preserved volume",
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn exhaustive_bfs_local_volume_container_lifecycle_invariants() {
        let safe = DockerHostConfigPosture::default();
        let privileged = DockerHostConfigPosture {
            privileged: true,
            ..DockerHostConfigPosture::default()
        };
        let host_net = DockerHostConfigPosture {
            network_mode: Some("host".to_owned()),
            ..DockerHostConfigPosture::default()
        };

        let report = bfs_verify::<LocalVolumeContainerFsm, _>(
            LocalVolumeContainerState::new(),
            |_state| {
                vec![
                    LocalVolumeContainerEvent::CreateContainerA {
                        posture: safe.clone(),
                    },
                    LocalVolumeContainerEvent::CreateContainerA {
                        posture: privileged.clone(),
                    },
                    LocalVolumeContainerEvent::CreateContainerA {
                        posture: host_net.clone(),
                    },
                    LocalVolumeContainerEvent::StartContainerA,
                    LocalVolumeContainerEvent::BeginStopA,
                    LocalVolumeContainerEvent::DestroyContainerA {
                        expected_revision: 1,
                    },
                    LocalVolumeContainerEvent::DestroyContainerA {
                        expected_revision: 2,
                    },
                    LocalVolumeContainerEvent::DetachVolumeA,
                    LocalVolumeContainerEvent::AckStopA,
                    LocalVolumeContainerEvent::StartRecreateContainerB {
                        posture: safe.clone(),
                    },
                    LocalVolumeContainerEvent::StartRecreateContainerB {
                        posture: privileged.clone(),
                    },
                ]
            },
            1_000,
        )
        .expect("exhaustive BFS invariants hold");
        assert!(report.states_explored >= 7);
    }

    #[test]
    fn negative_anti_vacuity_and_hw_240_vz_regressions() {
        // HW-240-VZ-1: stale revision (1 != 2) or undetached RWO volume must fail stop ack barrier.
        assert_eq!(
            evaluate_stop_ack_barrier(2, 1, true, true),
            Err(LocalVolumeContainerError::StaleRevision {
                expected: 2,
                actual: 1
            })
        );
        assert_eq!(
            evaluate_stop_ack_barrier(3, 3, false, true),
            Err(LocalVolumeContainerError::VzDiskLockHeld)
        );
        assert_eq!(
            evaluate_stop_ack_barrier(3, 3, true, false),
            Err(LocalVolumeContainerError::RwoVolumeStillAttached)
        );
        assert!(evaluate_stop_ack_barrier(3, 3, true, true).is_ok());

        // HW-240-VZ-2: BusyBox blkid blank-disk vs existing-fs mount-first safety.
        assert_eq!(
            evaluate_block_volume_mount_action(false, true, true),
            BlockVolumeMountAction::KeepMounted
        );
        assert_eq!(
            evaluate_block_volume_mount_action(false, false, false),
            BlockVolumeMountAction::FormatBlankExt4AndMount
        );
        assert_eq!(
            evaluate_block_volume_mount_action(false, false, true),
            BlockVolumeMountAction::FailClosedPreserveExistingFilesystem
        );
        assert_eq!(
            evaluate_block_volume_mount_action(true, false, false),
            BlockVolumeMountAction::FailClosedReadOnly
        );

        // INV-SEC10: fail-closed Docker HostConfig admission across all escape vectors.
        for bad in [
            DockerHostConfigPosture {
                privileged: true,
                ..DockerHostConfigPosture::default()
            },
            DockerHostConfigPosture {
                network_mode: Some("host".to_owned()),
                ..DockerHostConfigPosture::default()
            },
            DockerHostConfigPosture {
                pid_mode: Some("host".to_owned()),
                ..DockerHostConfigPosture::default()
            },
            DockerHostConfigPosture {
                ipc_mode: Some("host".to_owned()),
                ..DockerHostConfigPosture::default()
            },
            DockerHostConfigPosture {
                uts_mode: Some("host".to_owned()),
                ..DockerHostConfigPosture::default()
            },
            DockerHostConfigPosture {
                has_host_devices: true,
                ..DockerHostConfigPosture::default()
            },
            DockerHostConfigPosture {
                binds_docker_socket: true,
                ..DockerHostConfigPosture::default()
            },
            DockerHostConfigPosture {
                requests_sys_admin_cap: true,
                ..DockerHostConfigPosture::default()
            },
        ] {
            assert!(evaluate_docker_host_config_admission(&bad).is_err());
        }

        // Anti-vacuity: corrupted stop-ack with held VZ lock must fail check_invariants.
        let mut corrupt = LocalVolumeContainerState::new();
        corrupt.a_phase = LocalContainerPhase::Stopping;
        corrupt.a_rev = 2;
        corrupt.vol_rwo_owner = LocalVolumeOwner::ContainerA;
        corrupt.vz_disk_lock_owner = LocalVolumeOwner::ContainerA;
        corrupt.a_acked_stopped = true;
        assert!(LocalVolumeContainerFsm::check_invariants(&corrupt).is_err());
    }

    #[test]
    fn step_guards_and_single_condition_invariants_are_strict() {
        // DestroyContainerA stale revision vs exact revision
        let stopping = LocalVolumeContainerState {
            a_phase: LocalContainerPhase::Stopping,
            a_rev: 2,
            vol_rwo_owner: LocalVolumeOwner::ContainerA,
            vz_disk_lock_owner: LocalVolumeOwner::ContainerA,
            vol_formatted: true,
            vol_mounted: true,
            ..LocalVolumeContainerState::new()
        };
        assert_eq!(
            LocalVolumeContainerFsm::step(
                &stopping,
                &LocalVolumeContainerEvent::DestroyContainerA {
                    expected_revision: 1,
                },
            ),
            Err(LocalVolumeContainerError::StaleRevision {
                expected: 2,
                actual: 1,
            })
        );
        let destroyed = LocalVolumeContainerFsm::step(
            &stopping,
            &LocalVolumeContainerEvent::DestroyContainerA {
                expected_revision: 2,
            },
        )
        .expect("matching revision destroys A")
        .state;
        assert_eq!(destroyed.a_phase, LocalContainerPhase::Destroyed);

        // AckStopA checks a_phase == Destroyed, vz_disk_lock_owner != A, vol_rwo_owner != A
        let ready_ack = LocalVolumeContainerState {
            a_phase: LocalContainerPhase::Destroyed,
            a_rev: 3,
            vol_rwo_owner: LocalVolumeOwner::NoOwner,
            vz_disk_lock_owner: LocalVolumeOwner::NoOwner,
            vol_formatted: true,
            ..LocalVolumeContainerState::new()
        };
        assert!(
            LocalVolumeContainerFsm::step(&ready_ack, &LocalVolumeContainerEvent::AckStopA).is_ok()
        );
        let mut bad = ready_ack.clone();
        bad.a_phase = LocalContainerPhase::Stopping;
        assert_eq!(
            LocalVolumeContainerFsm::step(&bad, &LocalVolumeContainerEvent::AckStopA),
            Err(LocalVolumeContainerError::VzDiskLockHeld)
        );
        let mut bad = ready_ack.clone();
        bad.vz_disk_lock_owner = LocalVolumeOwner::ContainerA;
        assert_eq!(
            LocalVolumeContainerFsm::step(&bad, &LocalVolumeContainerEvent::AckStopA),
            Err(LocalVolumeContainerError::VzDiskLockHeld)
        );
        let mut bad = ready_ack.clone();
        bad.vol_rwo_owner = LocalVolumeOwner::ContainerA;
        assert_eq!(
            LocalVolumeContainerFsm::step(&bad, &LocalVolumeContainerEvent::AckStopA),
            Err(LocalVolumeContainerError::RwoVolumeStillAttached)
        );

        // StartRecreateContainerB single-guard checks
    }

    #[test]
    fn start_recreate_container_b_guards_are_strict() {
        let safe = DockerHostConfigPosture::default();
        let ready_ack = LocalVolumeContainerState {
            a_phase: LocalContainerPhase::Destroyed,
            a_rev: 3,
            vol_rwo_owner: LocalVolumeOwner::NoOwner,
            vz_disk_lock_owner: LocalVolumeOwner::NoOwner,
            vol_formatted: true,
            ..LocalVolumeContainerState::new()
        };
        assert!(
            LocalVolumeContainerFsm::step(
                &ready_ack,
                &LocalVolumeContainerEvent::StartRecreateContainerB {
                    posture: safe.clone(),
                },
            )
            .is_ok()
        );
        let mut bad = ready_ack.clone();
        bad.b_phase = LocalContainerPhase::Running;
        assert_eq!(
            LocalVolumeContainerFsm::step(
                &bad,
                &LocalVolumeContainerEvent::StartRecreateContainerB {
                    posture: safe.clone(),
                },
            ),
            Err(LocalVolumeContainerError::InvalidContainerPhase)
        );
        let mut bad = ready_ack.clone();
        bad.a_phase = LocalContainerPhase::Stopping;
        assert_eq!(
            LocalVolumeContainerFsm::step(
                &bad,
                &LocalVolumeContainerEvent::StartRecreateContainerB {
                    posture: safe.clone(),
                },
            ),
            Err(LocalVolumeContainerError::InvalidContainerPhase)
        );
        let mut bad = ready_ack.clone();
        bad.vz_disk_lock_owner = LocalVolumeOwner::ContainerA;
        assert_eq!(
            LocalVolumeContainerFsm::step(
                &bad,
                &LocalVolumeContainerEvent::StartRecreateContainerB {
                    posture: safe.clone(),
                },
            ),
            Err(LocalVolumeContainerError::VzDiskLockHeld)
        );
        let mut bad = ready_ack.clone();
        bad.vol_rwo_owner = LocalVolumeOwner::ContainerA;
        assert_eq!(
            LocalVolumeContainerFsm::step(
                &bad,
                &LocalVolumeContainerEvent::StartRecreateContainerB {
                    posture: safe.clone(),
                },
            ),
            Err(LocalVolumeContainerError::RwoVolumeStillAttached)
        );
        let mut bad = ready_ack;
        bad.vol_formatted = false;
        assert_eq!(
            LocalVolumeContainerFsm::step(
                &bad,
                &LocalVolumeContainerEvent::StartRecreateContainerB { posture: safe },
            ),
            Err(LocalVolumeContainerError::VolumeNotFormattedForRecreate)
        );
    }

    #[test]
    fn single_condition_invariants_are_strict() {
        let stopping = LocalVolumeContainerState {
            a_phase: LocalContainerPhase::Stopping,
            a_rev: 2,
            vol_rwo_owner: LocalVolumeOwner::ContainerA,
            vz_disk_lock_owner: LocalVolumeOwner::ContainerA,
            vol_formatted: true,
            vol_mounted: true,
            ..LocalVolumeContainerState::new()
        };
        let ready_ack = LocalVolumeContainerState {
            a_phase: LocalContainerPhase::Destroyed,
            a_rev: 3,
            vol_rwo_owner: LocalVolumeOwner::NoOwner,
            vz_disk_lock_owner: LocalVolumeOwner::NoOwner,
            vol_formatted: true,
            ..LocalVolumeContainerState::new()
        };

        // Single-condition check_invariants assertions
        let mut s = stopping.clone();
        s.a_phase = LocalContainerPhase::Destroyed;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());
        let mut s = stopping.clone();
        s.vol_rwo_owner = LocalVolumeOwner::NoOwner;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());

        let running_b = LocalVolumeContainerState {
            a_phase: LocalContainerPhase::Destroyed,
            a_rev: 3,
            a_acked_stopped: true,
            b_phase: LocalContainerPhase::Running,
            b_rev: 1,
            b_acked_started: true,
            vol_rwo_owner: LocalVolumeOwner::ContainerB,
            vz_disk_lock_owner: LocalVolumeOwner::ContainerB,
            vol_formatted: true,
            vol_mounted: true,
            ..LocalVolumeContainerState::new()
        };
        assert!(LocalVolumeContainerFsm::check_invariants(&running_b).is_ok());

        let mut s = running_b.clone();
        s.b_acked_started = false;
        s.b_phase = LocalContainerPhase::Absent;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());
        let mut s = running_b.clone();
        s.b_acked_started = false;
        s.vol_rwo_owner = LocalVolumeOwner::NoOwner;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());

        // vol_mounted single-condition checks
        let mut s = stopping.clone();
        s.vol_formatted = false;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());
        let mut s = ready_ack.clone();
        s.vol_mounted = true;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());

        // a_acked_stopped single-condition checks (flip 1 of 4 at a time)
        let acked_a = LocalVolumeContainerState {
            a_acked_stopped: true,
            ..ready_ack
        };
        assert!(LocalVolumeContainerFsm::check_invariants(&acked_a).is_ok());
        let mut s = acked_a.clone();
        s.a_phase = LocalContainerPhase::Stopping;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());
        let mut s = acked_a.clone();
        s.a_rev = 2;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());
        let mut s = acked_a.clone();
        s.vz_disk_lock_owner = LocalVolumeOwner::ContainerA;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());
        let mut s = acked_a;
        s.vol_rwo_owner = LocalVolumeOwner::ContainerA;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());

        // b_acked_started single-condition checks (flip 1 of 5 at a time)
        let mut s = running_b.clone();
        s.b_phase = LocalContainerPhase::Absent;
        s.vz_disk_lock_owner = LocalVolumeOwner::NoOwner;
        s.vol_mounted = false;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());
        let mut s = running_b.clone();
        s.vol_rwo_owner = LocalVolumeOwner::NoOwner;
        s.vz_disk_lock_owner = LocalVolumeOwner::NoOwner;
        s.vol_mounted = false;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());
        let mut s = running_b.clone();
        s.vz_disk_lock_owner = LocalVolumeOwner::NoOwner;
        s.vol_mounted = false;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());
        let mut s = running_b.clone();
        s.vol_formatted = false;
        s.vol_mounted = false;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());
        let mut s = running_b;
        s.vol_mounted = false;
        assert!(LocalVolumeContainerFsm::check_invariants(&s).is_err());
    }
}
