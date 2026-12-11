//! Pure Sans-I/O state machine & fail-closed security validators for ADR-024
//! Phase 4 isolated `BuildKit` microVMs, zero-credential `mabox-vfs`
//! `ObjectStore` caches, and opaque no-host-mount `/dev/vdc` ingestion
//! (`INV-S29`, `INV-L16`, `formal/ilvm/buildkit_sandbox.ilvm`).

use crate::fsm::{BfsReport, BfsViolation, PureStateMachine, StepOutcome, bfs_verify};

/// Ext4 superblock magic (`0xEF53`, little-endian) located at byte offset
/// `1024 + 0x38 = 1080` of any valid ext4 block device.
pub const EXT4_SUPERBLOCK_MAGIC: u16 = 0xEF53;
/// Byte offset of the 16-bit ext4 superblock magic field.
pub const EXT4_SUPERBLOCK_MAGIC_OFFSET: usize = 1024 + 56;
/// Byte offset of `s_log_block_size` (`u32` LE; block size = `1024 << s_log_block_size`).
pub const EXT4_LOG_BLOCK_SIZE_OFFSET: usize = 1024 + 24;
/// Byte offset of `s_feature_compat` (`u32` LE; bit `0x0004` = `EXT4_FEATURE_COMPAT_HAS_JOURNAL`).
pub const EXT4_FEATURE_COMPAT_OFFSET: usize = 1024 + 92;
/// `EXT4_FEATURE_COMPAT_HAS_JOURNAL` flag bit.
pub const EXT4_FEATURE_COMPAT_HAS_JOURNAL: u32 = 0x0004;

/// Summary extracted strictly in userspace from the first 2 KiB of an opaque
/// `/dev/vdc` image produced by an untrusted `BuildKit` VM (host NEVER calls
/// `mount(2)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Ext4SuperblockSummary {
    pub block_size_bytes: u32,
    pub has_journal: bool,
}

/// Errors returned by fail-closed `BuildKit` security validators.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum BuildkitSecurityError {
    EmptyTenantOrTemplate,
    InvalidCachePrefix(String),
    CloudCredentialsForbiddenInBuildVm,
    ImdsMustRemainBlocked,
    RunStepCacheIsolationRequired,
    HostMountForbidden,
    HeaderTooShort { actual: usize },
    InvalidExt4Magic { actual: u16 },
    UnsupportedExt4BlockSize { log_block_size: u32 },
}

/// Validates that a `BuildKit` `MountKind::ObjectStore` cache prefix is strictly
/// scoped under `build-cache/<sanitized_tenant>/<sanitized_template_id>/` with
/// zero path traversal (`..`, NUL, leading slash) (`INV-S29`).
///
/// # Errors
///
/// Returns [`BuildkitSecurityError`] fail-closed if the prefix violates tenant
/// scoping or contains traversal segments.
pub fn validate_buildkit_cache_prefix(
    sanitized_tenant: &str,
    sanitized_template_id: &str,
    prefix: &str,
) -> Result<(), BuildkitSecurityError> {
    if sanitized_tenant.is_empty() || sanitized_template_id.is_empty() {
        return Err(BuildkitSecurityError::EmptyTenantOrTemplate);
    }
    if prefix.starts_with('/')
        || prefix.contains('\0')
        || prefix.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(BuildkitSecurityError::InvalidCachePrefix(prefix.to_owned()));
    }
    let expected = format!("build-cache/{sanitized_tenant}/{sanitized_template_id}/");
    if prefix != expected {
        return Err(BuildkitSecurityError::InvalidCachePrefix(format!(
            "expected {expected}, got {prefix}"
        )));
    }
    Ok(())
}

/// Validates an untrusted ext4 image header strictly in userspace without
/// mounting it on the host kernel (`INV-S29`).
///
/// # Errors
///
/// Returns [`BuildkitSecurityError`] if `header` is shorter than 2 KiB, lacks
/// `0xEF53` at offset 1080, or advertises an unsupported block size.
pub fn validate_untrusted_ext4_superblock_header(
    header: &[u8],
) -> Result<Ext4SuperblockSummary, BuildkitSecurityError> {
    if header.len() < 2048 {
        return Err(BuildkitSecurityError::HeaderTooShort {
            actual: header.len(),
        });
    }
    let magic = u16::from_le_bytes([
        header[EXT4_SUPERBLOCK_MAGIC_OFFSET],
        header[EXT4_SUPERBLOCK_MAGIC_OFFSET + 1],
    ]);
    if magic != EXT4_SUPERBLOCK_MAGIC {
        return Err(BuildkitSecurityError::InvalidExt4Magic { actual: magic });
    }
    let log_block_size = u32::from_le_bytes([
        header[EXT4_LOG_BLOCK_SIZE_OFFSET],
        header[EXT4_LOG_BLOCK_SIZE_OFFSET + 1],
        header[EXT4_LOG_BLOCK_SIZE_OFFSET + 2],
        header[EXT4_LOG_BLOCK_SIZE_OFFSET + 3],
    ]);
    if log_block_size > 6 {
        return Err(BuildkitSecurityError::UnsupportedExt4BlockSize { log_block_size });
    }
    let block_size_bytes = 1024_u32 << log_block_size;
    let feature_compat = u32::from_le_bytes([
        header[EXT4_FEATURE_COMPAT_OFFSET],
        header[EXT4_FEATURE_COMPAT_OFFSET + 1],
        header[EXT4_FEATURE_COMPAT_OFFSET + 2],
        header[EXT4_FEATURE_COMPAT_OFFSET + 3],
    ]);
    let has_journal = (feature_compat & EXT4_FEATURE_COMPAT_HAS_JOURNAL) != 0;
    Ok(Ext4SuperblockSummary {
        block_size_bytes,
        has_journal,
    })
}

/// Phase of an isolated `BuildKit` template build session.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum BuildkitPhase {
    Idle,
    Provisioned,
    RunningBuildkit,
    IngestingOpaque,
    Committed,
    Failed,
}

/// Pure Sans-I/O state mirroring `formal/ilvm/buildkit_sandbox.ilvm`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BuildkitSandboxState {
    pub phase: BuildkitPhase,
    pub prefix_tenant_valid: bool,
    pub imds_blocked: bool,
    pub run_step_isolated: bool,
    pub vfs_cache_attached: bool,
    pub vdc_attached: bool,
    pub ext4_magic_valid: bool,
    pub cas_ingested: bool,
    pub host_mounted_vdc: bool,
    pub vm_has_cloud_creds: bool,
}

impl Default for BuildkitSandboxState {
    fn default() -> Self {
        Self {
            phase: BuildkitPhase::Idle,
            prefix_tenant_valid: false,
            imds_blocked: true,
            run_step_isolated: true,
            vfs_cache_attached: false,
            vdc_attached: false,
            ext4_magic_valid: false,
            cas_ingested: false,
            host_mounted_vdc: false,
            vm_has_cloud_creds: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum BuildkitSandboxEvent {
    ValidateTenantCachePrefix,
    ProvisionSandbox,
    StartBuildctl,
    BeginOpaqueIngest,
    VerifyExt4MagicUserspace,
    CommitOpaqueCas,
    AbortAndCleanup,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum BuildkitSandboxEffect {
    AttachZeroCredVfsCacheAndVdc,
    LaunchBuildctlInSandbox,
    DetachVfsCacheAndReadOpaqueVdc,
    CommitCasAndReleaseVdc,
    ReleaseAllBuildResources,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum BuildkitSandboxError {
    InvalidPhase,
    SecurityPreconditionFailed,
}

pub struct BuildkitSandboxFsm;

impl PureStateMachine for BuildkitSandboxFsm {
    type State = BuildkitSandboxState;
    type Event = BuildkitSandboxEvent;
    type Effect = BuildkitSandboxEffect;
    type Error = BuildkitSandboxError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match *event {
            BuildkitSandboxEvent::ValidateTenantCachePrefix => {
                if state.phase != BuildkitPhase::Idle || state.prefix_tenant_valid {
                    return Err(BuildkitSandboxError::InvalidPhase);
                }
                next.prefix_tenant_valid = true;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            BuildkitSandboxEvent::ProvisionSandbox => {
                if state.phase != BuildkitPhase::Idle {
                    return Err(BuildkitSandboxError::InvalidPhase);
                }
                if !state.prefix_tenant_valid
                    || !state.imds_blocked
                    || !state.run_step_isolated
                    || state.vm_has_cloud_creds
                {
                    return Err(BuildkitSandboxError::SecurityPreconditionFailed);
                }
                next.phase = BuildkitPhase::Provisioned;
                next.vfs_cache_attached = true;
                next.vdc_attached = true;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![BuildkitSandboxEffect::AttachZeroCredVfsCacheAndVdc],
                })
            }
            BuildkitSandboxEvent::StartBuildctl => {
                if state.phase != BuildkitPhase::Provisioned {
                    return Err(BuildkitSandboxError::InvalidPhase);
                }
                if !state.vfs_cache_attached
                    || !state.vdc_attached
                    || !state.imds_blocked
                    || !state.run_step_isolated
                {
                    return Err(BuildkitSandboxError::SecurityPreconditionFailed);
                }
                next.phase = BuildkitPhase::RunningBuildkit;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![BuildkitSandboxEffect::LaunchBuildctlInSandbox],
                })
            }
            BuildkitSandboxEvent::BeginOpaqueIngest => {
                if state.phase != BuildkitPhase::RunningBuildkit {
                    return Err(BuildkitSandboxError::InvalidPhase);
                }
                if !state.vdc_attached || state.host_mounted_vdc {
                    return Err(BuildkitSandboxError::SecurityPreconditionFailed);
                }
                next.phase = BuildkitPhase::IngestingOpaque;
                next.vfs_cache_attached = false;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![BuildkitSandboxEffect::DetachVfsCacheAndReadOpaqueVdc],
                })
            }
            BuildkitSandboxEvent::VerifyExt4MagicUserspace => {
                if state.phase != BuildkitPhase::IngestingOpaque || state.ext4_magic_valid {
                    return Err(BuildkitSandboxError::InvalidPhase);
                }
                next.ext4_magic_valid = true;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            BuildkitSandboxEvent::CommitOpaqueCas => {
                if state.phase != BuildkitPhase::IngestingOpaque {
                    return Err(BuildkitSandboxError::InvalidPhase);
                }
                if !state.ext4_magic_valid || state.host_mounted_vdc {
                    return Err(BuildkitSandboxError::SecurityPreconditionFailed);
                }
                next.cas_ingested = true;
                next.vdc_attached = false;
                next.vfs_cache_attached = false;
                next.phase = BuildkitPhase::Committed;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![BuildkitSandboxEffect::CommitCasAndReleaseVdc],
                })
            }
            BuildkitSandboxEvent::AbortAndCleanup => {
                if !matches!(
                    state.phase,
                    BuildkitPhase::Provisioned
                        | BuildkitPhase::RunningBuildkit
                        | BuildkitPhase::IngestingOpaque
                ) {
                    return Err(BuildkitSandboxError::InvalidPhase);
                }
                next.vdc_attached = false;
                next.vfs_cache_attached = false;
                next.phase = BuildkitPhase::Failed;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![BuildkitSandboxEffect::ReleaseAllBuildResources],
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.host_mounted_vdc {
            return Err("INV-S29 violated: host kernel must never mount untrusted /dev/vdc");
        }
        if state.vm_has_cloud_creds {
            return Err("INV-S29 violated: BuildKit VM must never hold cloud credentials");
        }
        if state.vfs_cache_attached
            && (!state.prefix_tenant_valid || !state.imds_blocked || !state.run_step_isolated)
        {
            return Err(
                "INV-S29 violated: VFS cache attached without tenant prefix / IMDS / RUN isolation",
            );
        }
        if state.ext4_magic_valid
            && !matches!(
                state.phase,
                BuildkitPhase::IngestingOpaque | BuildkitPhase::Committed | BuildkitPhase::Failed
            )
        {
            return Err("INV-S29 violated: ext4 magic validated outside ingest phase");
        }
        if state.phase == BuildkitPhase::Committed
            && (!state.cas_ingested
                || !state.ext4_magic_valid
                || state.vdc_attached
                || state.vfs_cache_attached)
        {
            return Err("INV-S29 violated: Committed state leaked resources or skipped ingest");
        }
        if state.phase == BuildkitPhase::Failed && (state.vdc_attached || state.vfs_cache_attached)
        {
            return Err("INV-S29 violated: Failed state leaked /dev/vdc or VFS cache mount");
        }
        Ok(())
    }
}

/// Exhaustively verifies [`BuildkitSandboxFsm`] over all reachable states.
///
/// # Errors
///
/// Returns [`BfsViolation`] if any reachable state violates `INV-S29`.
pub fn verify_buildkit_sandbox_bfs() -> Result<BfsReport, BfsViolation<BuildkitSandboxEvent>> {
    bfs_verify::<BuildkitSandboxFsm, _>(
        BuildkitSandboxState::default(),
        |_| {
            vec![
                BuildkitSandboxEvent::ValidateTenantCachePrefix,
                BuildkitSandboxEvent::ProvisionSandbox,
                BuildkitSandboxEvent::StartBuildctl,
                BuildkitSandboxEvent::BeginOpaqueIngest,
                BuildkitSandboxEvent::VerifyExt4MagicUserspace,
                BuildkitSandboxEvent::CommitOpaqueCas,
                BuildkitSandboxEvent::AbortAndCleanup,
            ]
        },
        512,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_bfs_buildkit_sandbox_and_security_validators() {
        let report = verify_buildkit_sandbox_bfs().expect("BFS invariants hold");
        assert!(
            report.states_explored >= 6,
            "expected >= 6 states, got {}",
            report.states_explored
        );

        assert!(
            validate_buildkit_cache_prefix("acme", "py-api", "build-cache/acme/py-api/").is_ok()
        );
        assert!(
            validate_buildkit_cache_prefix("acme", "py-api", "build-cache/other/py-api/").is_err()
        );
        assert!(
            validate_buildkit_cache_prefix("acme", "py-api", "build-cache/acme/../other/").is_err()
        );

        let mut header = vec![0_u8; 2048];
        header[EXT4_SUPERBLOCK_MAGIC_OFFSET..EXT4_SUPERBLOCK_MAGIC_OFFSET + 2]
            .copy_from_slice(&EXT4_SUPERBLOCK_MAGIC.to_le_bytes());
        header[EXT4_LOG_BLOCK_SIZE_OFFSET..EXT4_LOG_BLOCK_SIZE_OFFSET + 4]
            .copy_from_slice(&2_u32.to_le_bytes()); // 4096 B blocks
        let summary = validate_untrusted_ext4_superblock_header(&header).expect("valid ext4");
        assert_eq!(summary.block_size_bytes, 4096);
        assert!(!summary.has_journal);

        // Corrupt magic must fail closed.
        header[EXT4_SUPERBLOCK_MAGIC_OFFSET] ^= 0xff;
        assert!(validate_untrusted_ext4_superblock_header(&header).is_err());

        // Negative anti-vacuity checks.
        let bad_host_mount = BuildkitSandboxState {
            host_mounted_vdc: true,
            ..BuildkitSandboxState::default()
        };
        assert!(BuildkitSandboxFsm::check_invariants(&bad_host_mount).is_err());

        let bad_creds = BuildkitSandboxState {
            vm_has_cloud_creds: true,
            ..BuildkitSandboxState::default()
        };
        assert!(BuildkitSandboxFsm::check_invariants(&bad_creds).is_err());
    }
}
