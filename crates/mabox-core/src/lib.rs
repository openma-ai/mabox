//! Stable domain types shared by the mabox control plane and node agent.

pub mod cache;
pub mod fsm;
pub mod isolation;
pub mod preflight;
pub mod promote;
pub mod stdio;

pub use cache::{SharedNvmeCacheBudget, hrw_chunk_score, hrw_score, rank_cache_nodes_hrw};
pub use fsm::postgres_ha::{AntiAffinityEnforcement, AntiAffinityPolicy, TopologyDomain};
pub use fsm::tunnel::{
    ConnectionParkingConfig, ConnectionParkingMode, DEFAULT_IDLE_PARK_TIMEOUT_MS,
    DEFAULT_MAX_WAKE_BUFFER_BYTES, DEFAULT_RESUME_SESSION_HEADER, MAX_ALLOWED_WAKE_BUFFER_BYTES,
};
pub use fsm::vfs::{NvmeCacheDomain, NvmeCachePoolState};
pub use isolation::{
    IsolationClass, IsolationRequirement, IsolationUpgradePolicy, MAX_CPU_MILLICORES,
    MIN_CPU_MILLICORES, RuntimeCapability, default_micro_vm_capabilities, driver_version_satisfies,
    effective_cpu_millicores, normalize_isolation_classes, normalize_runtime_capabilities,
    parse_allowed_cloud_isolation_classes,
};
pub use promote::{
    BundleEntryDisposition, DEFAULT_MAX_DISTILL_ASSETS_BYTES, DEFAULT_MAX_DISTILL_BUNDLE_BYTES,
    DEFAULT_OUTPUT_MANIFEST_PATH, DEFAULT_SMOKE_CHECK_TIMEOUT_MS, DistilledIsolateArtifact,
    MAX_OUTPUT_MANIFEST_BYTES, MAX_PROMOTE_ROUTES, MAX_SMOKE_CHECK_TIMEOUT_MS,
    MIN_SMOKE_CHECK_TIMEOUT_MS, ManifestValidationError, OUTPUT_MANIFEST_SCHEMA_VERSION,
    OutputManifest, OutputRuntime, PromoteMode, PromotePlanError, PromoteRoute, PromoteRouteTarget,
    SmokeCheckMode, SmokeCheckReport, compute_promote_traffic_split, is_os_metadata_junk,
    parse_output_manifest_json, validate_bundle_entry_path, validate_manifest_path,
    validate_wasm_entry_bytes, validate_workerd_bundle_static,
};

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Parses Linux `/proc/self/status` text for the `VmRSS:` line and converts
/// its KiB value into exact bytes. Pure Sans-I/O helper shared across daemons.
#[must_use]
pub fn parse_proc_status_vm_rss_bytes(status: &str) -> Option<u64> {
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("VmRSS:") else {
            continue;
        };
        let mut tokens = rest.split_whitespace();
        let raw_val = tokens.next()?.parse::<u64>().ok()?;
        let unit = tokens.next().unwrap_or("kB");
        let mult = if unit.eq_ignore_ascii_case("kb") {
            1024_u64
        } else if unit.eq_ignore_ascii_case("mb") {
            1024_u64 * 1024
        } else {
            1_u64
        };
        return Some(raw_val.saturating_mul(mult));
    }
    None
}
/// Stable identifier for one sandbox instance.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SandboxId(String);

impl SandboxId {
    /// Creates an identifier after rejecting empty or whitespace-only values.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidSandboxId`] when the value is empty or contains only
    /// whitespace.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidSandboxId> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(InvalidSandboxId);
        }
        Ok(Self(value))
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SandboxId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Returned when a sandbox identifier has no usable value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidSandboxId;

impl fmt::Display for InvalidSandboxId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("sandbox id must not be empty")
    }
}

impl std::error::Error for InvalidSandboxId {}

/// Lifecycle states exposed by the first public runtime contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum SandboxState {
    Creating,
    /// Zero-compute whole-rootfs dormant state (ADR-014 Decision 4): `0` vCPU,
    /// `0` guest RAM, host-served read/write over rootfs + `dormant_upper/`.
    Dormant,
    Running,
    Paused,
    Stopping,
    Stopped,
    Failed,
}

/// Classification of checkpoint payload captured for a sandbox.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointKind {
    /// Full VM memory + device state + writable disk state (`Pause` / `Snapshot`).
    #[default]
    FullMemoryAndDisk,
    /// Crash-consistent disk-only checkpoint captured without pausing or
    /// fencing the running sandbox (`LiveDiskSnapshot`).
    DiskOnly,
}

impl CheckpointKind {
    /// Returns `true` when this checkpoint is [`Self::FullMemoryAndDisk`].
    #[must_use]
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub const fn is_full_memory_and_disk(&self) -> bool {
        matches!(self, Self::FullMemoryAndDisk)
    }

    /// Returns `true` when this checkpoint is [`Self::DiskOnly`].
    #[must_use]
    #[allow(clippy::trivially_copy_pass_by_ref)]
    pub const fn is_disk_only(&self) -> bool {
        matches!(self, Self::DiskOnly)
    }

    /// Stable lowercase wire/SQL representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullMemoryAndDisk => "full_memory_and_disk",
            Self::DiskOnly => "disk_only",
        }
    }
}

impl SandboxState {
    /// Returns whether a lifecycle transition is valid for this state machine.
    ///
    /// Note that `Paused -> Dormant` is strictly forbidden because a `Paused`
    /// sandbox owns live guest RAM pages in its checkpoint.
    #[must_use]
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Creating, Self::Dormant | Self::Running | Self::Failed)
                | (
                    Self::Dormant | Self::Paused,
                    Self::Running | Self::Stopping | Self::Failed
                )
                | (
                    Self::Running,
                    Self::Dormant | Self::Paused | Self::Stopping | Self::Failed
                )
                | (Self::Stopping, Self::Stopped | Self::Failed)
                | (Self::Failed, Self::Stopping | Self::Stopped)
        )
    }
}

/// Requested resource and lifecycle parameters for one sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxSpec {
    pub image_ref: String,
    pub vcpu_count: u8,
    pub memory_mib: u32,
    pub hard_ttl: Option<Duration>,
    pub lease_ttl: Option<Duration>,
    pub renewal_window: Duration,
}

impl SandboxSpec {
    /// Validates the parameters that are independent of a runtime backend.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidSandboxSpec`] when the image reference, CPU count,
    /// memory size, or hard TTL is invalid.
    pub fn validate(&self) -> Result<(), InvalidSandboxSpec> {
        if self.image_ref.trim().is_empty() {
            return Err(InvalidSandboxSpec::MissingImageRef);
        }
        if self.vcpu_count == 0 {
            return Err(InvalidSandboxSpec::ZeroVcpus);
        }
        if self.memory_mib == 0 {
            return Err(InvalidSandboxSpec::ZeroMemory);
        }
        if self.hard_ttl.is_some_and(|ttl| ttl.is_zero()) {
            return Err(InvalidSandboxSpec::ZeroHardTtl);
        }
        if self.lease_ttl.is_some_and(|ttl| ttl.is_zero()) {
            return Err(InvalidSandboxSpec::ZeroLeaseTtl);
        }
        if self.renewal_window.is_zero() {
            return Err(InvalidSandboxSpec::ZeroRenewalWindow);
        }
        if self
            .lease_ttl
            .zip(self.hard_ttl)
            .is_some_and(|(lease_ttl, hard_ttl)| lease_ttl > hard_ttl)
        {
            return Err(InvalidSandboxSpec::LeaseExceedsHardTtl);
        }
        if self
            .lease_ttl
            .is_some_and(|lease_ttl| self.renewal_window > lease_ttl)
        {
            return Err(InvalidSandboxSpec::RenewalWindowExceedsLease);
        }
        if self
            .lease_ttl
            .or(self.hard_ttl)
            .is_some_and(|ttl| self.renewal_window > ttl)
        {
            return Err(InvalidSandboxSpec::RenewalWindowExceedsLease);
        }
        Ok(())
    }
}

/// Returned when a sandbox specification cannot be accepted by the control plane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidSandboxSpec {
    MissingImageRef,
    ZeroVcpus,
    ZeroMemory,
    ZeroHardTtl,
    ZeroLeaseTtl,
    ZeroRenewalWindow,
    LeaseExceedsHardTtl,
    RenewalWindowExceedsLease,
}

impl fmt::Display for InvalidSandboxSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::MissingImageRef => "image reference must not be empty",
            Self::ZeroVcpus => "vcpu count must be greater than zero",
            Self::ZeroMemory => "memory must be greater than zero",
            Self::ZeroHardTtl => "hard ttl must be greater than zero",
            Self::ZeroLeaseTtl => "lease ttl must be greater than zero",
            Self::ZeroRenewalWindow => "renewal window must be greater than zero",
            Self::LeaseExceedsHardTtl => "lease ttl cannot exceed hard ttl",
            Self::RenewalWindowExceedsLease => "renewal window cannot exceed lease ttl",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for InvalidSandboxSpec {}

#[cfg(test)]
mod tests {
    use super::{SandboxId, SandboxSpec, SandboxState};
    use std::time::Duration;

    #[test]
    fn rejects_empty_ids() {
        assert!(SandboxId::new("  ").is_err());
    }

    #[test]
    fn validates_runtime_independent_spec_fields() {
        let spec = SandboxSpec {
            image_ref: "oci://example/base".to_owned(),
            vcpu_count: 2,
            memory_mib: 512,
            hard_ttl: Some(Duration::from_secs(60)),
            lease_ttl: Some(Duration::from_secs(30)),
            renewal_window: Duration::from_secs(10),
        };

        assert!(spec.validate().is_ok());
    }

    #[test]
    fn lifecycle_does_not_resume_a_stopped_sandbox() {
        assert!(!SandboxState::Stopped.can_transition_to(SandboxState::Running));
        assert!(SandboxState::Paused.can_transition_to(SandboxState::Running));
    }

    #[test]
    fn dormant_state_transitions_forbid_paused_to_dormant() {
        assert!(SandboxState::Creating.can_transition_to(SandboxState::Dormant));
        assert!(SandboxState::Dormant.can_transition_to(SandboxState::Running));
        assert!(SandboxState::Dormant.can_transition_to(SandboxState::Stopping));
        assert!(SandboxState::Dormant.can_transition_to(SandboxState::Failed));
        assert!(SandboxState::Running.can_transition_to(SandboxState::Dormant));

        // ADR-014 invariant: Paused owns dirty RAM pages and must never
        // transition directly to Dormant.
        assert!(!SandboxState::Paused.can_transition_to(SandboxState::Dormant));
        assert!(!SandboxState::Dormant.can_transition_to(SandboxState::Paused));
        assert!(!SandboxState::Stopped.can_transition_to(SandboxState::Dormant));
    }

    #[test]
    fn failed_state_allows_reaping_but_forbids_direct_resume() {
        assert!(SandboxState::Failed.can_transition_to(SandboxState::Stopping));
        assert!(SandboxState::Failed.can_transition_to(SandboxState::Stopped));
        assert!(!SandboxState::Failed.can_transition_to(SandboxState::Running));
        assert!(!SandboxState::Failed.can_transition_to(SandboxState::Paused));
        assert!(!SandboxState::Failed.can_transition_to(SandboxState::Dormant));
        assert!(!SandboxState::Stopped.can_transition_to(SandboxState::Stopping));
        assert!(!SandboxState::Stopped.can_transition_to(SandboxState::Failed));
    }

    #[test]
    fn rejects_lease_longer_than_hard_ttl() {
        let spec = SandboxSpec {
            image_ref: "oci://example/base".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: Some(Duration::from_secs(10)),
            lease_ttl: Some(Duration::from_secs(20)),
            renewal_window: Duration::from_secs(5),
        };

        assert_eq!(
            spec.validate(),
            Err(super::InvalidSandboxSpec::LeaseExceedsHardTtl)
        );
    }
}
