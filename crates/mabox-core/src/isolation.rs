//! First-class isolation tiers, orthogonal runtime capabilities, and fail-closed
//! auto-upgrade matching rules (ADR-014).

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Minimum valid sub-core CPU request in millicores (`0.05` vCPU).
pub const MIN_CPU_MILLICORES: u32 = 50;
/// Maximum valid CPU request in millicores (`256` vCPU).
pub const MAX_CPU_MILLICORES: u32 = 256_000;

/// Ordered isolation tiers supported by the `mabox` compute fabric.
///
/// Ordering reflects security boundary strength (`Isolate < Container <
/// UserKernel < MicroVm < DedicatedVm`). Schedulers strictly enforce fail-closed
/// placement: a workload requiring `min_class` can NEVER be silently downgraded
/// onto a weaker isolation tier.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IsolationClass {
    /// L0: Language/bytecode software sandbox (`wasmtime` WASI-HTTP or
    /// tenant-isolated `workerd`). Sub-5ms cold start, no arbitrary POSIX ABI.
    Isolate = 10,
    /// L1: Daemonless Linux native container (`crun` / `LinuxNamespaceRuntime`
    /// with cgroup v2 + seccomp + overlayfs/reflink). Shares host kernel;
    /// strictly gated to single-tenant or trusted internal clusters.
    Container = 20,
    /// L2: User-space kernel sandbox (`gVisor` `runsc`, optional `--nvproxy`
    /// NVIDIA GPU passthrough). Multi-tenant isolation without `/dev/kvm`.
    UserKernel = 30,
    /// L3: Hardware-virtualized microVM (`Firecracker` / `AppleVz`). Default
    /// production isolation tier with independent guest kernel and snapshot fork.
    #[default]
    MicroVm = 40,
    /// L4: Reserved for dedicated physical-core / bare-metal or VFIO VMs.
    DedicatedVm = 50,
}

impl IsolationClass {
    /// Canonical lowercase `snake_case` wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Isolate => "isolate",
            Self::Container => "container",
            Self::UserKernel => "user_kernel",
            Self::MicroVm => "micro_vm",
            Self::DedicatedVm => "dedicated_vm",
        }
    }

    /// Parses a string selector (accepting common hyphenated aliases).
    ///
    /// # Errors
    ///
    /// Returns an actionable error string when the selector is unrecognized.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "isolate" | "wasm" | "l0" => Ok(Self::Isolate),
            "container" | "linux_ns" | "linux-ns" | "crun" | "l1" => Ok(Self::Container),
            "user_kernel" | "user-kernel" | "gvisor" | "runsc" | "l2" => Ok(Self::UserKernel),
            "micro_vm" | "micro-vm" | "microvm" | "firecracker" | "vm" | "l3" => Ok(Self::MicroVm),
            "dedicated_vm" | "dedicated-vm" | "dedicated" | "l4" => Ok(Self::DedicatedVm),
            other => Err(format!(
                "unsupported isolation class {other:?}; use isolate, container, user_kernel, micro_vm, or dedicated_vm"
            )),
        }
    }

    /// Returns `true` for the Linux OCI isolation track (`Container`,
    /// `UserKernel`, `MicroVm`, `DedicatedVm`) that shares a compatible Linux
    /// POSIX ABI and supports seamless upward auto-upgrade.
    #[must_use]
    pub const fn is_oci_linux_track(self) -> bool {
        matches!(
            self,
            Self::Container | Self::UserKernel | Self::MicroVm | Self::DedicatedVm
        )
    }
}

impl fmt::Display for IsolationClass {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Parses `MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES` (comma-separated list).
///
/// Defaults to `[IsolationClass::MicroVm]` when unset or empty to preserve
/// strict backward compatibility with existing cloud deployments.
///
/// # Errors
///
/// Returns an error if any token is not a recognized [`IsolationClass`].
pub fn parse_allowed_cloud_isolation_classes(
    raw: Option<&str>,
) -> Result<Vec<IsolationClass>, String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(vec![IsolationClass::MicroVm]);
    };
    let mut set = BTreeSet::new();
    for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        set.insert(IsolationClass::parse(token)?);
    }
    if set.is_empty() {
        return Ok(vec![IsolationClass::MicroVm]);
    }
    Ok(set.into_iter().collect())
}

/// Normalizes, sorts, and deduplicates a list of isolation classes.
///
/// When `classes` is empty (e.g. a legacy v2 worker node heartbeat), defaults
/// to `[IsolationClass::MicroVm]` for zero-regression rolling upgrades.
#[must_use]
pub fn normalize_isolation_classes(classes: Vec<IsolationClass>) -> Vec<IsolationClass> {
    if classes.is_empty() {
        return vec![IsolationClass::MicroVm];
    }
    let set: BTreeSet<IsolationClass> = classes.into_iter().collect();
    set.into_iter().collect()
}

/// Policy governing whether the scheduler may transparently place a workload
/// on a stronger [`IsolationClass`] than `min_class`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationUpgradePolicy {
    /// Default: permits transparent upward selection within `[min_class, max_class]`
    /// based on capability requirements, tenant security gates, and pool headroom.
    #[default]
    AutoUpgrade,
    /// Strictly pins placement to `min_class` and rejects stronger tiers.
    PinExact,
}

impl IsolationUpgradePolicy {
    /// Canonical lowercase `snake_case` wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AutoUpgrade => "auto_upgrade",
            Self::PinExact => "pin_exact",
        }
    }

    /// Parses a policy selector.
    ///
    /// # Errors
    ///
    /// Returns an error string when the selector is unrecognized.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto_upgrade" | "auto-upgrade" | "auto" => Ok(Self::AutoUpgrade),
            "pin_exact" | "pin-exact" | "exact" | "pin" => Ok(Self::PinExact),
            other => Err(format!(
                "unsupported isolation upgrade policy {other:?}; use auto_upgrade or pin_exact"
            )),
        }
    }
}

impl fmt::Display for IsolationUpgradePolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Orthogonal runtime capabilities advertised by worker nodes and required by
/// workloads independently of [`IsolationClass`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeCapability {
    /// HTTP/1.1, HTTP/2, WebSocket, and streaming ingress forwarding.
    InvokeHttp,
    /// Full Linux POSIX command execution (`exec` / shell).
    PosixExec,
    /// Native binary filesystem RPCs (`ReadFile` / `WriteFile` / `Stat` / `ListDir`).
    FilesystemRpc,
    /// Interactive pseudoterminal (PTY) sessions.
    Pty,
    /// Freezing live memory into a durable checkpoint or Golden Snapshot.
    MemoryCheckpoint,
    /// Zero-copy 1->N cross-sandbox fork from a shared checkpoint.
    CrossSandboxFork,
    /// Fractional CPU allocation (`< 1000` millicores).
    SubCoreCpu,
    /// NVIDIA GPU device passthrough (e.g. gVisor `--nvproxy` or container CDI).
    GpuNvidia,
    /// Dedicated guest L3 TAP network interface (`eth0` + host `nftables`).
    TapNetworking,
    /// Guest-side user-initiated FUSE mounting inside the sandbox (`/dev/fuse`
    /// native kernel on L3 `MicroVM`, Sentry virtual FUSE on L2 gVisor, opt-in
    /// single-tenant `userns` on L1 `crun`; ADR-015).
    GuestFuse,
    /// Live NVIDIA GPU VRAM & CUDA context checkpoint/restore via `cuda-checkpoint`
    /// (NVIDIA driver R550+, L2 gVisor `--nvproxy` scale-to-zero; #93).
    GpuMemoryCheckpoint,
    /// Bare-metal InfiniBand / RoCE RDMA character device passthrough
    /// (`/dev/infiniband/uverbs*` + `rdma_cm` + `CAP_IPC_LOCK` + unlimited
    /// `RLIMIT_MEMLOCK` on L1 `crun`; mutually exclusive with `GpuMemoryCheckpoint`; #233).
    RdmaPassthrough,
    /// L3 hardware-virtualized VFIO `PCIe` physical GPU passthrough (e.g. Cloud
    /// Hypervisor dedicated guest kernel + exclusive IOMMU group; Issue #107).
    VfioGpu,
    /// L3 `virtio-pmem` DAX over immutable `.erofs` images for single-copy
    /// cross-VM host Page Cache sharing with zero Guest Page Cache duplication
    /// (Issue #107).
    L3Dax,
}

impl RuntimeCapability {
    /// Canonical lowercase `snake_case` wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvokeHttp => "invoke_http",
            Self::PosixExec => "posix_exec",
            Self::FilesystemRpc => "filesystem_rpc",
            Self::Pty => "pty",
            Self::MemoryCheckpoint => "memory_checkpoint",
            Self::CrossSandboxFork => "cross_sandbox_fork",
            Self::SubCoreCpu => "sub_core_cpu",
            Self::GpuNvidia => "gpu_nvidia",
            Self::TapNetworking => "tap_networking",
            Self::GuestFuse => "guest_fuse",
            Self::GpuMemoryCheckpoint => "gpu_memory_checkpoint",
            Self::RdmaPassthrough => "rdma_passthrough",
            Self::VfioGpu => "vfio_gpu",
            Self::L3Dax => "l3_dax",
        }
    }

    /// Parses a capability selector.
    ///
    /// # Errors
    ///
    /// Returns an error string when the selector is unrecognized.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "invoke_http" | "invoke-http" | "http" => Ok(Self::InvokeHttp),
            "posix_exec" | "posix-exec" | "exec" => Ok(Self::PosixExec),
            "filesystem_rpc" | "filesystem-rpc" | "fs" => Ok(Self::FilesystemRpc),
            "pty" => Ok(Self::Pty),
            "memory_checkpoint" | "memory-checkpoint" | "checkpoint" => Ok(Self::MemoryCheckpoint),
            "cross_sandbox_fork" | "cross-sandbox-fork" | "fork" => Ok(Self::CrossSandboxFork),
            "sub_core_cpu" | "sub-core-cpu" | "subcore" => Ok(Self::SubCoreCpu),
            "gpu_nvidia" | "gpu-nvidia" | "nvidia" | "gpu" => Ok(Self::GpuNvidia),
            "tap_networking" | "tap-networking" | "tap" => Ok(Self::TapNetworking),
            "guest_fuse" | "guest-fuse" | "fuse" => Ok(Self::GuestFuse),
            "gpu_memory_checkpoint"
            | "gpu-memory-checkpoint"
            | "cuda_checkpoint"
            | "cuda-checkpoint" => Ok(Self::GpuMemoryCheckpoint),
            "rdma_passthrough" | "rdma-passthrough" | "rdma" | "infiniband" | "roce" => {
                Ok(Self::RdmaPassthrough)
            }
            "vfio_gpu" | "vfio-gpu" | "vfio" => Ok(Self::VfioGpu),
            "l3_dax" | "l3-dax" | "pmem_dax" | "pmem-dax" => Ok(Self::L3Dax),
            other => Err(format!("unsupported runtime capability {other:?}")),
        }
    }
}

/// Validates fail-closed cross-capability and tier-boundary combinations (#233):
///
/// - `RdmaPassthrough` and `GpuMemoryCheckpoint` are mutually exclusive (live
///   InfiniBand/RoCE queue pairs cannot be checkpointed via `cuda-checkpoint`).
/// - Workloads pinned to L0 `IsolationClass::Isolate` cannot request GPU or
///   RDMA hardware passthrough (`GpuNvidia`, `GpuMemoryCheckpoint`,
///   `RdmaPassthrough`).
///
/// # Errors
///
/// Returns a descriptive error string when a forbidden combination is requested.
pub fn validate_runtime_capability_combination(
    min_class: IsolationClass,
    max_class: Option<IsolationClass>,
    upgrade_policy: IsolationUpgradePolicy,
    capabilities: &[RuntimeCapability],
) -> Result<(), String> {
    let has_rdma = capabilities.contains(&RuntimeCapability::RdmaPassthrough);
    let has_gpu_ckpt = capabilities.contains(&RuntimeCapability::GpuMemoryCheckpoint);
    if has_rdma && has_gpu_ckpt {
        return Err(
            "runtime capability rdma_passthrough is mutually exclusive with gpu_memory_checkpoint: live InfiniBand/RoCE queue pairs cannot be cuda-checkpointed"
                .to_owned(),
        );
    }
    let pinned_to_isolate = max_class == Some(IsolationClass::Isolate)
        || (min_class == IsolationClass::Isolate
            && upgrade_policy == IsolationUpgradePolicy::PinExact);
    if pinned_to_isolate
        && capabilities.iter().any(|cap| {
            matches!(
                cap,
                RuntimeCapability::GpuNvidia
                    | RuntimeCapability::GpuMemoryCheckpoint
                    | RuntimeCapability::RdmaPassthrough
                    | RuntimeCapability::VfioGpu
                    | RuntimeCapability::L3Dax
            )
        })
    {
        return Err(
            "L0 isolate tier does not support GPU or RDMA passthrough; use L1 container (crun), L2 user_kernel (gVisor), or L3 micro_vm"
                .to_owned(),
        );
    }
    Ok(())
}

impl fmt::Display for RuntimeCapability {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Default capability set assumed for legacy v2 Firecracker/MicroVM worker
/// nodes that do not yet advertise explicit `capabilities` in heartbeats.
#[must_use]
pub fn default_micro_vm_capabilities() -> Vec<RuntimeCapability> {
    vec![
        RuntimeCapability::InvokeHttp,
        RuntimeCapability::PosixExec,
        RuntimeCapability::FilesystemRpc,
        RuntimeCapability::Pty,
        RuntimeCapability::MemoryCheckpoint,
        RuntimeCapability::CrossSandboxFork,
        RuntimeCapability::TapNetworking,
        RuntimeCapability::GuestFuse,
    ]
}

/// Normalizes, sorts, and deduplicates a capability list.
///
/// When `capabilities` is empty (e.g. a legacy v2 worker node heartbeat),
/// defaults to [`default_micro_vm_capabilities`].
#[must_use]
pub fn normalize_runtime_capabilities(
    capabilities: Vec<RuntimeCapability>,
) -> Vec<RuntimeCapability> {
    if capabilities.is_empty() {
        return default_micro_vm_capabilities();
    }
    let set: BTreeSet<RuntimeCapability> = capabilities.into_iter().collect();
    set.into_iter().collect()
}

/// Declarative isolation and capability requirement attached to a workload.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct IsolationRequirement {
    /// Minimum required security tier (default [`IsolationClass::MicroVm`]).
    #[serde(default)]
    pub min_class: IsolationClass,
    /// Optional upper bound preventing unbounded cost/tier auto-upgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_class: Option<IsolationClass>,
    /// Whether placement may transparently select a stronger tier in `[min_class, max_class]`.
    #[serde(default)]
    pub upgrade_policy: IsolationUpgradePolicy,
    /// Required orthogonal runtime capabilities that the target node MUST advertise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_capabilities: Vec<RuntimeCapability>,
}

impl IsolationRequirement {
    /// Returns `true` when every field matches the backward-compatible default
    /// (`MicroVm`, no `max_class`, `AutoUpgrade`, no extra required capabilities).
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.min_class == IsolationClass::MicroVm
            && self.max_class.is_none()
            && self.upgrade_policy == IsolationUpgradePolicy::AutoUpgrade
            && self.required_capabilities.is_empty()
    }

    /// Validates internal consistency of the requirement.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error if `max_class < min_class` or if `PinExact`
    /// conflicts with `max_class`.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(max_class) = self.max_class {
            if max_class < self.min_class {
                return Err(format!(
                    "isolation max_class ({max_class}) cannot be lower than min_class ({})",
                    self.min_class
                ));
            }
            if self.upgrade_policy == IsolationUpgradePolicy::PinExact
                && max_class != self.min_class
            {
                return Err(format!(
                    "isolation upgrade_policy=pin_exact requires max_class ({max_class}) to equal min_class ({})",
                    self.min_class
                ));
            }
        }
        validate_runtime_capability_combination(
            self.min_class,
            self.max_class,
            self.upgrade_policy,
            &self.required_capabilities,
        )?;
        Ok(())
    }

    /// Resolves the lowest-cost [`IsolationClass`] offered by a node that
    /// satisfies this requirement (including all `required_capabilities`) while
    /// strictly enforcing fail-closed security boundaries.
    ///
    /// Per ADR-014 Section 1.4:
    /// - Workloads on the Linux OCI track (`Container`, `UserKernel`, `MicroVm`,
    ///   `DedicatedVm`) never downgrade to `Isolate`.
    /// - Workloads starting on `Isolate` only match `Isolate` (or hosted
    ///   nested `MicroVm`/`UserKernel` if explicitly permitted by `max_class`
    ///   and the node does not reject the artifact contract), and NEVER drop
    ///   required capabilities.
    #[must_use]
    pub fn resolve_matching_class(
        &self,
        node_classes: &[IsolationClass],
        node_capabilities: &[RuntimeCapability],
    ) -> Option<IsolationClass> {
        crate::fsm::policy::evaluate_isolation_match(
            self.min_class,
            self.max_class,
            self.upgrade_policy,
            &self.required_capabilities,
            node_classes,
            node_capabilities,
        )
    }
}

/// Computes effective CPU budget in millicores from `(vcpu_count, cpu_millicores)`.
#[must_use]
pub fn effective_cpu_millicores(vcpu_count: u8, cpu_millicores: Option<u32>) -> u32 {
    cpu_millicores.unwrap_or_else(|| u32::from(vcpu_count).saturating_mul(1_000))
}

/// Compares dotted numeric driver versions (e.g. `"550.54.15"` >= `"535.129"`).
#[must_use]
pub fn driver_version_satisfies(actual: &str, minimum: &str) -> bool {
    let parse_parts = |raw: &str| -> Option<Vec<u64>> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        trimmed
            .split('.')
            .map(|seg| seg.parse::<u64>().ok())
            .collect()
    };
    let (Some(a), Some(m)) = (parse_parts(actual), parse_parts(minimum)) else {
        return false;
    };
    let len = a.len().max(m.len());
    for idx in 0..len {
        let av = a.get(idx).copied().unwrap_or(0);
        let mv = m.get(idx).copied().unwrap_or(0);
        if av != mv {
            return av > mv;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolation_class_ordering_and_parsing_roundtrip() {
        assert!(IsolationClass::Isolate < IsolationClass::Container);
        assert!(IsolationClass::Container < IsolationClass::UserKernel);
        assert!(IsolationClass::UserKernel < IsolationClass::MicroVm);
        assert!(IsolationClass::MicroVm < IsolationClass::DedicatedVm);

        for cls in [
            IsolationClass::Isolate,
            IsolationClass::Container,
            IsolationClass::UserKernel,
            IsolationClass::MicroVm,
            IsolationClass::DedicatedVm,
        ] {
            assert_eq!(IsolationClass::parse(cls.as_str()).unwrap(), cls);
        }
        assert_eq!(
            IsolationClass::parse("gvisor").unwrap(),
            IsolationClass::UserKernel
        );
        assert_eq!(
            IsolationClass::parse("firecracker").unwrap(),
            IsolationClass::MicroVm
        );
        assert!(IsolationClass::parse("bogus").is_err());
        assert!(!IsolationClass::Isolate.is_oci_linux_track());
        assert!(IsolationClass::Container.is_oci_linux_track());
        assert!(IsolationClass::UserKernel.is_oci_linux_track());
        assert!(IsolationClass::MicroVm.is_oci_linux_track());
        assert!(IsolationClass::DedicatedVm.is_oci_linux_track());
        assert_eq!(
            normalize_isolation_classes(Vec::new()),
            vec![IsolationClass::MicroVm]
        );
        assert_eq!(
            normalize_isolation_classes(vec![IsolationClass::MicroVm, IsolationClass::Container]),
            vec![IsolationClass::Container, IsolationClass::MicroVm]
        );
        assert_eq!(IsolationUpgradePolicy::AutoUpgrade.as_str(), "auto_upgrade");
        assert_eq!(IsolationUpgradePolicy::PinExact.as_str(), "pin_exact");
        assert_eq!(
            IsolationUpgradePolicy::parse("pin_exact").unwrap(),
            IsolationUpgradePolicy::PinExact
        );
        assert!(IsolationUpgradePolicy::parse("bogus").is_err());
    }

    #[test]
    fn allowed_cloud_isolation_classes_defaults_to_micro_vm() {
        assert_eq!(
            parse_allowed_cloud_isolation_classes(None).unwrap(),
            vec![IsolationClass::MicroVm]
        );
        assert_eq!(
            parse_allowed_cloud_isolation_classes(Some("  ")).unwrap(),
            vec![IsolationClass::MicroVm]
        );
        assert_eq!(
            parse_allowed_cloud_isolation_classes(Some("micro_vm, gvisor, container, micro_vm"))
                .unwrap(),
            vec![
                IsolationClass::Container,
                IsolationClass::UserKernel,
                IsolationClass::MicroVm
            ]
        );
        assert!(parse_allowed_cloud_isolation_classes(Some("micro_vm,unknown")).is_err());
    }

    #[test]
    fn requirement_enforces_fail_closed_floor_ceiling_and_capabilities() {
        let req = IsolationRequirement {
            min_class: IsolationClass::Container,
            max_class: Some(IsolationClass::MicroVm),
            upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
            required_capabilities: vec![RuntimeCapability::PosixExec, RuntimeCapability::GpuNvidia],
        };
        assert!(req.validate().is_ok());

        // Firecracker node without GPU must fail closed even though MicroVm >= Container.
        assert_eq!(
            req.resolve_matching_class(
                &[IsolationClass::MicroVm],
                &default_micro_vm_capabilities()
            ),
            None
        );

        // gVisor node with GPU matches at UserKernel (auto-upgraded from Container).
        let gvisor_gpu_caps = vec![
            RuntimeCapability::InvokeHttp,
            RuntimeCapability::PosixExec,
            RuntimeCapability::GpuNvidia,
        ];
        assert_eq!(
            req.resolve_matching_class(&[IsolationClass::UserKernel], &gvisor_gpu_caps),
            Some(IsolationClass::UserKernel)
        );

        // PinExact rejects auto-upgrade to UserKernel.
        let pinned = IsolationRequirement {
            min_class: IsolationClass::Container,
            max_class: None,
            upgrade_policy: IsolationUpgradePolicy::PinExact,
            required_capabilities: vec![RuntimeCapability::PosixExec],
        };
        assert_eq!(
            pinned.resolve_matching_class(&[IsolationClass::UserKernel], &gvisor_gpu_caps),
            None
        );
        assert_eq!(
            pinned.resolve_matching_class(&[IsolationClass::Container], &gvisor_gpu_caps),
            Some(IsolationClass::Container)
        );

        // MicroVm requirement never downgrades to UserKernel.
        let strict = IsolationRequirement::default();
        assert_eq!(
            strict.resolve_matching_class(&[IsolationClass::UserKernel], &gvisor_gpu_caps),
            None
        );
    }

    #[test]
    fn invalid_requirement_bounds_are_rejected() {
        let inverted = IsolationRequirement {
            min_class: IsolationClass::MicroVm,
            max_class: Some(IsolationClass::Container),
            upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
            required_capabilities: Vec::new(),
        };
        assert!(inverted.validate().is_err());

        let conflicting_pin = IsolationRequirement {
            min_class: IsolationClass::Container,
            max_class: Some(IsolationClass::MicroVm),
            upgrade_policy: IsolationUpgradePolicy::PinExact,
            required_capabilities: Vec::new(),
        };
        assert!(conflicting_pin.validate().is_err());
    }

    #[test]
    fn driver_version_comparison_handles_dotted_tuples() {
        assert!(driver_version_satisfies("550.54.15", "535.129"));
        assert!(driver_version_satisfies("550.54", "550.54.0"));
        assert!(!driver_version_satisfies("535.129.03", "550.0"));
        assert!(!driver_version_satisfies("", "535.0"));
        assert!(!driver_version_satisfies("invalid", "535.0"));
    }

    #[test]
    fn guest_fuse_capability_parsing_and_fail_closed_auto_upgrade() {
        assert_eq!(RuntimeCapability::GuestFuse.as_str(), "guest_fuse");
        assert_eq!(
            RuntimeCapability::parse("guest_fuse").unwrap(),
            RuntimeCapability::GuestFuse
        );
        assert_eq!(
            RuntimeCapability::parse("guest-fuse").unwrap(),
            RuntimeCapability::GuestFuse
        );
        assert_eq!(
            RuntimeCapability::parse("fuse").unwrap(),
            RuntimeCapability::GuestFuse
        );
        assert!(default_micro_vm_capabilities().contains(&RuntimeCapability::GuestFuse));

        let req = IsolationRequirement {
            min_class: IsolationClass::Container,
            max_class: Some(IsolationClass::MicroVm),
            upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
            required_capabilities: vec![RuntimeCapability::PosixExec, RuntimeCapability::GuestFuse],
        };

        // Multi-tenant L1 Container without GuestFuse MUST fail closed.
        let l1_caps = vec![
            RuntimeCapability::InvokeHttp,
            RuntimeCapability::PosixExec,
            RuntimeCapability::FilesystemRpc,
            RuntimeCapability::SubCoreCpu,
        ];
        assert_eq!(
            req.resolve_matching_class(&[IsolationClass::Container], &l1_caps),
            None
        );

        // L2 gVisor advertising GuestFuse matches via transparent upward auto-upgrade.
        let l2_caps = vec![
            RuntimeCapability::InvokeHttp,
            RuntimeCapability::PosixExec,
            RuntimeCapability::FilesystemRpc,
            RuntimeCapability::GuestFuse,
        ];
        assert_eq!(
            req.resolve_matching_class(&[IsolationClass::UserKernel], &l2_caps),
            Some(IsolationClass::UserKernel)
        );

        // L3 MicroVM advertising GuestFuse also satisfies the requirement.
        assert_eq!(
            req.resolve_matching_class(
                &[IsolationClass::MicroVm],
                &default_micro_vm_capabilities()
            ),
            Some(IsolationClass::MicroVm)
        );

        // PinExact on Container without GuestFuse strictly fails closed instead of upgrading.
        let pinned = IsolationRequirement {
            min_class: IsolationClass::Container,
            max_class: None,
            upgrade_policy: IsolationUpgradePolicy::PinExact,
            required_capabilities: vec![RuntimeCapability::GuestFuse],
        };
        assert_eq!(
            pinned.resolve_matching_class(&[IsolationClass::UserKernel], &l2_caps),
            None
        );
    }

    #[test]
    fn isolate_never_auto_upgrades_to_container() {
        let caps = vec![RuntimeCapability::InvokeHttp];
        let req = IsolationRequirement {
            min_class: IsolationClass::Isolate,
            max_class: Some(IsolationClass::MicroVm),
            upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
            required_capabilities: vec![RuntimeCapability::InvokeHttp],
        };

        // Container is strictly skipped when min_class == Isolate (ADR-014 §1.4).
        assert_eq!(
            req.resolve_matching_class(&[IsolationClass::Container], &caps),
            None
        );
        // Exact Isolate matches directly.
        assert_eq!(
            req.resolve_matching_class(
                &[IsolationClass::Container, IsolationClass::Isolate],
                &caps
            ),
            Some(IsolationClass::Isolate)
        );
        // Auto-upgrade skips Container and selects UserKernel/MicroVm when within max_class.
        assert_eq!(
            req.resolve_matching_class(
                &[IsolationClass::Container, IsolationClass::UserKernel],
                &caps
            ),
            Some(IsolationClass::UserKernel)
        );
        assert_eq!(
            req.resolve_matching_class(
                &[IsolationClass::Container, IsolationClass::MicroVm],
                &caps
            ),
            Some(IsolationClass::MicroVm)
        );
        // DedicatedVm exceeds max_class == MicroVm.
        assert_eq!(
            req.resolve_matching_class(&[IsolationClass::DedicatedVm], &caps),
            None
        );
    }

    #[test]
    fn gpu_memory_checkpoint_capability_parsing_and_serde_roundtrip() {
        assert_eq!(
            RuntimeCapability::GpuMemoryCheckpoint.as_str(),
            "gpu_memory_checkpoint"
        );
        for alias in [
            "gpu_memory_checkpoint",
            "gpu-memory-checkpoint",
            "cuda_checkpoint",
            "cuda-checkpoint",
        ] {
            assert_eq!(
                RuntimeCapability::parse(alias).expect("parse alias"),
                RuntimeCapability::GpuMemoryCheckpoint
            );
        }
        assert!(!default_micro_vm_capabilities().contains(&RuntimeCapability::GpuMemoryCheckpoint));
        let req = IsolationRequirement {
            min_class: IsolationClass::UserKernel,
            max_class: Some(IsolationClass::UserKernel),
            upgrade_policy: IsolationUpgradePolicy::PinExact,
            required_capabilities: vec![
                RuntimeCapability::GpuNvidia,
                RuntimeCapability::GpuMemoryCheckpoint,
            ],
        };
        assert_eq!(
            req.resolve_matching_class(
                &[IsolationClass::UserKernel],
                &[RuntimeCapability::GpuNvidia]
            ),
            None
        );
        assert_eq!(
            req.resolve_matching_class(
                &[IsolationClass::UserKernel],
                &[
                    RuntimeCapability::GpuNvidia,
                    RuntimeCapability::GpuMemoryCheckpoint
                ]
            ),
            Some(IsolationClass::UserKernel)
        );
    }

    #[test]
    fn rdma_passthrough_capability_parsing_and_fail_closed_guards() {
        assert_eq!(
            RuntimeCapability::RdmaPassthrough.as_str(),
            "rdma_passthrough"
        );
        for alias in [
            "rdma_passthrough",
            "rdma-passthrough",
            "rdma",
            "infiniband",
            "roce",
        ] {
            assert_eq!(
                RuntimeCapability::parse(alias).expect("parse rdma alias"),
                RuntimeCapability::RdmaPassthrough
            );
        }
        assert!(!default_micro_vm_capabilities().contains(&RuntimeCapability::RdmaPassthrough));

        // RdmaPassthrough + GpuMemoryCheckpoint fails closed.
        let mutually_exclusive = IsolationRequirement {
            min_class: IsolationClass::Container,
            max_class: Some(IsolationClass::Container),
            upgrade_policy: IsolationUpgradePolicy::PinExact,
            required_capabilities: vec![
                RuntimeCapability::GpuNvidia,
                RuntimeCapability::RdmaPassthrough,
                RuntimeCapability::GpuMemoryCheckpoint,
            ],
        };
        assert!(mutually_exclusive.validate().is_err());

        // L0 Isolate pinned via PinExact or max_class=Isolate rejects GPU and RDMA.
        for cap in [
            RuntimeCapability::GpuNvidia,
            RuntimeCapability::GpuMemoryCheckpoint,
            RuntimeCapability::RdmaPassthrough,
        ] {
            let pin_exact_l0 = IsolationRequirement {
                min_class: IsolationClass::Isolate,
                max_class: None,
                upgrade_policy: IsolationUpgradePolicy::PinExact,
                required_capabilities: vec![cap],
            };
            assert!(pin_exact_l0.validate().is_err());

            let max_l0 = IsolationRequirement {
                min_class: IsolationClass::Isolate,
                max_class: Some(IsolationClass::Isolate),
                upgrade_policy: IsolationUpgradePolicy::AutoUpgrade,
                required_capabilities: vec![cap],
            };
            assert!(max_l0.validate().is_err());
        }

        // Valid L1 Container + GpuNvidia + RdmaPassthrough passes validation & matches L1 RDMA node.
        let valid_l1_rdma = IsolationRequirement {
            min_class: IsolationClass::Container,
            max_class: Some(IsolationClass::Container),
            upgrade_policy: IsolationUpgradePolicy::PinExact,
            required_capabilities: vec![
                RuntimeCapability::GpuNvidia,
                RuntimeCapability::RdmaPassthrough,
            ],
        };
        assert!(valid_l1_rdma.validate().is_ok());
        assert_eq!(
            valid_l1_rdma.resolve_matching_class(
                &[IsolationClass::Container],
                &[RuntimeCapability::GpuNvidia],
            ),
            None
        );
        assert_eq!(
            valid_l1_rdma.resolve_matching_class(
                &[IsolationClass::Container],
                &[
                    RuntimeCapability::GpuNvidia,
                    RuntimeCapability::RdmaPassthrough,
                ],
            ),
            Some(IsolationClass::Container)
        );
    }

    #[test]
    fn vfio_gpu_and_l3_dax_capabilities_parse_and_route_micro_vm_cleanly() {
        assert_eq!(RuntimeCapability::VfioGpu.as_str(), "vfio_gpu");
        assert_eq!(RuntimeCapability::L3Dax.as_str(), "l3_dax");
        for alias in ["vfio_gpu", "vfio-gpu", "vfio"] {
            assert_eq!(
                RuntimeCapability::parse(alias).expect("parse vfio alias"),
                RuntimeCapability::VfioGpu
            );
        }
        for alias in ["l3_dax", "l3-dax", "pmem_dax", "pmem-dax"] {
            assert_eq!(
                RuntimeCapability::parse(alias).expect("parse l3_dax alias"),
                RuntimeCapability::L3Dax
            );
        }
        assert!(!default_micro_vm_capabilities().contains(&RuntimeCapability::VfioGpu));
        assert!(!default_micro_vm_capabilities().contains(&RuntimeCapability::L3Dax));

        // L0 Isolate rejects VfioGpu and L3Dax fail-closed.
        for cap in [RuntimeCapability::VfioGpu, RuntimeCapability::L3Dax] {
            let l0_req = IsolationRequirement {
                min_class: IsolationClass::Isolate,
                max_class: Some(IsolationClass::Isolate),
                upgrade_policy: IsolationUpgradePolicy::PinExact,
                required_capabilities: vec![cap],
            };
            assert!(l0_req.validate().is_err());
        }

        // Standard Firecracker caps match snapshot/fork, NOT vfio_gpu/l3_dax.
        let firecracker_caps = default_micro_vm_capabilities();
        let ch_caps = vec![
            RuntimeCapability::InvokeHttp,
            RuntimeCapability::PosixExec,
            RuntimeCapability::FilesystemRpc,
            RuntimeCapability::Pty,
            RuntimeCapability::TapNetworking,
            RuntimeCapability::GuestFuse,
            RuntimeCapability::L3Dax,
            RuntimeCapability::VfioGpu,
            RuntimeCapability::GpuNvidia,
        ];
        let vfio_req = IsolationRequirement {
            min_class: IsolationClass::MicroVm,
            max_class: Some(IsolationClass::MicroVm),
            upgrade_policy: IsolationUpgradePolicy::PinExact,
            required_capabilities: vec![RuntimeCapability::VfioGpu, RuntimeCapability::L3Dax],
        };
        assert!(vfio_req.validate().is_ok());
        assert_eq!(
            vfio_req.resolve_matching_class(&[IsolationClass::MicroVm], &firecracker_caps),
            None
        );
        assert_eq!(
            vfio_req.resolve_matching_class(&[IsolationClass::MicroVm], &ch_caps),
            Some(IsolationClass::MicroVm)
        );
    }
}
