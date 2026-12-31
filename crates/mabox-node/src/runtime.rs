//! Unified runtime backend selection and host capability reporting.
//!
//! Keeps production cloud deployments strictly fail-closed on
//! [`crate::FirecrackerRuntime`] + `/dev/kvm`, while preferring OS-native
//! isolation backends for cross-platform local developer workflows through the
//! exact same [`crate::RuntimeControl`], [`crate::NodeAgent`], and
//! [`crate::LoopbackNode`] state machine:
//!
//! 1. **Linux with `/dev/kvm`**: [`crate::FirecrackerRuntime`] (KVM microVM)
//! 2. **macOS**: [`crate::AppleVzRuntime`] (Apple `Virtualization.framework`
//!    Linux microVM + Virtio-VSOCK + APFS `clonefile` `CoW` + hardware state save/restore)
//! 3. **Linux without `/dev/kvm`**: [`crate::LinuxNamespaceRuntime`] (daemonless
//!    Linux kernel namespaces + `LocalFS` `CoW` reflinks)
//! 4. **Windows**: [`crate::WslRuntime`] (native Windows Hyper-V / WSL2 Linux
//!    microVM with persistent low-latency socket exec agent)
//! 5. **Optional fallback**: [`crate::ContainerRuntime`] (Docker / Podman, explicit
//!    `--runtime container` or fallback when native VM artifacts are not yet initialized)

use std::collections::HashSet;
use std::env;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use mabox_control::{SandboxPolicy, TemplateSpec};
use mabox_core::{
    IsolationClass, RuntimeCapability, SandboxId, SandboxSpec, normalize_isolation_classes,
    normalize_runtime_capabilities, parse_allowed_cloud_isolation_classes,
};
use mabox_proxy::ingress_tunnel::SandboxIngressTarget;
use mabox_storage::{GcReport, RemoteGcReport};
use mabox_uffd::is_supported as uffd_is_supported;
use serde::{Deserialize, Serialize};

use super::{
    ActiveExecProcess, AppleVzCapabilities, AppleVzRuntime, AppleVzRuntimeError, CheckpointRef,
    CloudHypervisorCapabilities, CloudHypervisorRuntime, CloudHypervisorRuntimeError,
    ContainerCapabilities, ContainerExecHandle, ContainerRuntime, ContainerRuntimeError,
    CrunCapabilities, CrunExecHandle, CrunRuntime, CrunRuntimeError, ExecRequest, ExecSignal,
    FirecrackerExecHandle, FirecrackerRuntime, FirecrackerRuntimeError, GVisorExecHandle,
    GVisorRuntime, GVisorRuntimeError, GuestArchiveStats, GuestDirEntry, GuestExecResult,
    GuestExecSignalResult, GuestFileData, GuestOutputStream, GuestPathStat, HostCapabilities,
    HostMemoryInfo, InMemoryExecHandle, InMemoryRuntime, InMemoryRuntimeError, IsolateCapabilities,
    IsolateEngineKind, IsolateRuntime, IsolateRuntimeError, LazyMemoryCapabilities,
    LinuxNamespaceCapabilities, LinuxNamespaceError, LinuxNamespaceExecHandle,
    LinuxNamespaceRuntime, ReattachReport, RunscErofsCapabilities, RuntimeControl,
    SandboxTelemetrySnapshot, TemplateBuildOutcome, UpgradeDrainReport, VzExecHandle,
    WslCapabilities, WslRuntime, WslRuntimeError, probe_apple_vz_capabilities,
    probe_cloud_hypervisor_capabilities, probe_container_capabilities, probe_crun_capabilities,
    probe_host_capabilities, probe_isolate_capabilities, probe_lazy_memory_capabilities,
    probe_linux_namespace_capabilities, probe_runsc_erofs_support, probe_wsl_capabilities,
};

static NEXT_HANDLE_RPC_ID: AtomicU64 = AtomicU64::new(1_000_000);

fn next_handle_rpc_id() -> u64 {
    NEXT_HANDLE_RPC_ID.fetch_add(1, Ordering::Relaxed)
}

/// Active execution backend selected for a node or local dev server.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeBackendKind {
    Firecracker,
    CloudHypervisor,
    AppleVz,
    #[serde(rename = "gvisor")]
    GVisor,
    Crun,
    Isolate,
    LinuxNamespace,
    Wsl,
    Container,
    InMemory,
}

impl RuntimeBackendKind {
    /// Maps this concrete execution backend to its ADR-014 abstract isolation tier.
    #[must_use]
    pub const fn isolation_class(self) -> IsolationClass {
        match self {
            Self::Firecracker | Self::CloudHypervisor | Self::AppleVz | Self::Wsl => {
                IsolationClass::MicroVm
            }
            Self::GVisor => IsolationClass::UserKernel,
            Self::Crun | Self::LinuxNamespace | Self::Container | Self::InMemory => {
                IsolationClass::Container
            }
            Self::Isolate => IsolationClass::Isolate,
        }
    }

    /// Returns `true` when `MABOX_CRUN_ALLOW_USERNS_FUSE=true` is explicitly
    /// set on a trusted single-tenant L1 `crun` node (ADR-015 §5.2).
    #[must_use]
    pub fn crun_allows_userns_fuse_from_env() -> bool {
        env::var("MABOX_CRUN_ALLOW_USERNS_FUSE").is_ok_and(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
    }

    /// Returns the default orthogonal runtime capabilities advertised by this
    /// backend (ADR-014 / ADR-015).
    #[must_use]
    pub fn default_capabilities(self, has_gpu: bool) -> Vec<RuntimeCapability> {
        self.default_capabilities_with_gpu_checkpoint(has_gpu, false)
    }

    /// Returns the default orthogonal runtime capabilities advertised by this
    /// backend, including [`RuntimeCapability::GpuMemoryCheckpoint`] when an
    /// L2 `gVisor` GPU host has verified NVIDIA `cuda-checkpoint` support (#93).
    #[must_use]
    pub fn default_capabilities_with_gpu_checkpoint(
        self,
        has_gpu: bool,
        cuda_checkpoint_available: bool,
    ) -> Vec<RuntimeCapability> {
        self.default_capabilities_with_hardware(has_gpu, cuda_checkpoint_available, false)
    }

    /// Returns the default orthogonal runtime capabilities advertised by this
    /// backend, including [`RuntimeCapability::GpuMemoryCheckpoint`] and
    /// [`RuntimeCapability::RdmaPassthrough`] (L1 `crun` bare-metal only; #233).
    #[must_use]
    pub fn default_capabilities_with_hardware(
        self,
        has_gpu: bool,
        cuda_checkpoint_available: bool,
        rdma_available: bool,
    ) -> Vec<RuntimeCapability> {
        let mut caps = match self {
            Self::Firecracker | Self::AppleVz => vec![
                RuntimeCapability::InvokeHttp,
                RuntimeCapability::PosixExec,
                RuntimeCapability::FilesystemRpc,
                RuntimeCapability::Pty,
                RuntimeCapability::MemoryCheckpoint,
                RuntimeCapability::CrossSandboxFork,
                RuntimeCapability::TapNetworking,
                RuntimeCapability::GuestFuse,
            ],
            Self::CloudHypervisor => vec![
                RuntimeCapability::InvokeHttp,
                RuntimeCapability::PosixExec,
                RuntimeCapability::FilesystemRpc,
                RuntimeCapability::Pty,
                RuntimeCapability::TapNetworking,
                RuntimeCapability::GuestFuse,
                RuntimeCapability::L3Dax,
            ],
            Self::Wsl => vec![
                RuntimeCapability::InvokeHttp,
                RuntimeCapability::PosixExec,
                RuntimeCapability::FilesystemRpc,
                RuntimeCapability::Pty,
                RuntimeCapability::GuestFuse,
            ],
            Self::GVisor => vec![
                RuntimeCapability::InvokeHttp,
                RuntimeCapability::PosixExec,
                RuntimeCapability::FilesystemRpc,
                RuntimeCapability::Pty,
                RuntimeCapability::SubCoreCpu,
                RuntimeCapability::TapNetworking,
                RuntimeCapability::GuestFuse,
            ],
            Self::Crun => {
                let mut l1 = vec![
                    RuntimeCapability::InvokeHttp,
                    RuntimeCapability::PosixExec,
                    RuntimeCapability::FilesystemRpc,
                    RuntimeCapability::Pty,
                    RuntimeCapability::SubCoreCpu,
                    RuntimeCapability::TapNetworking,
                ];
                if Self::crun_allows_userns_fuse_from_env() {
                    l1.push(RuntimeCapability::GuestFuse);
                }
                l1
            }
            Self::LinuxNamespace | Self::Container => vec![
                RuntimeCapability::InvokeHttp,
                RuntimeCapability::PosixExec,
                RuntimeCapability::FilesystemRpc,
                RuntimeCapability::Pty,
                RuntimeCapability::SubCoreCpu,
            ],
            Self::Isolate => vec![RuntimeCapability::InvokeHttp, RuntimeCapability::SubCoreCpu],
            Self::InMemory => vec![
                RuntimeCapability::InvokeHttp,
                RuntimeCapability::PosixExec,
                RuntimeCapability::FilesystemRpc,
                RuntimeCapability::SubCoreCpu,
            ],
        };
        if has_gpu
            && matches!(
                self,
                Self::CloudHypervisor
                    | Self::GVisor
                    | Self::Crun
                    | Self::LinuxNamespace
                    | Self::Container
            )
        {
            caps.push(RuntimeCapability::GpuNvidia);
            if matches!(self, Self::CloudHypervisor) {
                caps.push(RuntimeCapability::VfioGpu);
            }
            if matches!(self, Self::GVisor | Self::Crun) && cuda_checkpoint_available {
                caps.push(RuntimeCapability::GpuMemoryCheckpoint);
            }
        }
        if rdma_available && matches!(self, Self::Crun) {
            caps.push(RuntimeCapability::RdmaPassthrough);
        }
        normalize_runtime_capabilities(caps)
    }

    /// Appends [`RuntimeCapability::RdmaPassthrough`] to a capability list when
    /// running on L1 `crun` with host RDMA devices available (#233).
    #[must_use]
    pub fn append_rdma_capability_if_available(
        self,
        mut caps: Vec<RuntimeCapability>,
        rdma_available: bool,
    ) -> Vec<RuntimeCapability> {
        if rdma_available && matches!(self, Self::Crun) {
            caps.push(RuntimeCapability::RdmaPassthrough);
        }
        normalize_runtime_capabilities(caps)
    }
}

impl fmt::Display for RuntimeBackendKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Firecracker => formatter.write_str("firecracker"),
            Self::CloudHypervisor => formatter.write_str("cloud-hypervisor"),
            Self::AppleVz => formatter.write_str("apple-vz"),
            Self::GVisor => formatter.write_str("gvisor"),
            Self::Crun => formatter.write_str("crun"),
            Self::Isolate => formatter.write_str("isolate"),
            Self::LinuxNamespace => formatter.write_str("linux-ns"),
            Self::Wsl => formatter.write_str("wsl"),
            Self::Container => formatter.write_str("container"),
            Self::InMemory => formatter.write_str("in-memory"),
        }
    }
}

/// Cloud-mode worker admission policy governing which execution backends
/// [`RuntimeSelection::resolve_for_node_with_policy`] permits (ADR-014).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CloudRuntimePolicy {
    /// Isolation tiers allowed in cloud mode (`MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES`;
    /// defaults to `[IsolationClass::MicroVm]`).
    pub allowed_classes: Vec<IsolationClass>,
    /// Permits hardware-virtualized bare-metal macOS (`AppleVz`) in cloud mode.
    pub allow_cloud_apple_vz: bool,
    /// Cluster-wide internal trust gate (`MABOX_TRUSTED_INTERNAL_CLUSTER=true`)
    /// permitting daemonless `LinuxNamespace` (`IsolationClass::Container`).
    pub trusted_internal_cluster: bool,
    /// Single-tenant ownership lock (`MABOX_TRUSTED_TENANT_SCOPE=<tenant>`)
    /// permitting daemonless `LinuxNamespace` (`IsolationClass::Container`) for
    /// that tenant only.
    pub trusted_tenant_scope: Option<String>,
}

impl Default for CloudRuntimePolicy {
    fn default() -> Self {
        Self {
            allowed_classes: vec![IsolationClass::MicroVm],
            allow_cloud_apple_vz: false,
            trusted_internal_cluster: false,
            trusted_tenant_scope: None,
        }
    }
}

impl CloudRuntimePolicy {
    /// Parses cloud worker runtime admission settings from process environment variables.
    ///
    /// # Errors
    ///
    /// Returns an error if `MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES` contains an
    /// unknown isolation class.
    pub fn from_env(allow_cloud_apple_vz: bool) -> Result<Self, String> {
        let allowed_classes = parse_allowed_cloud_isolation_classes(
            env::var("MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES")
                .ok()
                .as_deref(),
        )?;
        let trusted_internal_cluster =
            env::var("MABOX_TRUSTED_INTERNAL_CLUSTER").is_ok_and(|raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
        let trusted_tenant_scope = env::var("MABOX_TRUSTED_TENANT_SCOPE")
            .ok()
            .map(|raw| raw.trim().to_owned())
            .filter(|trimmed| !trimmed.is_empty());
        Ok(Self {
            allowed_classes,
            allow_cloud_apple_vz,
            trusted_internal_cluster,
            trusted_tenant_scope,
        })
    }

    #[must_use]
    fn normalized_allowed(&self) -> Vec<IsolationClass> {
        normalize_isolation_classes(self.allowed_classes.clone())
    }

    #[must_use]
    fn container_gate_satisfied(&self) -> bool {
        self.trusted_internal_cluster
            || self
                .trusted_tenant_scope
                .as_deref()
                .is_some_and(|scope| !scope.trim().is_empty())
    }
}

/// Requested runtime selection policy from CLI flags or `MABOX_RUNTIME`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RuntimeSelection {
    #[default]
    Auto,
    Firecracker,
    CloudHypervisor,
    AppleVz,
    GVisor,
    Crun,
    Isolate,
    Wasmtime,
    Workerd,
    LinuxNamespace,
    Wsl,
    Container,
    InMemory,
}

impl RuntimeSelection {
    /// Parses a `MABOX_RUNTIME` or `--runtime` string (`auto`, `firecracker`,
    /// `apple-vz`, `gvisor`, `crun`, `isolate`, `wasmtime`, `workerd`,
    /// `linux-ns`, `wsl`, `container`, `in-memory`).
    ///
    /// # Errors
    ///
    /// Returns an error if the value does not name a supported runtime selector.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(Self::Auto);
        };
        match value.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "firecracker" | "kvm" => Ok(Self::Firecracker),
            "cloud-hypervisor" | "cloud_hypervisor" | "ch" => Ok(Self::CloudHypervisor),
            "apple-vz" | "apple_vz" | "vz" | "virtualization" => Ok(Self::AppleVz),
            "gvisor" | "runsc" => Ok(Self::GVisor),
            "crun" => Ok(Self::Crun),
            "isolate" => Ok(Self::Isolate),
            "wasmtime" | "wasm" | "wasi" => Ok(Self::Wasmtime),
            "workerd" | "workers" => Ok(Self::Workerd),
            "linux-ns" | "linux_ns" | "namespace" | "ns" => Ok(Self::LinuxNamespace),
            "wsl" | "wsl2" | "hyperv" | "hyper-v" => Ok(Self::Wsl),
            "container" | "docker" | "podman" => Ok(Self::Container),
            "in-memory" | "in_memory" | "memory" => Ok(Self::InMemory),
            other => Err(format!(
                "unsupported runtime {other:?}; use auto, firecracker, cloud-hypervisor, apple-vz, gvisor, crun, isolate, wasmtime, workerd, linux-ns, wsl, container, or in-memory"
            )),
        }
    }

    /// Returns the explicit L0 isolate engine if the user selected `wasmtime`
    /// or `workerd` directly.
    #[must_use]
    pub const fn preferred_isolate_engine(self) -> Option<IsolateEngineKind> {
        match self {
            Self::Wasmtime => Some(IsolateEngineKind::Wasmtime),
            Self::Workerd => Some(IsolateEngineKind::Workerd),
            _ => None,
        }
    }

    /// Resolves the concrete backend kind for this host while strictly enforcing
    /// cloud-mode fail-closed Firecracker isolation.
    ///
    /// # Errors
    ///
    /// Returns an actionable error when cloud mode requests a non-Firecracker
    /// backend or when no usable isolated runtime is available on the host.
    #[allow(clippy::too_many_lines)]
    pub fn resolve(
        self,
        report: &HostRuntimeReport,
        cloud_only: bool,
    ) -> Result<RuntimeBackendKind, String> {
        self.resolve_for_node(report, cloud_only, false)
    }

    /// Resolves the concrete backend kind for a node agent, optionally allowing
    /// hardware-virtualized bare-metal macOS (`AppleVz` / Apple
    /// `Virtualization.framework`) alongside Linux KVM (`Firecracker`) in cloud
    /// mode while still strictly forbidding non-VM fallbacks.
    ///
    /// # Errors
    ///
    /// Returns an actionable error when cloud mode requests an unpermitted
    /// backend or when no usable isolated runtime is available on the host.
    pub fn resolve_for_node(
        self,
        report: &HostRuntimeReport,
        cloud_only: bool,
        allow_cloud_apple_vz: bool,
    ) -> Result<RuntimeBackendKind, String> {
        let policy = CloudRuntimePolicy {
            allow_cloud_apple_vz,
            ..CloudRuntimePolicy::default()
        };
        self.resolve_for_node_with_policy(report, cloud_only, &policy)
    }

    /// Resolves the concrete backend kind for a node agent under an explicit
    /// ADR-014 [`CloudRuntimePolicy`].
    ///
    /// Cloud invariants enforced fail-closed:
    /// - Docker/Podman (`Container`), `Wsl`, and `InMemory` are unconditionally
    ///   forbidden in cloud mode regardless of `allowed_classes`.
    /// - `Firecracker` / `AppleVz` require `IsolationClass::MicroVm` in `allowed_classes`.
    /// - `GVisor` requires `IsolationClass::UserKernel` in `allowed_classes` and `runsc` ready.
    /// - Daemonless `LinuxNamespace` requires `IsolationClass::Container` in `allowed_classes`
    ///   AND either `trusted_internal_cluster == true` or a non-empty `trusted_tenant_scope`.
    /// - `Auto` in cloud mode always prefers the strongest allowed and available backend.
    ///
    /// # Errors
    ///
    /// Returns an actionable error when cloud policy forbids the requested
    /// runtime or when no permitted runtime is available on the host.
    #[allow(clippy::too_many_lines)]
    pub fn resolve_for_node_with_policy(
        self,
        report: &HostRuntimeReport,
        cloud_only: bool,
        policy: &CloudRuntimePolicy,
    ) -> Result<RuntimeBackendKind, String> {
        if cloud_only {
            let allowed = policy.normalized_allowed();
            let allows_micro_vm = allowed.contains(&IsolationClass::MicroVm);
            let allows_user_kernel = allowed.contains(&IsolationClass::UserKernel);
            let allows_container = allowed.contains(&IsolationClass::Container);
            let allows_isolate = allowed.contains(&IsolationClass::Isolate);
            let container_gate = policy.container_gate_satisfied();

            return match self {
                Self::Auto => {
                    if allows_micro_vm && report.firecracker.kvm {
                        Ok(RuntimeBackendKind::Firecracker)
                    } else if allows_micro_vm
                        && policy.allow_cloud_apple_vz
                        && report.os == "macos"
                        && report.apple_vz.available
                    {
                        Ok(RuntimeBackendKind::AppleVz)
                    } else if allows_user_kernel && report.gvisor.available {
                        Ok(RuntimeBackendKind::GVisor)
                    } else if allows_container && container_gate && report.crun.supported {
                        Ok(RuntimeBackendKind::Crun)
                    } else if allows_container && container_gate && report.linux_ns.available {
                        Ok(RuntimeBackendKind::LinuxNamespace)
                    } else if allows_isolate && report.isolate.any_available() {
                        Ok(RuntimeBackendKind::Isolate)
                    } else {
                        Err(
                            "cloud mode requires an allowed isolated runtime (default: Linux KVM /dev/kvm + Firecracker); weaker or unauthorized fallbacks are forbidden"
                                .to_owned(),
                        )
                    }
                }
                Self::Firecracker => {
                    if !allows_micro_vm {
                        return Err(
                            "cloud mode forbids firecracker (micro_vm) because MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES excludes micro_vm"
                                .to_owned(),
                        );
                    }
                    if report.firecracker.kvm {
                        Ok(RuntimeBackendKind::Firecracker)
                    } else {
                        Err("cloud mode requires Linux KVM (/dev/kvm) and Firecracker; weaker fallbacks are forbidden".to_owned())
                    }
                }
                Self::CloudHypervisor => {
                    if !allows_micro_vm {
                        return Err(
                            "cloud mode forbids cloud-hypervisor (micro_vm) because MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES excludes micro_vm"
                                .to_owned(),
                        );
                    }
                    if report.cloud_hypervisor.available {
                        Ok(RuntimeBackendKind::CloudHypervisor)
                    } else {
                        let detail = report
                            .cloud_hypervisor
                            .detail
                            .as_deref()
                            .unwrap_or("Linux /dev/kvm and cloud-hypervisor binary are required");
                        Err(format!(
                            "cloud cloud-hypervisor runtime requested but unavailable ({detail})"
                        ))
                    }
                }
                Self::AppleVz if allows_micro_vm && policy.allow_cloud_apple_vz => {
                    if report.os == "macos" && report.apple_vz.available {
                        Ok(RuntimeBackendKind::AppleVz)
                    } else {
                        let detail = report
                            .apple_vz
                            .detail
                            .as_deref()
                            .unwrap_or("Apple Virtualization.framework is unavailable");
                        Err(format!(
                            "cloud bare-metal macOS runtime (apple-vz) requested but unavailable ({detail})"
                        ))
                    }
                }
                Self::GVisor => {
                    if !allows_user_kernel {
                        return Err(
                            "cloud mode forbids gvisor (user_kernel) unless MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES includes user_kernel"
                                .to_owned(),
                        );
                    }
                    if report.gvisor.available {
                        Ok(RuntimeBackendKind::GVisor)
                    } else {
                        let detail = report
                            .gvisor
                            .detail
                            .as_deref()
                            .unwrap_or("gVisor runsc binary is unavailable");
                        Err(format!(
                            "cloud gvisor runtime requested but unavailable ({detail})"
                        ))
                    }
                }
                Self::Crun => {
                    if !allows_container {
                        return Err(
                            "cloud mode forbids crun (container) unless MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES includes container"
                                .to_owned(),
                        );
                    }
                    if !container_gate {
                        return Err(
                            "cloud mode forbids crun (container) without MABOX_TRUSTED_INTERNAL_CLUSTER=true or MABOX_TRUSTED_TENANT_SCOPE=<tenant>"
                                .to_owned(),
                        );
                    }
                    if report.crun.supported {
                        Ok(RuntimeBackendKind::Crun)
                    } else {
                        let detail = report
                            .crun
                            .detail
                            .as_deref()
                            .unwrap_or("daemonless crun binary is unavailable");
                        Err(format!(
                            "cloud crun runtime requested but unavailable ({detail})"
                        ))
                    }
                }
                Self::Isolate | Self::Wasmtime | Self::Workerd => {
                    if !allows_isolate {
                        return Err(
                            "cloud mode forbids isolate (wasmtime/workerd) unless MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES includes isolate"
                                .to_owned(),
                        );
                    }
                    let ready = match self {
                        Self::Wasmtime => report.isolate.wasmtime_available,
                        Self::Workerd => report.isolate.workerd_available,
                        _ => report.isolate.any_available(),
                    };
                    if ready {
                        Ok(RuntimeBackendKind::Isolate)
                    } else {
                        Err(format!(
                            "cloud isolate runtime ({self:?}) requested but neither wasmtime nor workerd is available"
                        ))
                    }
                }
                Self::LinuxNamespace => {
                    if !allows_container {
                        return Err(
                            "cloud mode forbids linux-ns (container) unless MABOX_ALLOWED_CLOUD_ISOLATION_CLASSES includes container"
                                .to_owned(),
                        );
                    }
                    if !container_gate {
                        return Err(
                            "cloud mode forbids linux-ns (container) without MABOX_TRUSTED_INTERNAL_CLUSTER=true or MABOX_TRUSTED_TENANT_SCOPE=<tenant>"
                                .to_owned(),
                        );
                    }
                    if report.linux_ns.available {
                        Ok(RuntimeBackendKind::LinuxNamespace)
                    } else {
                        let detail = report
                            .linux_ns
                            .detail
                            .as_deref()
                            .unwrap_or("Linux namespaces are unavailable");
                        Err(format!(
                            "cloud linux-ns runtime requested but unavailable ({detail})"
                        ))
                    }
                }
                Self::Container => Err(
                    "cloud mode unconditionally forbids Docker/Podman container daemon runtime; use Firecracker, gVisor, trusted daemonless crun/linux-ns, or isolate"
                        .to_owned(),
                ),
                Self::AppleVz | Self::Wsl | Self::InMemory => Err(format!(
                    "cloud mode forbids runtime {self:?}; unset MABOX_CLOUD_ONLY / MABOX_PROFILE=cloud for local development"
                )),
            };
        }

        match self {
            Self::Firecracker => {
                if !report.firecracker.kvm {
                    return Err(
                        "Firecracker requires a Linux host with readable and writable /dev/kvm"
                            .to_owned(),
                    );
                }
                if !report.firecracker_artifacts_configured {
                    return Err(
                        "Firecracker requires MABOX_FIRECRACKER_BIN and MABOX_KERNEL_IMAGE"
                            .to_owned(),
                    );
                }
                Ok(RuntimeBackendKind::Firecracker)
            }
            Self::CloudHypervisor => {
                if report.cloud_hypervisor.available {
                    Ok(RuntimeBackendKind::CloudHypervisor)
                } else {
                    let detail = report
                        .cloud_hypervisor
                        .detail
                        .as_deref()
                        .unwrap_or("Linux /dev/kvm and cloud-hypervisor binary are required");
                    Err(format!(
                        "cloud-hypervisor runtime requested but unavailable ({detail})"
                    ))
                }
            }
            Self::AppleVz => {
                if report.apple_vz.available {
                    Ok(RuntimeBackendKind::AppleVz)
                } else {
                    let detail = report
                        .apple_vz
                        .detail
                        .as_deref()
                        .unwrap_or("Apple Virtualization.framework is unavailable");
                    Err(format!(
                        "apple-vz runtime requested but unavailable ({detail})"
                    ))
                }
            }
            Self::GVisor => {
                if report.gvisor.available {
                    Ok(RuntimeBackendKind::GVisor)
                } else {
                    let detail = report
                        .gvisor
                        .detail
                        .as_deref()
                        .unwrap_or("gVisor runsc binary is unavailable");
                    Err(format!(
                        "gvisor runtime requested but unavailable ({detail})"
                    ))
                }
            }
            Self::Crun => {
                if report.crun.supported {
                    Ok(RuntimeBackendKind::Crun)
                } else {
                    let detail = report
                        .crun
                        .detail
                        .as_deref()
                        .unwrap_or("daemonless crun binary is unavailable");
                    Err(format!("crun runtime requested but unavailable ({detail})"))
                }
            }
            Self::Isolate | Self::Wasmtime | Self::Workerd => {
                let ready = match self {
                    Self::Wasmtime => report.isolate.wasmtime_available,
                    Self::Workerd => report.isolate.workerd_available,
                    _ => report.isolate.any_available(),
                };
                if ready {
                    Ok(RuntimeBackendKind::Isolate)
                } else {
                    Err(format!(
                        "isolate runtime ({self:?}) requested but matching binary (`wasmtime`/`workerd`) was not found in PATH"
                    ))
                }
            }
            Self::LinuxNamespace => {
                if report.linux_ns.available {
                    Ok(RuntimeBackendKind::LinuxNamespace)
                } else {
                    let detail = report
                        .linux_ns
                        .detail
                        .as_deref()
                        .unwrap_or("Linux namespaces are unavailable");
                    Err(format!(
                        "linux-ns runtime requested but unavailable ({detail})"
                    ))
                }
            }
            Self::Wsl => {
                if report.wsl.available {
                    Ok(RuntimeBackendKind::Wsl)
                } else {
                    let detail = report
                        .wsl
                        .detail
                        .as_deref()
                        .unwrap_or("Windows Hyper-V / WSL2 is unavailable");
                    Err(format!("wsl runtime requested but unavailable ({detail})"))
                }
            }
            Self::Container => {
                if report.container.available {
                    Ok(RuntimeBackendKind::Container)
                } else {
                    let detail = report
                        .container
                        .detail
                        .as_deref()
                        .unwrap_or("docker/podman daemon is unavailable");
                    Err(format!(
                        "container runtime requested but unavailable ({detail}); start Docker Desktop, OrbStack, Colima, or Podman"
                    ))
                }
            }
            Self::InMemory => Ok(RuntimeBackendKind::InMemory),
            Self::Auto => {
                if report.firecracker.kvm && report.firecracker_artifacts_configured {
                    Ok(RuntimeBackendKind::Firecracker)
                } else if report.apple_vz.available {
                    Ok(RuntimeBackendKind::AppleVz)
                } else if report.linux_ns.available {
                    Ok(RuntimeBackendKind::LinuxNamespace)
                } else if report.gvisor.available {
                    Ok(RuntimeBackendKind::GVisor)
                } else if report.crun.supported {
                    Ok(RuntimeBackendKind::Crun)
                } else if report.wsl.available {
                    Ok(RuntimeBackendKind::Wsl)
                } else if report.container.available {
                    Ok(RuntimeBackendKind::Container)
                } else {
                    let hint = if report.os == "macos" {
                        report.apple_vz.detail.as_deref().unwrap_or(
                            "run `mabox init` to set up Apple Virtualization.framework artifacts",
                        )
                    } else if report.os == "windows" {
                        report
                            .wsl
                            .detail
                            .as_deref()
                            .unwrap_or("enable WSL2 (`wsl --install`)")
                    } else {
                        report.linux_ns.detail.as_deref().unwrap_or(
                            "enable /dev/kvm + Firecracker or run `mabox init` for Linux namespaces",
                        )
                    };
                    Err(format!(
                        "no isolated local sandbox runtime is ready on {}/{} ({hint})",
                        report.os, report.arch
                    ))
                }
            }
        }
    }
}

/// Host probe summary for gVisor (`runsc`) user-space kernel isolation (ADR-014).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GVisorCapabilities {
    pub supported: bool,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub nvproxy_available: bool,
    #[serde(default)]
    pub erofs: RunscErofsCapabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cuda_driver_version: Option<String>,
    #[serde(default)]
    pub gpu_vram_mib: u32,
    #[serde(default)]
    pub cuda_checkpoint_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cuda_checkpoint_binary: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Probes whether gVisor (`runsc`) is installed on this Linux host and whether
/// NVIDIA host devices (`/dev/nvidiactl`) and `cuda-checkpoint` (R550+) are
/// available for `--nvproxy` GPU passthrough & VRAM scale-to-zero (#93).
#[must_use]
pub fn probe_gvisor_capabilities() -> GVisorCapabilities {
    if !cfg!(target_os = "linux") {
        return GVisorCapabilities {
            supported: false,
            available: false,
            binary: None,
            version: None,
            nvproxy_available: false,
            erofs: RunscErofsCapabilities::default(),
            gpu_arch: None,
            cuda_driver_version: None,
            gpu_vram_mib: 0,
            cuda_checkpoint_available: false,
            cuda_checkpoint_binary: None,
            detail: Some("gVisor (runsc) requires a Linux host".to_owned()),
        };
    }

    let binary = env::var_os("MABOX_RUNSC_BIN")
        .map(PathBuf::from)
        .filter(|path| path.is_file())
        .or_else(|| find_binary_on_path("runsc"));
    let nvproxy_available = std::path::Path::new("/dev/nvidiactl").exists();
    let gpu_probe = if nvproxy_available || env::var_os("MABOX_NVIDIA_SMI_BIN").is_some() {
        crate::engine_kit::probe_host_nvidia_gpu_capabilities()
    } else {
        crate::engine_kit::NvidiaGpuProbeInfo::default()
    };

    let Some(bin_path) = binary else {
        return GVisorCapabilities {
            supported: true,
            available: false,
            binary: None,
            version: None,
            nvproxy_available,
            erofs: RunscErofsCapabilities::default(),
            gpu_arch: gpu_probe.gpu_arch,
            cuda_driver_version: gpu_probe.driver_version,
            gpu_vram_mib: gpu_probe.gpu_vram_mib,
            cuda_checkpoint_available: gpu_probe.cuda_checkpoint_available,
            cuda_checkpoint_binary: gpu_probe.cuda_checkpoint_bin,
            detail: Some("`runsc` binary not found in MABOX_RUNSC_BIN or PATH".to_owned()),
        };
    };

    let erofs = probe_runsc_erofs_support(&bin_path);
    let version = erofs.runsc_version.clone().or_else(|| {
        Command::new(&bin_path)
            .arg("--version")
            .stdin(Stdio::null())
            .output()
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| {
                String::from_utf8(output.stdout)
                    .ok()
                    .and_then(|raw| raw.lines().next().map(|line| line.trim().to_owned()))
                    .filter(|line| !line.is_empty())
            })
    });

    GVisorCapabilities {
        supported: true,
        available: true,
        binary: Some(bin_path),
        version,
        nvproxy_available,
        erofs,
        gpu_arch: gpu_probe.gpu_arch,
        cuda_driver_version: gpu_probe.driver_version,
        gpu_vram_mib: gpu_probe.gpu_vram_mib,
        cuda_checkpoint_available: gpu_probe.cuda_checkpoint_available,
        cuda_checkpoint_binary: gpu_probe.cuda_checkpoint_bin,
        detail: None,
    }
}

fn find_binary_on_path(binary_name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Complete observational host capability report across Firecracker/KVM,
/// OS-native virtualization/namespaces, gVisor, and optional container engines.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HostRuntimeReport {
    pub os: String,
    pub arch: String,
    #[serde(default)]
    pub host_kernel: mabox_firecracker::HostKernelCapabilities,
    pub firecracker: FirecrackerHostReport,
    #[serde(default)]
    pub firecracker_caps: mabox_firecracker::FirecrackerCapabilities,
    #[serde(default)]
    pub cloud_hypervisor: CloudHypervisorCapabilities,
    pub firecracker_artifacts_configured: bool,
    pub uffd_supported: bool,
    pub lazy_memory: LazyMemoryReport,
    pub apple_vz: AppleVzCapabilities,
    #[serde(default)]
    pub gvisor: GVisorCapabilities,
    #[serde(default)]
    pub crun: CrunCapabilities,
    #[serde(default)]
    pub isolate: IsolateCapabilities,
    pub linux_ns: LinuxNamespaceCapabilities,
    pub wsl: WslCapabilities,
    pub container: ContainerCapabilities,
    pub recommended_local_backend: Option<RuntimeBackendKind>,
}

/// Serializable summary of Linux KVM/vsock/tun capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FirecrackerHostReport {
    pub kvm: bool,
    pub vsock: bool,
    pub tun: bool,
}

impl From<HostCapabilities> for FirecrackerHostReport {
    fn from(value: HostCapabilities) -> Self {
        Self {
            kvm: value.kvm,
            vsock: value.vsock,
            tun: value.tun,
        }
    }
}

/// Serializable summary of Linux lazy-memory kernel capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct LazyMemoryReport {
    pub ublk: bool,
    pub io_uring: bool,
    pub soft_dirty: bool,
    pub process_vm_readv: bool,
    pub nvme: bool,
}

impl From<LazyMemoryCapabilities> for LazyMemoryReport {
    fn from(value: LazyMemoryCapabilities) -> Self {
        Self {
            ublk: value.ublk,
            io_uring: value.io_uring,
            soft_dirty: value.soft_dirty,
            process_vm_readv: value.process_vm_readv,
            nvme: value.nvme,
        }
    }
}

/// Computes the default advertised GPU capacity for a node when
/// `MABOX_CAPACITY_GPUS` is not explicitly overridden.
///
/// Only `CloudHypervisor` auto-advertises discovered `vfio-pci` GPU slots;
/// other backends default to `0` unless configured explicitly.
#[must_use]
pub fn default_advertised_gpu_capacity(
    backend_kind: RuntimeBackendKind,
    host_report: &HostRuntimeReport,
) -> u32 {
    if backend_kind == RuntimeBackendKind::CloudHypervisor {
        u32::try_from(host_report.cloud_hypervisor.vfio_gpus.len()).unwrap_or(0)
    } else {
        0
    }
}

/// Probes every host capability needed by `mabox doctor`, `mabox dev`, and
/// `mabox-node-agent preflight`.
#[must_use]
pub fn probe_host_runtime_report() -> HostRuntimeReport {
    let host = probe_host_capabilities();
    let cloud_hypervisor = probe_cloud_hypervisor_capabilities();
    let lazy = probe_lazy_memory_capabilities();
    let apple_vz = probe_apple_vz_capabilities();
    let gvisor = probe_gvisor_capabilities();
    let crun = probe_crun_capabilities();
    let isolate = probe_isolate_capabilities();
    let linux_ns = probe_linux_namespace_capabilities();
    let wsl = probe_wsl_capabilities();
    let container = probe_container_capabilities();
    let firecracker_bin = env::var_os("MABOX_FIRECRACKER_BIN")
        .map(PathBuf::from)
        .filter(|path| path.is_file());
    let firecracker_caps = firecracker_bin
        .as_deref()
        .map(crate::probe_firecracker_capabilities)
        .or_else(|| {
            find_binary_on_path("firecracker").map(|p| crate::probe_firecracker_capabilities(&p))
        })
        .unwrap_or_default();
    let host_kernel = mabox_firecracker::HostKernelCapabilities::probe_current();
    let kernel_image = env::var_os("MABOX_KERNEL_IMAGE")
        .map(PathBuf::from)
        .filter(|path| path.is_file());
    let firecracker_artifacts_configured = firecracker_bin.is_some() && kernel_image.is_some();

    let recommended_local_backend = if host.kvm && firecracker_artifacts_configured {
        Some(RuntimeBackendKind::Firecracker)
    } else if apple_vz.available {
        Some(RuntimeBackendKind::AppleVz)
    } else if linux_ns.available {
        Some(RuntimeBackendKind::LinuxNamespace)
    } else if gvisor.available {
        Some(RuntimeBackendKind::GVisor)
    } else if crun.supported {
        Some(RuntimeBackendKind::Crun)
    } else if wsl.available {
        Some(RuntimeBackendKind::Wsl)
    } else if container.available {
        Some(RuntimeBackendKind::Container)
    } else {
        None
    };

    HostRuntimeReport {
        os: env::consts::OS.to_owned(),
        arch: env::consts::ARCH.to_owned(),
        host_kernel,
        firecracker: host.into(),
        firecracker_caps,
        cloud_hypervisor,
        firecracker_artifacts_configured,
        uffd_supported: uffd_is_supported(),
        lazy_memory: lazy.into(),
        apple_vz,
        gvisor,
        crun,
        isolate,
        linux_ns,
        wsl,
        container,
        recommended_local_backend,
    }
}

/// Parses macOS `vm_stat` output together with total physical memory (`total_mib`)
/// to estimate available host RAM for overcommit and `virtio-balloon` pressure
/// control.
///
/// When standard macOS `vm_stat` counters (`Anonymous pages:` and `Pages wired down:`)
/// are present, computes non-reclaimable memory using Activity Monitor / Mach VM
/// accounting:
/// `used_pages = (anonymous - purgeable) + wired + compressor`
/// so inactive anonymous pages are not mistakenly counted as free RAM.
#[must_use]
pub fn parse_macos_vm_stat(vm_stat_output: &str, total_mib: u64) -> Option<HostMemoryInfo> {
    if total_mib == 0 {
        return None;
    }
    let mut page_size: u64 = if cfg!(target_arch = "aarch64") {
        16_384
    } else {
        4_096
    };
    let mut free_pages: Option<u64> = None;
    let mut inactive_pages: Option<u64> = None;
    let mut speculative_pages: Option<u64> = None;
    let mut purgeable_pages: Option<u64> = None;
    let mut wired_pages: Option<u64> = None;
    let mut compressor_pages: Option<u64> = None;
    let mut anonymous_pages: Option<u64> = None;
    let mut file_backed_pages: Option<u64> = None;

    for line in vm_stat_output.lines() {
        if let Some(rest) = line.split("page size of ").nth(1)
            && let Some(bytes_str) = rest.split_whitespace().next()
            && let Ok(bytes) = bytes_str.parse::<u64>()
            && bytes >= 4096
        {
            page_size = bytes;
            continue;
        }
        let Some((key, rhs)) = line.split_once(':') else {
            continue;
        };
        let Ok(pages) = rhs.trim().trim_end_matches('.').parse::<u64>() else {
            continue;
        };
        match key.trim() {
            "Pages free" => free_pages = Some(pages),
            "Pages inactive" => inactive_pages = Some(pages),
            "Pages speculative" => speculative_pages = Some(pages),
            "Pages purgeable" => purgeable_pages = Some(pages),
            "Pages wired down" => wired_pages = Some(pages),
            "Pages occupied by compressor" => compressor_pages = Some(pages),
            "Anonymous pages" => anonymous_pages = Some(pages),
            "File-backed pages" => file_backed_pages = Some(pages),
            _ => {}
        }
    }

    let available_mib = if let (Some(anonymous), Some(wired)) = (anonymous_pages, wired_pages) {
        let app_pages = anonymous.saturating_sub(purgeable_pages.unwrap_or(0));
        let used_pages = app_pages
            .saturating_add(wired)
            .saturating_add(compressor_pages.unwrap_or(0));
        let used_mib = used_pages
            .saturating_mul(page_size)
            .saturating_div(1024 * 1024);
        total_mib.saturating_sub(used_mib)
    } else if let Some(file_backed) = file_backed_pages {
        let reclaimable_pages = free_pages
            .unwrap_or(0)
            .saturating_add(speculative_pages.unwrap_or(0))
            .saturating_add(purgeable_pages.unwrap_or(0))
            .saturating_add(file_backed);
        reclaimable_pages
            .saturating_mul(page_size)
            .saturating_div(1024 * 1024)
            .min(total_mib)
    } else if free_pages.is_some()
        || inactive_pages.is_some()
        || speculative_pages.is_some()
        || purgeable_pages.is_some()
    {
        let reclaimable_pages = free_pages
            .unwrap_or(0)
            .saturating_add(inactive_pages.unwrap_or(0))
            .saturating_add(speculative_pages.unwrap_or(0))
            .saturating_add(purgeable_pages.unwrap_or(0));
        reclaimable_pages
            .saturating_mul(page_size)
            .saturating_div(1024 * 1024)
            .min(total_mib)
    } else {
        return None;
    };

    Some(HostMemoryInfo {
        total_mib,
        available_mib,
        zram: None,
    })
}

/// Detects total and currently available physical host memory across Linux
/// (`/proc/meminfo` + active `/dev/zram*`), macOS (`sysctl hw.memsize` + `vm_stat`),
/// and Windows.
#[must_use]
pub fn detect_local_host_memory_info() -> Option<HostMemoryInfo> {
    if let Some(info) = super::detect_host_memory() {
        return Some(info);
    }
    let total_mib = detect_local_host_memory_mib()?;
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("vm_stat")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            && output.status.success()
            && let Some(info) =
                parse_macos_vm_stat(&String::from_utf8_lossy(&output.stdout), total_mib)
        {
            return Some(info);
        }
    }
    Some(HostMemoryInfo {
        total_mib,
        available_mib: total_mib,
        zram: None,
    })
}

/// Detects usable host memory in MiB for local node capacity reporting across
/// Linux, macOS, and Windows.
#[must_use]
pub fn detect_local_host_memory_mib() -> Option<u64> {
    if let Some(info) = super::detect_host_memory() {
        return Some(info.total_mib);
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("sysctl")
            .arg("-n")
            .arg("hw.memsize")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            && output.status.success()
            && let Ok(bytes) = String::from_utf8_lossy(&output.stdout)
                .trim()
                .parse::<u64>()
        {
            return Some(bytes / (1024 * 1024));
        }
    }
    let container = probe_container_capabilities();
    if let Some(binary) = container.binary
        && container.available
        && let Ok(output) = Command::new(binary)
            .arg("info")
            .arg("--format")
            .arg("{{.MemTotal}}")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        && output.status.success()
        && let Ok(bytes) = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<u64>()
        && bytes > 0
    {
        return Some(bytes / (1024 * 1024));
    }
    None
}

/// Errors returned by [`ManagedRuntime`].
#[derive(Debug)]
pub enum ManagedRuntimeError {
    Firecracker(FirecrackerRuntimeError),
    CloudHypervisor(CloudHypervisorRuntimeError),
    AppleVz(AppleVzRuntimeError),
    GVisor(GVisorRuntimeError),
    Crun(CrunRuntimeError),
    Isolate(IsolateRuntimeError),
    LinuxNamespace(LinuxNamespaceError),
    Wsl(WslRuntimeError),
    Container(ContainerRuntimeError),
    InMemory(InMemoryRuntimeError),
}

impl fmt::Display for ManagedRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Firecracker(error) => error.fmt(formatter),
            Self::CloudHypervisor(error) => error.fmt(formatter),
            Self::AppleVz(error) => error.fmt(formatter),
            Self::GVisor(error) => error.fmt(formatter),
            Self::Crun(error) => error.fmt(formatter),
            Self::Isolate(error) => error.fmt(formatter),
            Self::LinuxNamespace(error) => error.fmt(formatter),
            Self::Wsl(error) => error.fmt(formatter),
            Self::Container(error) => error.fmt(formatter),
            Self::InMemory(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for ManagedRuntimeError {}

/// Runtime dispatcher unifying cloud Firecracker, gVisor (`runsc`), daemonless
/// `crun`, L0 `Isolate` (`wasmtime`/`workerd`), OS-native local runtimes
/// (`AppleVz`, `LinuxNamespace`, `Wsl`), optional `Container`, and `InMemory`
/// behind the exact same [`RuntimeControl`] contract.
#[derive(Debug)]
pub enum ManagedRuntime {
    Firecracker(Box<FirecrackerRuntime>),
    CloudHypervisor(Box<CloudHypervisorRuntime>),
    AppleVz(Box<AppleVzRuntime>),
    GVisor(Box<GVisorRuntime>),
    Crun(Box<CrunRuntime>),
    Isolate(Box<IsolateRuntime>),
    LinuxNamespace(Box<LinuxNamespaceRuntime>),
    Wsl(Box<WslRuntime>),
    Container(Box<ContainerRuntime>),
    InMemory(Box<InMemoryRuntime>),
}

/// Lock-free handle for reading host-observed egress hostnames of a running
/// sandbox without acquiring the runtime shard mutex.
#[derive(Clone, Debug, Default)]
pub enum EgressHostsReader {
    #[default]
    Empty,
    Proxy(mabox_proxy::ObservedEgressHostsHandle),
    InMemory(std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>),
}

impl EgressHostsReader {
    /// Returns deduplicated, sorted lowercase egress hostnames observed so far.
    #[must_use]
    pub fn observed_egress_hosts(&self) -> Vec<String> {
        match self {
            Self::Empty => Vec::new(),
            Self::Proxy(handle) => handle.observed_egress_hosts(),
            Self::InMemory(hosts) => hosts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .cloned()
                .collect(),
        }
    }
}

/// Lock-free handle allowing concurrent guest `exec`, signal delivery, native
/// binary `fs`, and streaming tar `archive` RPCs against the same running
/// sandbox without holding the runtime mutex.
#[derive(Clone, Debug)]
pub enum ConcurrentExecHandle {
    Firecracker(FirecrackerExecHandle),
    AppleVz(VzExecHandle),
    GVisor(GVisorExecHandle),
    Crun(CrunExecHandle),
    Container(ContainerExecHandle),
    LinuxNamespace(LinuxNamespaceExecHandle),
    InMemory(InMemoryExecHandle),
}

impl ConcurrentExecHandle {
    /// Returns `true` when this handle can be safely cached in the worker's
    /// lock-free per-sandbox handle table across concurrent RPCs.
    #[must_use]
    pub const fn is_cacheable(&self) -> bool {
        match self {
            Self::Firecracker(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Container(_)
            | Self::LinuxNamespace(_)
            | Self::InMemory(_) => true,
            Self::AppleVz(handle) => handle.is_cacheable(),
        }
    }

    /// Executes one command directly against the running sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] when guest transport fails.
    pub fn exec(&self, request: &ExecRequest) -> Result<GuestExecResult, ManagedRuntimeError> {
        let mut noop = |_: GuestOutputStream, _: &[u8]| {};
        self.exec_streaming(request, None, &mut noop)
    }

    /// Executes one command directly against the running sandbox, invoking
    /// `on_chunk` as live stdout/stderr chunks arrive.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] when guest transport fails.
    pub fn exec_streaming(
        &self,
        request: &ExecRequest,
        exec_id: Option<&str>,
        on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
    ) -> Result<GuestExecResult, ManagedRuntimeError> {
        match self {
            Self::Firecracker(handle) => handle
                .exec_streaming(request, exec_id, on_chunk)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(handle) => handle
                .exec_streaming(request, exec_id, on_chunk)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(handle) => handle
                .exec_streaming(request, exec_id, on_chunk)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(handle) => handle
                .exec_streaming(request, exec_id, on_chunk)
                .map_err(ManagedRuntimeError::Crun),
            Self::Container(handle) => handle
                .exec_streaming(request, exec_id, on_chunk)
                .map_err(ManagedRuntimeError::Container),
            Self::LinuxNamespace(handle) => handle
                .exec_streaming(request, exec_id, on_chunk)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::InMemory(handle) => handle
                .exec_streaming(request, exec_id, on_chunk)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    /// Sends a POSIX signal to an active guest exec process group.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on transport failure.
    pub fn signal_exec(
        &self,
        target_request_id: Option<u64>,
        exec_id: Option<&str>,
        signal: ExecSignal,
    ) -> Result<GuestExecSignalResult, ManagedRuntimeError> {
        let rpc_id = next_handle_rpc_id();
        match self {
            Self::Firecracker(handle) => handle
                .signal_exec(rpc_id, target_request_id, exec_id, signal)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(handle) => handle
                .signal_exec(rpc_id, target_request_id, exec_id, signal)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(handle) => handle
                .signal_exec(target_request_id, exec_id, signal)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(handle) => handle
                .signal_exec(target_request_id, exec_id, signal)
                .map_err(ManagedRuntimeError::Crun),
            Self::Container(handle) => handle
                .signal_exec(target_request_id, exec_id, signal)
                .map_err(ManagedRuntimeError::Container),
            Self::LinuxNamespace(handle) => handle
                .signal_exec(target_request_id, exec_id, signal)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::InMemory(handle) => handle
                .signal_exec(target_request_id, exec_id, signal)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    /// Lists active exec processes currently running inside the sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on transport failure.
    pub fn list_processes(&self) -> Result<Vec<ActiveExecProcess>, ManagedRuntimeError> {
        let rpc_id = next_handle_rpc_id();
        match self {
            Self::Firecracker(handle) => handle
                .list_processes(rpc_id)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(handle) => handle
                .list_processes(rpc_id)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(handle) => handle.list_processes().map_err(ManagedRuntimeError::GVisor),
            Self::Crun(handle) => handle.list_processes().map_err(ManagedRuntimeError::Crun),
            Self::Container(handle) => handle
                .list_processes()
                .map_err(ManagedRuntimeError::Container),
            Self::LinuxNamespace(handle) => handle
                .list_processes()
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::InMemory(handle) => handle
                .list_processes()
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    /// Reads binary file bytes directly from the guest without spawning a shell.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on transport or filesystem failure.
    pub fn read_file(
        &self,
        path: &str,
        max_bytes: Option<u64>,
    ) -> Result<GuestFileData, ManagedRuntimeError> {
        let rpc_id = next_handle_rpc_id();
        match self {
            Self::Firecracker(handle) => handle
                .read_file(rpc_id, path, max_bytes)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(handle) => handle
                .read_file(rpc_id, path, max_bytes)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(handle) => handle
                .read_file(path, max_bytes)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(handle) => handle
                .read_file(path, max_bytes)
                .map_err(ManagedRuntimeError::Crun),
            Self::Container(handle) => handle
                .read_file(path, max_bytes)
                .map_err(ManagedRuntimeError::Container),
            Self::LinuxNamespace(handle) => handle
                .read_file(path, max_bytes)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::InMemory(handle) => handle
                .read_file(path, max_bytes)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    /// Writes binary file bytes directly to the guest without spawning a shell.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on transport or filesystem failure.
    pub fn write_file(
        &self,
        path: &str,
        data: Vec<u8>,
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, ManagedRuntimeError> {
        let rpc_id = next_handle_rpc_id();
        match self {
            Self::Firecracker(handle) => handle
                .write_file(rpc_id, path, data, mode, create_parents)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(handle) => handle
                .write_file(rpc_id, path, data, mode, create_parents)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(handle) => handle
                .write_file(path, data, mode, create_parents)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(handle) => handle
                .write_file_with_mode(path, &data, mode, create_parents)
                .map_err(ManagedRuntimeError::Crun),
            Self::Container(handle) => handle
                .write_file(path, data, mode, create_parents)
                .map_err(ManagedRuntimeError::Container),
            Self::LinuxNamespace(handle) => handle
                .write_file(path, data, mode, create_parents)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::InMemory(handle) => handle
                .write_file(path, data, mode, create_parents)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    /// Queries metadata for a guest path.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on transport or filesystem failure.
    pub fn stat_path(&self, path: &str) -> Result<GuestPathStat, ManagedRuntimeError> {
        let rpc_id = next_handle_rpc_id();
        match self {
            Self::Firecracker(handle) => handle
                .stat_path(rpc_id, path)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(handle) => handle
                .stat_path(rpc_id, path)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(handle) => handle.stat_path(path).map_err(ManagedRuntimeError::GVisor),
            Self::Crun(handle) => handle.stat_path(path).map_err(ManagedRuntimeError::Crun),
            Self::Container(handle) => handle
                .stat_path(path)
                .map_err(ManagedRuntimeError::Container),
            Self::LinuxNamespace(handle) => handle
                .stat_path(path)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::InMemory(handle) => handle
                .stat_path(path)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    /// Lists entries inside a guest directory.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on transport or filesystem failure.
    pub fn list_dir(&self, path: &str) -> Result<Vec<GuestDirEntry>, ManagedRuntimeError> {
        let rpc_id = next_handle_rpc_id();
        match self {
            Self::Firecracker(handle) => handle
                .list_dir(rpc_id, path)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(handle) => handle
                .list_dir(rpc_id, path)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(handle) => handle.list_dir(path).map_err(ManagedRuntimeError::GVisor),
            Self::Crun(handle) => handle.list_dir(path).map_err(ManagedRuntimeError::Crun),
            Self::Container(handle) => handle
                .list_dir(path)
                .map_err(ManagedRuntimeError::Container),
            Self::LinuxNamespace(handle) => handle
                .list_dir(path)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::InMemory(handle) => handle.list_dir(path).map_err(ManagedRuntimeError::InMemory),
        }
    }

    /// Streams a tar archive of a guest file or directory to `on_chunk`.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on transport or archive failure.
    pub fn archive_download(
        &self,
        path: &str,
        max_bytes: Option<u64>,
        on_chunk: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<GuestArchiveStats, ManagedRuntimeError> {
        let rpc_id = next_handle_rpc_id();
        match self {
            Self::Firecracker(handle) => handle
                .archive_download(rpc_id, path, max_bytes, on_chunk)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(handle) => handle
                .archive_download(rpc_id, path, max_bytes, on_chunk)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(handle) => handle
                .archive_download(path, max_bytes, on_chunk)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(handle) => handle
                .archive_download(path, max_bytes, on_chunk)
                .map_err(ManagedRuntimeError::Crun),
            Self::Container(handle) => handle
                .archive_download(path, max_bytes, on_chunk)
                .map_err(ManagedRuntimeError::Container),
            Self::LinuxNamespace(handle) => handle
                .archive_download(path, max_bytes, on_chunk)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::InMemory(handle) => handle
                .archive_download(path, max_bytes, on_chunk)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    /// Streams a tar archive upload into `dest_dir` inside the guest.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on transport or archive failure.
    pub fn archive_upload(
        &self,
        dest_dir: &str,
        create_parents: bool,
        max_bytes: Option<u64>,
        reader: &mut dyn io::Read,
    ) -> Result<GuestArchiveStats, ManagedRuntimeError> {
        let rpc_id = next_handle_rpc_id();
        match self {
            Self::Firecracker(handle) => handle
                .archive_upload(rpc_id, dest_dir, create_parents, max_bytes, reader)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(handle) => handle
                .archive_upload(rpc_id, dest_dir, create_parents, max_bytes, reader)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(handle) => handle
                .archive_upload(dest_dir, create_parents, max_bytes, reader)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(handle) => handle
                .archive_upload(dest_dir, create_parents, max_bytes, reader)
                .map_err(ManagedRuntimeError::Crun),
            Self::Container(handle) => handle
                .archive_upload(dest_dir, create_parents, max_bytes, reader)
                .map_err(ManagedRuntimeError::Container),
            Self::LinuxNamespace(handle) => handle
                .archive_upload(dest_dir, create_parents, max_bytes, reader)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::InMemory(handle) => handle
                .archive_upload(dest_dir, create_parents, max_bytes, reader)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }
}

/// Host-side command specification for bridging clean 3-pipe stdio into a
/// running local sandbox that does not expose a Virtio-VSOCK socket (Issue #289).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalPipeExecSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: std::collections::BTreeMap<String, String>,
}

impl ManagedRuntime {
    /// Returns the active backend kind.
    #[must_use]
    pub const fn backend_kind(&self) -> RuntimeBackendKind {
        match self {
            Self::Firecracker(_) => RuntimeBackendKind::Firecracker,
            Self::CloudHypervisor(_) => RuntimeBackendKind::CloudHypervisor,
            Self::AppleVz(_) => RuntimeBackendKind::AppleVz,
            Self::GVisor(_) => RuntimeBackendKind::GVisor,
            Self::Crun(_) => RuntimeBackendKind::Crun,
            Self::Isolate(_) => RuntimeBackendKind::Isolate,
            Self::LinuxNamespace(_) => RuntimeBackendKind::LinuxNamespace,
            Self::Wsl(_) => RuntimeBackendKind::Wsl,
            Self::Container(_) => RuntimeBackendKind::Container,
            Self::InMemory(_) => RuntimeBackendKind::InMemory,
        }
    }

    /// Returns the runtime's local OCI image cache target (`work_dir` + cache
    /// key namespace) for OCI-native backends (`Crun`, `GVisor`, `Isolate`) so
    /// background batch prewarms populate the exact cache checked at launch.
    #[must_use]
    pub fn oci_prewarm_target(&self) -> Option<(PathBuf, &'static str)> {
        match self {
            Self::Crun(runtime) => Some((runtime.work_dir().to_path_buf(), "crun-oci-v1")),
            Self::GVisor(runtime) => Some((runtime.state_dir().to_path_buf(), "gvisor-oci-v1")),
            Self::Isolate(runtime) => Some((runtime.work_dir().to_path_buf(), "isolate-oci-v1")),
            Self::Firecracker(_)
            | Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Cleans up orphaned host resources belonging to a prior crashed instance,
    /// returning the number of cleaned processes or containers.
    ///
    /// # Errors
    ///
    /// Returns the backend-specific cleanup error.
    pub fn cleanup_orphans(&self) -> Result<usize, ManagedRuntimeError> {
        let empty = HashSet::new();
        self.cleanup_orphans_skipping(&empty)
    }

    /// Cleans up orphaned host resources while skipping live sandboxes that
    /// were reattached via [`Self::reattach_sandboxes`].
    ///
    /// # Errors
    ///
    /// Returns the backend-specific cleanup error.
    pub fn cleanup_orphans_skipping(
        &self,
        skip_sandboxes: &HashSet<String>,
    ) -> Result<usize, ManagedRuntimeError> {
        let empty_slots = std::collections::BTreeSet::new();
        self.cleanup_orphans_skipping_with_slots(skip_sandboxes, &empty_slots)
    }

    /// Cleans up orphaned host resources while preserving both `skip_sandboxes`
    /// and every active/pre-warmed TAP slot in `extra_preserve_slots` collected
    /// across all worker shards and `TapSlotPool`.
    ///
    /// # Errors
    ///
    /// Returns the backend-specific cleanup error.
    pub fn cleanup_orphans_skipping_with_slots(
        &self,
        skip_sandboxes: &HashSet<String>,
        extra_preserve_slots: &std::collections::BTreeSet<u32>,
    ) -> Result<usize, ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .cleanup_orphaned_processes_skipping_with_slots(
                    skip_sandboxes,
                    extra_preserve_slots,
                )
                .map(|count| usize::try_from(count).unwrap_or(usize::MAX))
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .cleanup_orphaned_sandboxes_skipping(skip_sandboxes)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .cleanup_orphaned_processes()
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .cleanup_orphaned_sandboxes_skipping(skip_sandboxes)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .cleanup_orphaned_sandboxes_skipping(skip_sandboxes)
                .map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .cleanup_orphaned_isolates()
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .cleanup_orphaned_processes()
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime
                .cleanup_orphaned_sandboxes()
                .map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .cleanup_orphaned_containers()
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(_) => Ok(0),
        }
    }

    /// Scans local runtime state and reattaches live sandboxes owned by this
    /// backend (currently supported on `Firecracker`).
    ///
    /// # Errors
    ///
    /// Returns the backend-specific reattach error.
    pub fn reattach_sandboxes(&mut self) -> Result<ReattachReport, ManagedRuntimeError> {
        self.reattach_sandboxes_matching(|_| true)
    }

    /// Reattaches live sandboxes whose `sandbox_id` satisfies `predicate`.
    ///
    /// # Errors
    ///
    /// Returns the backend-specific reattach error.
    pub fn reattach_sandboxes_matching<F>(
        &mut self,
        predicate: F,
    ) -> Result<ReattachReport, ManagedRuntimeError>
    where
        F: FnMut(&str) -> bool,
    {
        match self {
            Self::Firecracker(runtime) => runtime
                .reattach_sandboxes_matching(predicate)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .reattach_sandboxes_matching(predicate)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::GVisor(runtime) => runtime
                .reattach_sandboxes_matching(predicate)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .reattach_sandboxes_matching(predicate)
                .map_err(ManagedRuntimeError::Crun),
            Self::AppleVz(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => Ok(ReattachReport::default()),
        }
    }

    /// Prepares live sandboxes for a rolling worker restart, detaching
    /// reattachable microVMs or containers without killing them when supported.
    pub fn prepare_for_upgrade(&mut self) -> UpgradeDrainReport {
        match self {
            Self::Firecracker(runtime) => runtime.prepare_for_upgrade(),
            Self::CloudHypervisor(runtime) => runtime.prepare_for_upgrade(),
            Self::GVisor(runtime) => runtime.prepare_for_upgrade(),
            Self::Crun(runtime) => runtime.prepare_for_upgrade(),
            Self::AppleVz(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => UpgradeDrainReport::default(),
        }
    }

    /// Takes and clears the most recent lifecycle metering telemetry for `id`.
    pub fn take_last_telemetry(&mut self, id: &SandboxId) -> Option<SandboxTelemetrySnapshot> {
        match self {
            Self::Firecracker(runtime) => runtime.take_last_telemetry(id),
            Self::AppleVz(runtime) => runtime.take_last_telemetry(id),
            Self::GVisor(runtime) => runtime.take_last_telemetry(id),
            Self::Crun(_) | Self::Isolate(_) | Self::InMemory(_) | Self::CloudHypervisor(_) => None,
            Self::LinuxNamespace(runtime) => runtime.take_last_telemetry(id),
            Self::Wsl(runtime) => runtime.take_last_telemetry(id),
            Self::Container(runtime) => runtime.take_last_telemetry(id),
        }
    }

    /// Takes and clears host-accounted active CPU microseconds (`cgroup v2`
    /// `cpu.stat usage_usec`) for `id` when supported by the runtime backend.
    pub fn take_last_consumed_cpu_usec(&mut self, id: &SandboxId) -> Option<u64> {
        match self {
            Self::Firecracker(runtime) => runtime.take_last_consumed_cpu_usec(id),
            Self::AppleVz(_)
            | Self::CloudHypervisor(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Takes and clears whether the most recent snapshot for `id` queued a
    /// background remote upload (`CheckpointRemoteState::Uploading`).
    pub fn take_last_checkpoint_upload_pending(&mut self, id: &SandboxId) -> bool {
        match self {
            Self::Firecracker(runtime) => runtime.take_last_checkpoint_upload_pending(id),
            Self::GVisor(runtime) => runtime.take_last_checkpoint_upload_pending(id),
            Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => false,
        }
    }

    /// Takes and clears whether the most recent snapshot for `id` committed
    /// strictly locally (`CheckpointRemoteState::LocalOnly`).
    pub fn take_last_checkpoint_local_only(&mut self, id: &SandboxId) -> bool {
        match self {
            Self::Firecracker(runtime) => runtime.take_last_checkpoint_local_only(id),
            Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => false,
        }
    }

    /// Takes and clears the most recent checkpoint restore outcome (`memory` vs
    /// `disk` + optional fallback reason) for `id`.
    pub fn take_last_restore_outcome(
        &mut self,
        id: &SandboxId,
    ) -> Option<mabox_control::RestoreOutcome> {
        match self {
            Self::Firecracker(runtime) => runtime.take_last_restore_outcome(id),
            Self::AppleVz(_)
            | Self::CloudHypervisor(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Returns a cloned handle to the shared node-wide background checkpoint
    /// upload manager when enabled.
    #[must_use]
    pub fn shared_upload_manager(&self) -> Option<mabox_storage::CheckpointUploadManager> {
        match self {
            Self::Firecracker(runtime) => runtime.shared_upload_manager(),
            Self::AppleVz(_)
            | Self::CloudHypervisor(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Returns a cloned lock-free handle to the node-wide CAS [`mabox_storage::LayerStore`]
    /// for low-priority background template pre-warming without acquiring shard locks.
    #[must_use]
    pub fn shared_layer_store(&self) -> Option<mabox_storage::LayerStore> {
        match self {
            Self::Firecracker(runtime) => Some(runtime.storage().clone()),
            Self::CloudHypervisor(runtime) => Some(runtime.storage().clone()),
            Self::GVisor(runtime) => Some(runtime.storage().clone()),
            Self::Crun(runtime) => Some(runtime.storage().clone()),
            Self::Isolate(runtime) => Some(runtime.storage().clone()),
            Self::InMemory(runtime) => runtime.layer_store(),
            Self::AppleVz(_) | Self::LinuxNamespace(_) | Self::Wsl(_) | Self::Container(_) => None,
        }
    }

    /// Blocks until all queued and in-flight background remote snapshot uploads
    /// complete (used during graceful shutdown and Spot preemption drain).
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] if draining times out or fails.
    pub fn wait_for_pending_uploads(
        &self,
        timeout: std::time::Duration,
    ) -> Result<(), ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .wait_for_pending_uploads(timeout)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => Ok(()),
        }
    }

    /// Triggers progressive `virtio-balloon` and/or `cgroup v2` `memory.reclaim`
    /// across active sandboxes when host physical RAM crosses soft pressure.
    pub fn reclaim_memory_under_pressure(&mut self) -> usize {
        match self {
            Self::Firecracker(runtime) => runtime.reclaim_memory_under_pressure(),
            Self::AppleVz(runtime) => runtime.reclaim_memory_under_pressure(),
            Self::GVisor(runtime) => runtime.reclaim_memory_under_pressure(),
            Self::Crun(runtime) => runtime.reclaim_memory_under_pressure(),
            Self::CloudHypervisor(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => 0,
        }
    }

    /// Progressively deflates `virtio-balloon` across active microVMs once
    /// host physical RAM drops below `balloon_deflate_mem_pct` (Issue #145).
    ///
    /// Returns `(deflated_vms, remaining_inflated_vms)`.
    pub fn deflate_balloon_under_relief(&mut self) -> (usize, usize) {
        match self {
            Self::Firecracker(runtime) => runtime.deflate_balloon_under_relief(),
            Self::AppleVz(runtime) => runtime.deflate_balloon_under_relief(),
            Self::CloudHypervisor(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => (0, 0),
        }
    }

    /// Triggers bounded `cgroup v2` `memory.reclaim` toward `zram` on one
    /// idle-but-connected sandbox across L1 (`crun`), L2 (`gVisor`), and L3
    /// (`Firecracker`) without pausing the sandbox or dropping TCP connections.
    pub fn reclaim_sandbox_memory(&mut self, id: &SandboxId, reclaim_bytes: u64) -> bool {
        match self {
            Self::Firecracker(runtime) => runtime.reclaim_sandbox_memory(id, reclaim_bytes),
            Self::GVisor(runtime) => runtime.reclaim_memory(id, reclaim_bytes),
            Self::Crun(runtime) => runtime.reclaim_memory(id, reclaim_bytes),
            Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => false,
        }
    }

    /// Returns the configured memory limit in bytes for an active sandbox,
    /// used to size gentle idle-aware proactive reclaim steps.
    #[must_use]
    pub fn sandbox_memory_limit_bytes(&self, id: &SandboxId) -> Option<u64> {
        match self {
            Self::Firecracker(runtime) => runtime.sandbox_memory_limit_bytes(id),
            Self::GVisor(runtime) => runtime.sandbox_memory_limit_bytes(id),
            Self::Crun(runtime) => runtime.sandbox_memory_limit_bytes(id),
            Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Ensures any LRU-evicted macOS guest sandbox is transparently swapped
    /// back into one of the physical Mac's 2 active VM slots before executing
    /// guest RPCs. No-op on non-`AppleVz` backends and Linux microVMs.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError::AppleVz`] if swapping the macOS VM back
    /// into a physical slot fails.
    pub fn ensure_slot_resident(&mut self, id: &SandboxId) -> Result<bool, ManagedRuntimeError> {
        match self {
            Self::AppleVz(runtime) => runtime
                .ensure_slot_resident(id)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::Firecracker(_)
            | Self::CloudHypervisor(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => Ok(false),
        }
    }

    /// Returns a lock-free [`ConcurrentExecHandle`] when the active backend
    /// supports lock-free concurrent `exec` against the same sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] if the sandbox is absent, paused, or
    /// evicted on a backend that supports concurrent exec handles.
    pub fn concurrent_exec_handle(
        &self,
        id: &SandboxId,
    ) -> Result<Option<ConcurrentExecHandle>, ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .exec_handle(id)
                .map(|handle| Some(ConcurrentExecHandle::Firecracker(handle)))
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .concurrent_exec_handle(id)
                .map(|handle| Some(ConcurrentExecHandle::Firecracker(handle)))
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .exec_handle(id)
                .map(|handle| Some(ConcurrentExecHandle::AppleVz(handle)))
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .exec_handle(id)
                .map(|handle| Some(ConcurrentExecHandle::GVisor(handle)))
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .exec_handle(id)
                .map(|handle| Some(ConcurrentExecHandle::Crun(handle)))
                .map_err(ManagedRuntimeError::Crun),
            Self::Container(runtime) => runtime
                .exec_handle(id)
                .map(|handle| Some(ConcurrentExecHandle::Container(handle)))
                .map_err(ManagedRuntimeError::Container),
            Self::LinuxNamespace(runtime) => runtime
                .exec_handle(id)
                .map(|handle| Some(ConcurrentExecHandle::LinuxNamespace(handle)))
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::InMemory(runtime) => runtime
                .exec_handle(id)
                .map(|handle| Some(ConcurrentExecHandle::InMemory(handle)))
                .map_err(ManagedRuntimeError::InMemory),
            Self::Isolate(_) | Self::Wsl(_) => Ok(None),
        }
    }

    /// Pre-bakes a reusable golden hardware snapshot for `(vcpu_count, memory_mib)`
    /// when supported by the backend (`AppleVz`).
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] if golden baking fails.
    pub fn prewarm_golden(
        &mut self,
        vcpu_count: u8,
        memory_mib: u32,
    ) -> Result<bool, ManagedRuntimeError> {
        match self {
            Self::AppleVz(runtime) => runtime
                .prewarm_golden(vcpu_count, memory_mib)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::Firecracker(_)
            | Self::CloudHypervisor(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => Ok(false),
        }
    }

    /// Returns the active backend's primary compatibility class identifier
    /// (covering host architecture, Firecracker ABI, CPU template, kernel digest,
    /// and L0/L1 virtualization tier) when supported.
    #[must_use]
    pub fn host_compat_class_id(&self) -> Option<String> {
        match self {
            Self::Firecracker(runtime) => Some(runtime.host_runtime_compat().compat_class_id),
            Self::GVisor(runtime) => runtime.host_runtime_compat().map(|c| c.compat_class_id),
            Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Returns a cloned handle to the shared local CAS [`mabox_storage::LayerStore`]
    /// when backed by Firecracker, enabling all worker shards to share one store,
    /// one GCS client runtime, and one `lazy_memory_cache`.
    #[must_use]
    pub fn shared_storage(&self) -> Option<mabox_storage::LayerStore> {
        match self {
            Self::Firecracker(runtime) => Some(runtime.storage().clone()),
            Self::CloudHypervisor(runtime) => Some(runtime.storage().clone()),
            Self::AppleVz(runtime) => Some(runtime.storage().clone()),
            Self::GVisor(runtime) => Some(runtime.storage().clone()),
            Self::Crun(runtime) => Some(runtime.storage().clone()),
            Self::Isolate(runtime) => Some(runtime.storage().clone()),
            Self::LinuxNamespace(runtime) => Some(runtime.storage().clone()),
            Self::Wsl(runtime) => Some(runtime.storage().clone()),
            Self::Container(_) => None,
            Self::InMemory(runtime) => runtime.layer_store(),
        }
    }

    /// Returns a cloned handle to the shared pre-allocated [`crate::TapSlotPool`]
    /// when backed by Firecracker with TAP slot pooling enabled.
    #[must_use]
    pub fn shared_tap_pool(&self) -> Option<crate::TapSlotPool> {
        match self {
            Self::Firecracker(runtime) => runtime.shared_tap_pool(),
            Self::AppleVz(_)
            | Self::CloudHypervisor(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Returns a cloned handle to the shared [`crate::engine_kit::EnginePlatform`]
    /// when backed by `crun` or `gVisor` so sibling worker shards share one
    /// `VethSlotPool` and `EngineCpuPinPool` (Issue #145).
    #[must_use]
    pub fn shared_engine_platform(
        &self,
    ) -> Option<std::sync::Arc<crate::engine_kit::EnginePlatform>> {
        match self {
            Self::Crun(runtime) => Some(runtime.shared_platform()),
            Self::GVisor(runtime) => Some(runtime.shared_platform()),
            Self::Firecracker(_)
            | Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Returns a cloned handle to the shared physical CPU core allocator when
    /// backed by Firecracker.
    #[must_use]
    pub fn shared_cpu_allocator(&self) -> Option<crate::PhysicalCoreAllocator> {
        match self {
            Self::Firecracker(runtime) => Some(runtime.shared_cpu_allocator()),
            Self::AppleVz(_)
            | Self::CloudHypervisor(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Returns all active and pre-warmed TAP slot IDs owned by this runtime so
    /// sharded startup orphan cleanup never reclaims slots owned by other shards
    /// or `TapSlotPool`.
    #[must_use]
    pub fn active_tap_slots(&self) -> Vec<u32> {
        match self {
            Self::Firecracker(runtime) => runtime.active_tap_slots(),
            Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => Vec::new(),
        }
    }

    /// Returns the backing `LayerStore` root directory for lock-free
    /// cache-affinity scanning when the backend uses CAS storage.
    #[must_use]
    pub fn storage_root(&self) -> Option<PathBuf> {
        match self {
            Self::Firecracker(runtime) => Some(runtime.storage().root().to_path_buf()),
            Self::CloudHypervisor(runtime) => Some(runtime.storage().root().to_path_buf()),
            Self::AppleVz(runtime) => Some(runtime.storage().root().to_path_buf()),
            Self::GVisor(runtime) => Some(runtime.storage().root().to_path_buf()),
            Self::Crun(runtime) => Some(runtime.storage().root().to_path_buf()),
            Self::Isolate(runtime) => Some(runtime.storage().root().to_path_buf()),
            Self::LinuxNamespace(runtime) => Some(runtime.storage().root().to_path_buf()),
            Self::Wsl(runtime) => Some(runtime.storage().root().to_path_buf()),
            Self::Container(_) => None,
            Self::InMemory(runtime) => runtime.layer_store().map(|s| s.root().to_path_buf()),
        }
    }

    /// Returns the local hardware checkpoint directory when running on `AppleVz`.
    #[must_use]
    pub fn vz_checkpoints_root(&self) -> Option<PathBuf> {
        match self {
            Self::AppleVz(runtime) => runtime
                .storage()
                .root()
                .parent()
                .map(|work_dir| work_dir.join("checkpoints")),
            Self::Firecracker(_)
            | Self::CloudHypervisor(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Reclaims stale orphaned sandbox directories and writable rootfs copies
    /// that are not in `active_ids` and are older than `min_age`.
    ///
    /// # Errors
    ///
    /// Returns a backend error if the sandbox state directory cannot be scanned.
    #[allow(clippy::implicit_hasher)]
    pub fn reclaim_stale_orphan_sandbox_dirs(
        &self,
        active_ids: &HashSet<String>,
        min_age: std::time::Duration,
    ) -> Result<usize, ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .reclaim_stale_orphan_sandbox_dirs(active_ids, min_age)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::Container(runtime) => runtime
                .reclaim_stale_orphan_sandbox_dirs(active_ids, min_age)
                .map_err(ManagedRuntimeError::Container),
            Self::LinuxNamespace(runtime) => runtime
                .reclaim_stale_orphan_sandbox_dirs(active_ids, min_age)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            _ => Ok(0),
        }
    }

    /// Runs local storage GC when backed by a CAS layer store or local
    /// container checkpoint/image store.
    ///
    /// # Errors
    ///
    /// Returns any storage GC error from the backing local layer store.
    pub fn run_local_gc(&self, now: SystemTime) -> Result<Option<GcReport>, ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime.storage().gc(now).map(Some).map_err(|error| {
                ManagedRuntimeError::Firecracker(FirecrackerRuntimeError::Storage(error))
            }),
            Self::CloudHypervisor(runtime) => {
                runtime.storage().gc(now).map(Some).map_err(|error| {
                    ManagedRuntimeError::CloudHypervisor(CloudHypervisorRuntimeError::Io(
                        error.to_string(),
                    ))
                })
            }
            Self::AppleVz(runtime) => {
                runtime.storage().gc(now).map(Some).map_err(|error| {
                    ManagedRuntimeError::AppleVz(AppleVzRuntimeError::Storage(error))
                })
            }
            Self::GVisor(runtime) => {
                runtime.storage().gc(now).map(Some).map_err(|error| {
                    ManagedRuntimeError::GVisor(GVisorRuntimeError::Storage(error))
                })
            }
            Self::Crun(runtime) => runtime
                .storage()
                .gc(now)
                .map(Some)
                .map_err(|error| ManagedRuntimeError::Crun(CrunRuntimeError::Storage(error))),
            Self::Isolate(runtime) => runtime.storage().gc(now).map(Some).map_err(|error| {
                ManagedRuntimeError::Isolate(IsolateRuntimeError::Io(io::Error::other(
                    error.to_string(),
                )))
            }),
            Self::LinuxNamespace(runtime) => runtime.storage().gc(now).map(Some).map_err(|error| {
                ManagedRuntimeError::LinuxNamespace(LinuxNamespaceError::Storage(error))
            }),
            Self::Container(runtime) => {
                let ttl_secs = env::var("MABOX_LOCAL_GC_TTL_SECS")
                    .ok()
                    .and_then(|raw| raw.trim().parse::<u64>().ok())
                    .filter(|secs| *secs > 0)
                    .unwrap_or(86_400);
                let report = runtime
                    .gc_local_artifacts(&HashSet::new(), std::time::Duration::from_secs(ttl_secs))
                    .map_err(ManagedRuntimeError::Container)?;
                let deleted = u64::try_from(report.removed_checkpoints + report.removed_images)
                    .unwrap_or(u64::MAX);
                Ok(Some(GcReport {
                    scanned_blobs: deleted,
                    deleted_blobs: deleted,
                    retained_blobs: 0,
                }))
            }
            Self::Wsl(_) | Self::InMemory(_) => Ok(None),
        }
    }

    /// Runs grace-windowed cross-node remote object-store GC (`ADR-021`) when
    /// backed by a CAS layer store with a writable remote backend.
    ///
    /// # Errors
    ///
    /// Returns any storage GC error from the backing layer store.
    pub fn run_remote_gc(
        &self,
        now: SystemTime,
    ) -> Result<Option<RemoteGcReport>, ManagedRuntimeError> {
        let Some(storage) = self.shared_storage() else {
            return Ok(None);
        };
        if !storage.has_remote() {
            return Ok(None);
        }
        storage
            .gc_remote_at(now)
            .map(Some)
            .map_err(|error| match self {
                Self::AppleVz(_) => {
                    ManagedRuntimeError::AppleVz(AppleVzRuntimeError::Storage(error))
                }
                Self::GVisor(_) => ManagedRuntimeError::GVisor(GVisorRuntimeError::Storage(error)),
                Self::Crun(_) => ManagedRuntimeError::Crun(CrunRuntimeError::Storage(error)),
                Self::LinuxNamespace(_) => {
                    ManagedRuntimeError::LinuxNamespace(LinuxNamespaceError::Storage(error))
                }
                Self::Isolate(_) => ManagedRuntimeError::Isolate(IsolateRuntimeError::Io(
                    io::Error::other(error.to_string()),
                )),
                Self::Wsl(_) => ManagedRuntimeError::Wsl(WslRuntimeError::Io(io::Error::other(
                    error.to_string(),
                ))),
                Self::CloudHypervisor(_) => ManagedRuntimeError::CloudHypervisor(
                    CloudHypervisorRuntimeError::Io(error.to_string()),
                ),
                Self::Firecracker(_) | Self::Container(_) | Self::InMemory(_) => {
                    ManagedRuntimeError::Firecracker(FirecrackerRuntimeError::Storage(error))
                }
            })
    }

    /// Runs `$O(\Delta)$` remote object-store GC using an authoritative cluster
    /// live digest set (`0` remote manifest GETs) when backed by a CAS layer
    /// store with a writable remote backend.
    ///
    /// # Errors
    ///
    /// Returns any storage GC error from the backing layer store.
    pub fn run_remote_gc_with_authoritative_live_set(
        &self,
        authoritative_live: &std::collections::BTreeSet<mabox_storage::Digest>,
        now: SystemTime,
    ) -> Result<Option<RemoteGcReport>, ManagedRuntimeError> {
        let Some(storage) = self.shared_storage() else {
            return Ok(None);
        };
        if !storage.has_remote() {
            return Ok(None);
        }
        storage
            .gc_remote_with_authoritative_live_set(authoritative_live, now)
            .map(Some)
            .map_err(|error| match self {
                Self::AppleVz(_) => {
                    ManagedRuntimeError::AppleVz(AppleVzRuntimeError::Storage(error))
                }
                Self::GVisor(_) => ManagedRuntimeError::GVisor(GVisorRuntimeError::Storage(error)),
                Self::Crun(_) => ManagedRuntimeError::Crun(CrunRuntimeError::Storage(error)),
                Self::LinuxNamespace(_) => {
                    ManagedRuntimeError::LinuxNamespace(LinuxNamespaceError::Storage(error))
                }
                Self::Isolate(_) => ManagedRuntimeError::Isolate(IsolateRuntimeError::Io(
                    io::Error::other(error.to_string()),
                )),
                Self::Wsl(_) => ManagedRuntimeError::Wsl(WslRuntimeError::Io(io::Error::other(
                    error.to_string(),
                ))),
                Self::CloudHypervisor(_) => ManagedRuntimeError::CloudHypervisor(
                    CloudHypervisorRuntimeError::Io(error.to_string()),
                ),
                Self::Firecracker(_) | Self::Container(_) | Self::InMemory(_) => {
                    ManagedRuntimeError::Firecracker(FirecrackerRuntimeError::Storage(error))
                }
            })
    }

    /// Removes a deleted persistent volume's local backing image on supported runtimes.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on fatal I/O or validation errors.
    pub fn remove_volume(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<bool, ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .remove_volume(tenant, volume_id)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .remove_volume(tenant, volume_id)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::Crun(runtime) => runtime
                .remove_volume(tenant, volume_id)
                .map_err(ManagedRuntimeError::Crun),
            Self::GVisor(runtime) => runtime
                .remove_volume(tenant, volume_id)
                .map_err(ManagedRuntimeError::GVisor),
            Self::AppleVz(runtime) => runtime
                .remove_volume(tenant, volume_id)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::LinuxNamespace(runtime) => runtime
                .remove_volume(tenant, volume_id)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::InMemory(_) | Self::Isolate(_) | Self::Wsl(_) | Self::Container(_) => Ok(false),
        }
    }

    /// Executes a live `#88` `CoW` fork of an active co-located `SharedPosix`
    /// workspace on supported runtimes (#144).
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on validation or fork failure.
    pub fn fork_volume(
        &self,
        tenant: &str,
        source_volume_id: &str,
        target_volume_id: &str,
        size_mib: u64,
    ) -> Result<Option<crate::shared_posix::SharedPosixForkReport>, ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .fork_volume(tenant, source_volume_id, target_volume_id, size_mib)
                .map(Some)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .fork_volume(tenant, source_volume_id, target_volume_id, size_mib)
                .map(Some)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::Crun(runtime) => runtime
                .fork_volume(tenant, source_volume_id, target_volume_id, size_mib)
                .map(Some)
                .map_err(ManagedRuntimeError::Crun),
            Self::GVisor(runtime) => runtime
                .fork_volume(tenant, source_volume_id, target_volume_id, size_mib)
                .map(Some)
                .map_err(ManagedRuntimeError::GVisor),
            Self::AppleVz(runtime) => runtime
                .fork_volume(tenant, source_volume_id, target_volume_id, size_mib)
                .map(Some)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::InMemory(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_) => Ok(None),
        }
    }

    /// Clones a persistent volume's local backing image/directory via `CoW` on supported runtimes.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on unsupported runtimes or fatal I/O failure.
    pub fn clone_volume(
        &self,
        tenant: &str,
        src_volume_id: &str,
        dst_volume_id: &str,
    ) -> Result<std::path::PathBuf, ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .clone_volume(tenant, src_volume_id, dst_volume_id)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(runtime) => runtime
                .clone_volume(tenant, src_volume_id, dst_volume_id)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::LinuxNamespace(runtime) => runtime
                .clone_volume(tenant, src_volume_id, dst_volume_id)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::InMemory(_)
            | Self::CloudHypervisor(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::Wsl(_)
            | Self::Container(_) => Err(ManagedRuntimeError::Firecracker(
                FirecrackerRuntimeError::Policy(
                    "persistent volume cloning is unsupported on this runtime".to_owned(),
                ),
            )),
        }
    }

    /// Returns the normalized migration runtime kind used by Issue #243
    /// cross-control-plane capability negotiation (`INV-SEC18`).
    #[must_use]
    pub const fn migration_runtime_kind(
        &self,
    ) -> mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind {
        use mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind;
        match self {
            Self::Firecracker(_) => MigrationRuntimeKind::Firecracker,
            Self::CloudHypervisor(_) => MigrationRuntimeKind::CloudHypervisor,
            Self::AppleVz(_) => MigrationRuntimeKind::AppleVz,
            Self::LinuxNamespace(_) => MigrationRuntimeKind::LinuxNs,
            Self::Wsl(_) => MigrationRuntimeKind::Wsl,
            Self::GVisor(_) | Self::Crun(_) | Self::Isolate(_) | Self::Container(_) => {
                MigrationRuntimeKind::Container
            }
            Self::InMemory(_) => MigrationRuntimeKind::InMemory,
        }
    }

    /// Resolves the host backing file path for a persistent `MountKind::Volume`
    /// image for sparse cross-plane migration export/import.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on invalid volume identifiers or
    /// unsupported runtimes.
    pub fn migration_volume_path(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<PathBuf, ManagedRuntimeError> {
        match self {
            Self::AppleVz(runtime) => runtime
                .migration_volume_path(tenant, volume_id)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::Firecracker(runtime) => runtime
                .migration_volume_path(tenant, volume_id)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::LinuxNamespace(runtime) => runtime
                .migration_volume_path(tenant, volume_id)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            _ => Err(ManagedRuntimeError::Firecracker(
                FirecrackerRuntimeError::Policy(
                    "persistent block volume export/import is unsupported on this runtime"
                        .to_owned(),
                ),
            )),
        }
    }

    /// Prepares a persistent volume `.ext4` image for sparse cross-plane export
    /// (packs directory tree on `LinuxNamespace`; returns live `.ext4` path on
    /// `AppleVz` and `Firecracker`).
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on invalid volume identifiers, missing
    /// volume data, or unsupported runtimes.
    pub fn prepare_migration_volume_export(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<PathBuf, ManagedRuntimeError> {
        match self {
            Self::AppleVz(runtime) => runtime
                .migration_volume_path(tenant, volume_id)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::Firecracker(runtime) => runtime
                .migration_volume_path(tenant, volume_id)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::LinuxNamespace(runtime) => runtime
                .prepare_migration_volume_export(tenant, volume_id)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            _ => Err(ManagedRuntimeError::Firecracker(
                FirecrackerRuntimeError::Policy(
                    "persistent block volume export is unsupported on this runtime".to_owned(),
                ),
            )),
        }
    }

    /// Finalizes an imported persistent volume `.ext4` image into the runtime's
    /// native volume store (unpacks into directory tree on `LinuxNamespace`;
    /// no-op on `AppleVz` and `Firecracker` where the `.ext4` file is native).
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] if unpacking fails or the runtime is unsupported.
    pub fn finalize_migration_volume_import(
        &self,
        tenant: &str,
        volume_id: &str,
        staged_path: &std::path::Path,
    ) -> Result<(), ManagedRuntimeError> {
        match self {
            Self::AppleVz(_) | Self::Firecracker(_) => Ok(()),
            Self::LinuxNamespace(runtime) => runtime
                .finalize_migration_volume_import(tenant, volume_id, staged_path)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            _ => Err(ManagedRuntimeError::Firecracker(
                FirecrackerRuntimeError::Policy(
                    "persistent block volume import is unsupported on this runtime".to_owned(),
                ),
            )),
        }
    }

    /// Resolves the local checkpoint directory for cross-plane migration
    /// bundle export/import.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on unsupported runtimes.
    pub fn migration_checkpoint_dir(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<PathBuf, ManagedRuntimeError> {
        match self {
            Self::AppleVz(runtime) => {
                Ok(runtime.migration_checkpoint_dir(source_sandbox, checkpoint_id))
            }
            Self::Firecracker(runtime) => {
                Ok(runtime.migration_checkpoint_dir(source_sandbox, checkpoint_id))
            }
            Self::LinuxNamespace(runtime) => {
                Ok(runtime.migration_checkpoint_dir(source_sandbox, checkpoint_id))
            }
            _ => Err(ManagedRuntimeError::Firecracker(
                FirecrackerRuntimeError::Policy(
                    "checkpoint bundle export/import is unsupported on this runtime".to_owned(),
                ),
            )),
        }
    }

    /// Prepares a checkpoint bundle directory for sparse cross-plane export
    /// (materializes `LayerStore` artifacts on Firecracker; packs `rootfs.ext4`
    /// on `LinuxNamespace`; uses existing checkpoint directory on Apple VZ).
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] if the checkpoint cannot be loaded or
    /// the runtime does not support checkpoint export.
    pub fn prepare_migration_checkpoint_export(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
        include_vmstate: bool,
    ) -> Result<PathBuf, ManagedRuntimeError> {
        match self {
            Self::AppleVz(runtime) => {
                Ok(runtime.migration_checkpoint_dir(source_sandbox, checkpoint_id))
            }
            Self::Firecracker(runtime) => runtime
                .prepare_migration_checkpoint_export(source_sandbox, checkpoint_id, include_vmstate)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::LinuxNamespace(runtime) => runtime
                .prepare_migration_checkpoint_export(source_sandbox, checkpoint_id)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            _ => Err(ManagedRuntimeError::Firecracker(
                FirecrackerRuntimeError::Policy(
                    "checkpoint bundle export is unsupported on this runtime".to_owned(),
                ),
            )),
        }
    }

    /// Commits an imported checkpoint bundle directory into the runtime's
    /// native checkpoint store (`LayerStore` on Firecracker; directory unpack on
    /// `LinuxNamespace`; directory-native on Apple VZ).
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] if storage import fails.
    pub fn finalize_migration_checkpoint_import(
        &self,
        target_sandbox: &str,
        checkpoint_id: &str,
        cp_dir: &std::path::Path,
        is_memory: bool,
    ) -> Result<(), ManagedRuntimeError> {
        match self {
            Self::AppleVz(_) => Ok(()),
            Self::Firecracker(runtime) => runtime
                .finalize_migration_checkpoint_import(
                    target_sandbox,
                    checkpoint_id,
                    cp_dir,
                    is_memory,
                )
                .map_err(ManagedRuntimeError::Firecracker),
            Self::LinuxNamespace(runtime) => runtime
                .finalize_migration_checkpoint_import(target_sandbox, checkpoint_id, cp_dir)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            _ => Err(ManagedRuntimeError::Firecracker(
                FirecrackerRuntimeError::Policy(
                    "checkpoint bundle import is unsupported on this runtime".to_owned(),
                ),
            )),
        }
    }

    /// Queries the supervised OCI service process status and tail stdout/stderr logs.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] when unsupported or the guest RPC fails.
    pub fn get_service_process_status(
        &self,
        id: &SandboxId,
        tail_log_bytes: u32,
    ) -> Result<mabox_protocol::ServiceProcessStatus, ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .get_service_process_status(id, tail_log_bytes)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(runtime) => runtime
                .get_service_process_status(id, tail_log_bytes)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::InMemory(_)
            | Self::CloudHypervisor(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_) => Err(ManagedRuntimeError::Firecracker(
                FirecrackerRuntimeError::Policy(
                    "service process status query requires a Firecracker or Apple VZ microVM"
                        .to_owned(),
                ),
            )),
        }
    }

    /// Removes only the local checkpoint manifest and temporary migration pin
    /// without touching any remote object store.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] on fatal local I/O or GC failure.
    pub fn remove_checkpoint_local_only(
        &mut self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<Option<GcReport>, ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .remove_checkpoint_local_only(source_sandbox, checkpoint_id)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::InMemory(runtime) => {
                runtime.remove_checkpoint_local_only(source_sandbox, checkpoint_id);
                Ok(None)
            }
            Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_) => self.remove_checkpoint(source_sandbox, checkpoint_id),
        }
    }

    /// Removes one durable checkpoint from the active backend and runs an
    /// immediate best-effort GC pass to reclaim unreferenced CAS blobs.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] when removing the checkpoint or running
    /// storage GC fails.
    pub fn remove_checkpoint(
        &mut self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<Option<GcReport>, ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .remove_checkpoint(source_sandbox, checkpoint_id)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(runtime) => runtime
                .remove_checkpoint(source_sandbox, checkpoint_id)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .remove_checkpoint(source_sandbox, checkpoint_id)
                .map(|()| None)
                .map_err(ManagedRuntimeError::GVisor),
            Self::CloudHypervisor(_) | Self::Crun(_) | Self::Isolate(_) => Ok(None),
            Self::LinuxNamespace(runtime) => runtime
                .remove_checkpoint(source_sandbox, checkpoint_id)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime
                .remove_checkpoint(source_sandbox, checkpoint_id)
                .map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .remove_checkpoint(source_sandbox, checkpoint_id)
                .map(|()| None)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => {
                runtime.remove_checkpoint(source_sandbox, checkpoint_id);
                Ok(None)
            }
        }
    }

    /// Returns the container name for `id` when running on [`ContainerRuntime`].
    #[must_use]
    pub fn container_name(&self, id: &SandboxId) -> Option<String> {
        match self {
            Self::Container(runtime) => Some(runtime.container_name(id)),
            Self::Firecracker(_)
            | Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Executes a dynamic OCI/rootfs template build on the active backend.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] when the active backend does not support
    /// template building or the build fails.
    pub fn build_template(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
    ) -> Result<TemplateBuildOutcome, ManagedRuntimeError> {
        self.build_template_with_parent(tenant, template_id, version, spec, None)
    }

    /// Executes a dynamic OCI/rootfs or incremental CoW-forked template build
    /// on the active backend (Issue #123).
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] when the active backend does not support
    /// template building or the build fails.
    #[allow(clippy::too_many_lines)]
    pub fn build_template_with_parent(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
        parent: Option<&mabox_control::ResolvedParentTemplate>,
    ) -> Result<TemplateBuildOutcome, ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .build_template_with_parent(tenant, template_id, version, spec, parent)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(runtime) => runtime
                .build_template_with_parent(tenant, template_id, version, spec, parent)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::LinuxNamespace(runtime) => runtime
                .build_template_with_parent(tenant, template_id, version, spec, parent)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Container(runtime) => runtime
                .build_template_with_parent(tenant, template_id, version, spec, parent)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(_) => {
                let mut oci_metadata = parent.map_or_default(|p| p.oci_metadata.clone());
                for step in &spec.steps {
                    match step {
                        mabox_control::TemplateBuildStep::Env { vars } => {
                            for (k, v) in vars {
                                oci_metadata.env.insert(k.clone(), v.clone());
                            }
                        }
                        mabox_control::TemplateBuildStep::Workdir { path } => {
                            oci_metadata.working_dir = Some(path.clone());
                        }
                        _ => {}
                    }
                }
                if let Some(parent) = parent {
                    let cache_key = crate::template_builder::compute_incremental_template_cache_key(
                        parent,
                        &spec.steps,
                    );
                    let rootfs_digest = if spec.steps.is_empty() {
                        parent
                            .rootfs_digest
                            .clone()
                            .or_else(|| Some(cache_key.clone()))
                    } else {
                        parent
                            .rootfs_digest
                            .clone()
                            .or_else(|| Some(cache_key.clone()))
                    };
                    let golden_snapshot =
                        spec.bake_snapshot
                            .then(|| mabox_control::GoldenSnapshotRef {
                                source_sandbox:
                                    crate::template_builder::format_template_bake_sandbox_name(
                                        tenant,
                                        template_id,
                                        version,
                                    ),
                                checkpoint_id: format!("golden-v{version}"),
                                working_set: None,
                            });
                    Ok(TemplateBuildOutcome {
                        resolved_oci_digest: parent
                            .resolved_oci_digest
                            .clone()
                            .or_else(|| Some(format!("sha256:{cache_key}"))),
                        rootfs_digest,
                        golden_snapshot,
                        golden_vcpu_count: spec.bake_snapshot.then_some(spec.vcpu_count),
                        golden_memory_mib: spec.bake_snapshot.then_some(spec.memory_mib),
                        golden_tap_enabled: spec.bake_snapshot.then_some(false),
                        init_path: parent
                            .init_path
                            .clone()
                            .or_else(|| Some(crate::template_builder::default_oci_init_path())),
                        oci_metadata,
                        cache_key: Some(cache_key),
                        logs: vec![format!(
                            "in-memory incremental template build from parent {} ok for {template_id}",
                            parent.template_id
                        )],
                        ..TemplateBuildOutcome::default()
                    })
                } else {
                    let cache_key = crate::template_builder::compute_template_cache_key(
                        &spec.base_image,
                        &spec.steps,
                    );
                    Ok(TemplateBuildOutcome {
                        resolved_oci_digest: Some(format!("sha256:{cache_key}")),
                        rootfs_digest: Some(cache_key.clone()),
                        golden_snapshot: None,
                        init_path: Some(crate::template_builder::default_oci_init_path()),
                        oci_metadata,
                        cache_key: Some(cache_key),
                        logs: vec![format!("in-memory template build ok for {template_id}")],
                        ..TemplateBuildOutcome::default()
                    })
                }
            }
            Self::GVisor(runtime) => runtime
                .build_template_with_parent(tenant, template_id, version, spec, parent)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .build_template_with_parent(tenant, template_id, version, spec, parent)
                .map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .build_template_with_parent(tenant, template_id, version, spec, parent)
                .map_err(ManagedRuntimeError::Isolate),
            Self::CloudHypervisor(_) => Err(ManagedRuntimeError::CloudHypervisor(
                CloudHypervisorRuntimeError::UnsupportedOperation(
                    "template builds should run on Firecracker, crun, or gVisor nodes",
                ),
            )),
            Self::Wsl(_) => Err(ManagedRuntimeError::Wsl(WslRuntimeError::CommandFailed(
                "template builds on Windows require WSL2 Firecracker or --runtime container"
                    .to_owned(),
            ))),
        }
    }

    /// Returns the host-side Virtio-VSOCK Unix domain socket path for a
    /// currently running microVM sandbox (`FirecrackerRuntime` or `AppleVzRuntime`).
    #[must_use]
    pub fn sandbox_vsock_path(&self, id: &SandboxId) -> Option<PathBuf> {
        match self {
            Self::Firecracker(runtime) => runtime.sandbox_vsock_path(id),
            Self::CloudHypervisor(runtime) => runtime.sandbox_vsock_path(id),
            Self::AppleVz(runtime) => runtime.sandbox_vsock_path(id),
            Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Builds a direct 3-pipe host command specification for runtimes that do
    /// not expose a Virtio-VSOCK socket (Issue #289: `container`, `gvisor`,
    /// `crun`, `linux-ns`, `wsl`), enabling `mabox pipe`, `mabox wt pipe`,
    /// `mabox stdio`, and `mabox acp` over clean stdin/stdout/stderr pipes.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn local_pipe_exec_spec(
        &self,
        id: &SandboxId,
        program: &str,
        args: &[String],
        cwd: Option<&str>,
        env: &std::collections::BTreeMap<String, String>,
    ) -> Option<LocalPipeExecSpec> {
        match self {
            Self::Container(runtime) => {
                let mut cmd_args = vec!["exec".to_owned(), "-i".to_owned()];
                if let Some(dir) = cwd {
                    cmd_args.push("-w".to_owned());
                    cmd_args.push(dir.to_owned());
                }
                for (k, v) in env {
                    cmd_args.push("-e".to_owned());
                    cmd_args.push(format!("{k}={v}"));
                }
                cmd_args.push(runtime.container_name(id));
                cmd_args.push(program.to_owned());
                cmd_args.extend(args.iter().cloned());
                Some(LocalPipeExecSpec {
                    program: runtime.config().engine_bin.display().to_string(),
                    args: cmd_args,
                    env: std::collections::BTreeMap::new(),
                })
            }
            Self::GVisor(runtime) => {
                if !runtime.contains_sandbox(id) {
                    return None;
                }
                let mut cmd_args = vec![
                    "--root".to_owned(),
                    runtime.state_dir().display().to_string(),
                    "exec".to_owned(),
                ];
                if let Some(dir) = cwd {
                    cmd_args.push("--cwd".to_owned());
                    cmd_args.push(dir.to_owned());
                }
                for (k, v) in env {
                    cmd_args.push("--env".to_owned());
                    cmd_args.push(format!("{k}={v}"));
                }
                cmd_args.push(id.as_str().to_owned());
                cmd_args.push(program.to_owned());
                cmd_args.extend(args.iter().cloned());
                Some(LocalPipeExecSpec {
                    program: runtime.runsc_bin().display().to_string(),
                    args: cmd_args,
                    env: std::collections::BTreeMap::new(),
                })
            }
            Self::Crun(runtime) => {
                if !runtime.contains_sandbox(id) {
                    return None;
                }
                let mut cmd_args = vec![
                    "--root".to_owned(),
                    runtime.state_root().display().to_string(),
                    "exec".to_owned(),
                ];
                if let Some(dir) = cwd {
                    cmd_args.push("--cwd".to_owned());
                    cmd_args.push(dir.to_owned());
                }
                for (k, v) in env {
                    cmd_args.push("--env".to_owned());
                    cmd_args.push(format!("{k}={v}"));
                }
                cmd_args.push(id.as_str().to_owned());
                cmd_args.push(program.to_owned());
                cmd_args.extend(args.iter().cloned());
                Some(LocalPipeExecSpec {
                    program: runtime.crun_bin().display().to_string(),
                    args: cmd_args,
                    env: std::collections::BTreeMap::new(),
                })
            }
            Self::LinuxNamespace(runtime) => {
                let rootfs = runtime.sandbox_rootfs_dir(id)?;
                let mut cmd_args = vec![
                    "-U".to_owned(),
                    "-r".to_owned(),
                    "-m".to_owned(),
                    "-p".to_owned(),
                    "--fork".to_owned(),
                    "chroot".to_owned(),
                    rootfs.display().to_string(),
                ];
                if let Some(dir) = cwd {
                    cmd_args.push("/bin/sh".to_owned());
                    cmd_args.push("-c".to_owned());
                    cmd_args.push("cd \"$1\" && shift && exec \"$@\"".to_owned());
                    cmd_args.push("--".to_owned());
                    cmd_args.push(dir.to_owned());
                    cmd_args.push(program.to_owned());
                    cmd_args.extend(args.iter().cloned());
                } else {
                    cmd_args.push(program.to_owned());
                    cmd_args.extend(args.iter().cloned());
                }
                Some(LocalPipeExecSpec {
                    program: "unshare".to_owned(),
                    args: cmd_args,
                    env: env.clone(),
                })
            }
            Self::Wsl(_) => {
                let mut cmd_args = Vec::new();
                if let Ok(distro) = std::env::var("MABOX_WSL_DISTRO")
                    && !distro.trim().is_empty()
                {
                    cmd_args.push("-d".to_owned());
                    cmd_args.push(distro);
                }
                if let Some(dir) = cwd {
                    cmd_args.push("--cd".to_owned());
                    cmd_args.push(dir.to_owned());
                }
                cmd_args.push("--".to_owned());
                cmd_args.push(program.to_owned());
                cmd_args.extend(args.iter().cloned());
                Some(LocalPipeExecSpec {
                    program: "wsl.exe".to_owned(),
                    args: cmd_args,
                    env: env.clone(),
                })
            }
            Self::Firecracker(_)
            | Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::Isolate(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Returns the stored [`SandboxPolicy`] metadata for `id` when available
    /// (used to recover tenant, generation, and fence tokens on direct reattach).
    #[must_use]
    pub fn sandbox_policy(&self, id: &SandboxId) -> Option<&SandboxPolicy> {
        match self {
            Self::Firecracker(runtime) => runtime.sandbox_policy(id),
            Self::InMemory(runtime) => runtime.sandbox_policy(id),
            Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_) => None,
        }
    }

    /// Persists the latest committed `(generation, fence_token)` metadata onto
    /// `id`'s runtime record and reattach manifest when supported.
    pub fn update_sandbox_fence_metadata(
        &mut self,
        id: &SandboxId,
        generation: u64,
        fence_token: u64,
    ) {
        match self {
            Self::Firecracker(runtime) => {
                runtime.update_sandbox_fence_metadata(id, generation, fence_token);
            }
            Self::InMemory(runtime) => {
                runtime.update_sandbox_fence_metadata(id, generation, fence_token);
            }
            Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::GVisor(_)
            | Self::Crun(_)
            | Self::Isolate(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_) => {}
        }
    }

    /// Returns deduplicated, lexicographically sorted lowercase egress hostnames
    /// observed by the sandbox's host-side `mabox-proxy` instance (NEVER secret values).
    #[must_use]
    pub fn observed_egress_hosts(&self, id: &SandboxId) -> Vec<String> {
        match self {
            Self::Firecracker(runtime) => runtime.observed_egress_hosts(id),
            Self::CloudHypervisor(_) => Vec::new(),
            Self::AppleVz(runtime) => runtime.observed_egress_hosts(id),
            Self::GVisor(runtime) => runtime.observed_egress_hosts(id),
            Self::Crun(runtime) => runtime.observed_egress_hosts(id),
            Self::Isolate(runtime) => runtime.observed_egress_hosts(id),
            Self::LinuxNamespace(runtime) => runtime.observed_egress_hosts(id),
            Self::Wsl(runtime) => runtime.observed_egress_hosts(id),
            Self::Container(runtime) => runtime.observed_egress_hosts(id),
            Self::InMemory(runtime) => runtime.observed_egress_hosts(id),
        }
    }

    /// Returns a cloneable, lock-free reader for host-observed egress hostnames
    /// of a running sandbox so concurrent data-plane RPCs do not lock the shard.
    #[must_use]
    pub fn egress_hosts_reader(&self, id: &SandboxId) -> EgressHostsReader {
        match self {
            Self::Firecracker(runtime) => runtime
                .observed_egress_hosts_handle(id)
                .map_or(EgressHostsReader::Empty, EgressHostsReader::Proxy),
            Self::AppleVz(runtime) => runtime
                .observed_egress_hosts_handle(id)
                .map_or(EgressHostsReader::Empty, EgressHostsReader::Proxy),
            Self::GVisor(runtime) => runtime
                .observed_egress_hosts_handle(id)
                .map_or(EgressHostsReader::Empty, EgressHostsReader::Proxy),
            Self::Crun(runtime) => runtime
                .observed_egress_hosts_handle(id)
                .map_or(EgressHostsReader::Empty, EgressHostsReader::Proxy),
            Self::Container(runtime) => runtime
                .observed_egress_hosts_handle(id)
                .map_or(EgressHostsReader::Empty, EgressHostsReader::Proxy),
            Self::LinuxNamespace(runtime) => runtime
                .observed_egress_hosts_handle(id)
                .map_or(EgressHostsReader::Empty, EgressHostsReader::Proxy),
            Self::InMemory(runtime) => runtime
                .observed_egress_hosts_shared(id)
                .map_or(EgressHostsReader::Empty, EgressHostsReader::InMemory),
            Self::CloudHypervisor(_) | Self::Isolate(_) | Self::Wsl(_) => EgressHostsReader::Empty,
        }
    }

    /// Hot-reloads a running sandbox's host-side `mabox-proxy` network/upstream-proxy
    /// policy without restarting the guest VM or container.
    ///
    /// Returns anonymized `(upstream_route_id, upstream_proxy_host)` metadata on success.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] when the sandbox or its active proxy cannot be
    /// found, secret resolution fails, or the policy is invalid.
    pub fn update_egress_proxy_policy(
        &mut self,
        id: &SandboxId,
        network: &mabox_control::NetworkPolicy,
        drain_active: bool,
    ) -> Result<(Option<String>, Option<String>), ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .update_egress_proxy_policy(id, network, drain_active)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .update_network_policy(id, network)
                .map(|()| (None, None))
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .update_egress_proxy_policy(id, network, drain_active)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .update_egress_proxy_policy(id, network, drain_active)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .update_egress_proxy_policy(id, network, drain_active)
                .map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .update_egress_proxy_policy(id, network, drain_active)
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .update_egress_proxy_policy(id, network, drain_active)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime
                .update_egress_proxy_policy(id, network, drain_active)
                .map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .update_egress_proxy_policy(id, network, drain_active)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime
                .update_egress_proxy_policy(id, network, drain_active)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    /// Returns the host-side `rootfs/` directory for directory-backed runtimes
    /// (`GVisor`, `Crun`, `LinuxNamespace`), enabling direct `dormant_upper/` flush.
    #[must_use]
    pub fn sandbox_rootfs_dir(&self, id: &SandboxId) -> Option<PathBuf> {
        match self {
            Self::GVisor(runtime) => runtime.sandbox_rootfs_dir(id),
            Self::Crun(runtime) => runtime.sandbox_rootfs_dir(id),
            Self::LinuxNamespace(runtime) => runtime.sandbox_rootfs_dir(id),
            Self::Firecracker(_)
            | Self::CloudHypervisor(_)
            | Self::AppleVz(_)
            | Self::Isolate(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Applies a `dormant_upper/` OCI-whiteout `tar` delta into the live guest
    /// rootfs on guest-agent or in-memory runtimes (ADR-014 §4.2).
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] if the backend fails to apply the delta
    /// or does not support in-guest tar flush.
    pub fn apply_dormant_upper_tar(
        &self,
        id: &SandboxId,
        tar_bytes: Vec<u8>,
    ) -> Result<(), ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .apply_dormant_upper_tar(id, tar_bytes)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(runtime) => runtime
                .apply_dormant_upper_tar(id, tar_bytes)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::InMemory(runtime) => runtime
                .apply_dormant_upper_tar(id, &tar_bytes)
                .map_err(ManagedRuntimeError::InMemory),
            Self::GVisor(_) => Err(ManagedRuntimeError::GVisor(
                GVisorRuntimeError::Unsupported("apply_dormant_upper_tar"),
            )),
            Self::CloudHypervisor(_) => Err(ManagedRuntimeError::CloudHypervisor(
                CloudHypervisorRuntimeError::UnsupportedOperation("apply_dormant_upper_tar"),
            )),
            Self::Crun(_) => Err(ManagedRuntimeError::Crun(
                CrunRuntimeError::UnsupportedOperation("apply_dormant_upper_tar".to_owned()),
            )),
            Self::Isolate(_) => Err(ManagedRuntimeError::Isolate(
                IsolateRuntimeError::UnsupportedCapability("apply_dormant_upper_tar".to_owned()),
            )),
            Self::LinuxNamespace(_) => Err(ManagedRuntimeError::LinuxNamespace(
                LinuxNamespaceError::Unsupported(
                    "apply_dormant_upper_tar requires directory flush".to_owned(),
                ),
            )),
            Self::Wsl(_) => Err(ManagedRuntimeError::Wsl(WslRuntimeError::CommandFailed(
                "apply_dormant_upper_tar is unsupported on WSL runtime".to_owned(),
            ))),
            Self::Container(_) => Err(ManagedRuntimeError::Container(ContainerRuntimeError::Io(
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "apply_dormant_upper_tar is unsupported on container runtime",
                ),
            ))),
        }
    }

    /// Returns the live [`SandboxIngressTarget`] (`FirecrackerVsock`, L2
    /// `GVisor` `DirectTcp`, L1 `Crun` `DirectTcp`, or L0 `Isolate` `FixedTcp`)
    /// for registering `id` in `WorkerIngressRegistry`.
    #[must_use]
    pub fn sandbox_ingress_target(&self, id: &SandboxId) -> Option<SandboxIngressTarget> {
        match self {
            Self::Firecracker(runtime) => runtime
                .sandbox_vsock_path(id)
                .map(SandboxIngressTarget::firecracker_vsock),
            Self::CloudHypervisor(runtime) => runtime
                .sandbox_vsock_path(id)
                .map(SandboxIngressTarget::firecracker_vsock),
            Self::GVisor(runtime) => runtime.ingress_target(id),
            Self::Crun(runtime) => runtime.ingress_target(id),
            Self::Isolate(runtime) => runtime
                .ingress_endpoint(id)
                .map(|endpoint| endpoint.ingress_target),
            Self::AppleVz(runtime) => runtime
                .sandbox_vsock_path(id)
                .map(SandboxIngressTarget::firecracker_vsock),
            Self::LinuxNamespace(_) | Self::Wsl(_) | Self::Container(_) | Self::InMemory(_) => None,
        }
    }
}

impl RuntimeControl for ManagedRuntime {
    type Error = ManagedRuntimeError;

    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .launch(id, spec)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .launch(id, spec)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .launch(id, spec)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .launch(id, spec)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime.launch(id, spec).map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .launch(id, spec)
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .launch(id, spec)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime.launch(id, spec).map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .launch(id, spec)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime
                .launch(id, spec)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn launch_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .launch_with_policy(id, spec, policy)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .launch_with_policy(id, spec, policy)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .launch_with_policy(id, spec, policy)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .launch_with_policy(id, spec, policy)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .launch_with_policy(id, spec, policy)
                .map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .launch_with_policy(id, spec, policy)
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .launch_with_policy(id, spec, policy)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime
                .launch_with_policy(id, spec, policy)
                .map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .launch_with_policy(id, spec, policy)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime
                .launch_with_policy(id, spec, policy)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .exec(id, request)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .exec(id, request)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .exec(id, request)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .exec(id, request)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime.exec(id, request).map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .exec(id, request)
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .exec(id, request)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime.exec(id, request).map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .exec(id, request)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime
                .exec(id, request)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => {
                runtime.pause(id).map_err(ManagedRuntimeError::Firecracker)
            }
            Self::CloudHypervisor(runtime) => runtime
                .pause(id)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime.pause(id).map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime.pause(id).map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime.pause(id).map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime.pause(id).map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .pause(id)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime.pause(id).map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime.pause(id).map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime.pause(id).map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn snapshot(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .snapshot(id, checkpoint)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .snapshot(id, checkpoint)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .snapshot(id, checkpoint)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .snapshot(id, checkpoint)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .snapshot(id, checkpoint)
                .map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .snapshot(id, checkpoint)
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .snapshot(id, checkpoint)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime
                .snapshot(id, checkpoint)
                .map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .snapshot(id, checkpoint)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime
                .snapshot(id, checkpoint)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn live_disk_snapshot(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        metadata: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .live_disk_snapshot(id, checkpoint, metadata)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .live_disk_snapshot(id, checkpoint, metadata)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .live_disk_snapshot(id, checkpoint, metadata)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .live_disk_snapshot(id, checkpoint, metadata)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .live_disk_snapshot(id, checkpoint, metadata)
                .map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .live_disk_snapshot(id, checkpoint, metadata)
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .live_disk_snapshot(id, checkpoint, metadata)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime
                .live_disk_snapshot(id, checkpoint, metadata)
                .map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .live_disk_snapshot(id, checkpoint, metadata)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime
                .live_disk_snapshot(id, checkpoint, metadata)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn restore(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .restore(id, checkpoint)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .restore(id, checkpoint)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .restore(id, checkpoint)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .restore(id, checkpoint)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .restore(id, checkpoint)
                .map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .restore(id, checkpoint)
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .restore(id, checkpoint)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime
                .restore(id, checkpoint)
                .map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .restore(id, checkpoint)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime
                .restore(id, checkpoint)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn restore_with_policy(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .restore_with_policy(id, checkpoint, policy)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .restore_with_policy(id, checkpoint, policy)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .restore_with_policy(id, checkpoint, policy)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .restore_with_policy(id, checkpoint, policy)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .restore_with_policy(id, checkpoint, policy)
                .map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .restore_with_policy(id, checkpoint, policy)
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .restore_with_policy(id, checkpoint, policy)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime
                .restore_with_policy(id, checkpoint, policy)
                .map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .restore_with_policy(id, checkpoint, policy)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime
                .restore_with_policy(id, checkpoint, policy)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn restore_from(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
    ) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .restore_from(id, source_sandbox, checkpoint)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .restore_from(id, source_sandbox, checkpoint)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .restore_from(id, source_sandbox, checkpoint)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .restore_from(id, source_sandbox, checkpoint)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .restore_from(id, source_sandbox, checkpoint)
                .map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .restore_from(id, source_sandbox, checkpoint)
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .restore_from(id, source_sandbox, checkpoint)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime
                .restore_from(id, source_sandbox, checkpoint)
                .map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .restore_from(id, source_sandbox, checkpoint)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime
                .restore_from(id, source_sandbox, checkpoint)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn restore_from_with_policy(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .restore_from_with_policy(id, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .restore_from_with_policy(id, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .restore_from_with_policy(id, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .restore_from_with_policy(id, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .restore_from_with_policy(id, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .restore_from_with_policy(id, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .restore_from_with_policy(id, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime
                .restore_from_with_policy(id, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .restore_from_with_policy(id, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime
                .restore_from_with_policy(id, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn restore_from_with_spec_and_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .restore_from_with_spec_and_policy(id, spec, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .restore_from_with_spec_and_policy(id, spec, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .restore_from_with_spec_and_policy(id, spec, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .restore_from_with_spec_and_policy(id, spec, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .restore_from_with_spec_and_policy(id, spec, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .restore_from_with_spec_and_policy(id, spec, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .restore_from_with_spec_and_policy(id, spec, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime
                .restore_from_with_spec_and_policy(id, spec, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .restore_from_with_spec_and_policy(id, spec, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime
                .restore_from_with_spec_and_policy(id, spec, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => {
                runtime.resume(id).map_err(ManagedRuntimeError::Firecracker)
            }
            Self::CloudHypervisor(runtime) => runtime
                .resume(id)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime.resume(id).map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime.resume(id).map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime.resume(id).map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime.resume(id).map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .resume(id)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime.resume(id).map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime.resume(id).map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime.resume(id).map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .destroy(id)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .destroy(id)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime.destroy(id).map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime.destroy(id).map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime.destroy(id).map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime.destroy(id).map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .destroy(id)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime.destroy(id).map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime.destroy(id).map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime.destroy(id).map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn fence_egress(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .fence_egress(id)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .fence_egress(id)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .fence_egress(id)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .fence_egress(id)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime.fence_egress(id).map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .fence_egress(id)
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .fence_egress(id)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime.fence_egress(id).map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .fence_egress(id)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime
                .fence_egress(id)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }

    fn is_egress_fenced(&self, id: &SandboxId) -> bool {
        match self {
            Self::Firecracker(runtime) => runtime.is_egress_fenced(id),
            Self::CloudHypervisor(runtime) => runtime.is_egress_fenced(id),
            Self::AppleVz(runtime) => runtime.is_egress_fenced(id),
            Self::GVisor(runtime) => runtime.is_egress_fenced(id),
            Self::Crun(runtime) => runtime.is_egress_fenced(id),
            Self::Isolate(runtime) => runtime.is_egress_fenced(id),
            Self::LinuxNamespace(runtime) => runtime.is_egress_fenced(id),
            Self::Wsl(runtime) => runtime.is_egress_fenced(id),
            Self::Container(runtime) => runtime.is_egress_fenced(id),
            Self::InMemory(runtime) => runtime.is_egress_fenced(id),
        }
    }

    fn copy_host_file_into_sandbox(
        &mut self,
        id: &SandboxId,
        host_src: &std::path::Path,
        dest: &str,
        mode: u32,
    ) -> Result<Option<u64>, Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .copy_host_file_into_sandbox(id, host_src, dest, mode)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::CloudHypervisor(runtime) => runtime
                .copy_host_file_into_sandbox(id, host_src, dest, mode)
                .map_err(ManagedRuntimeError::CloudHypervisor),
            Self::AppleVz(runtime) => runtime
                .copy_host_file_into_sandbox(id, host_src, dest, mode)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::GVisor(runtime) => runtime
                .copy_host_file_into_sandbox(id, host_src, dest, mode)
                .map_err(ManagedRuntimeError::GVisor),
            Self::Crun(runtime) => runtime
                .copy_host_file_into_sandbox(id, host_src, dest, mode)
                .map_err(ManagedRuntimeError::Crun),
            Self::Isolate(runtime) => runtime
                .copy_host_file_into_sandbox(id, host_src, dest, mode)
                .map_err(ManagedRuntimeError::Isolate),
            Self::LinuxNamespace(runtime) => runtime
                .copy_host_file_into_sandbox(id, host_src, dest, mode)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime
                .copy_host_file_into_sandbox(id, host_src, dest, mode)
                .map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .copy_host_file_into_sandbox(id, host_src, dest, mode)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime
                .copy_host_file_into_sandbox(id, host_src, dest, mode)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::fn_params_excessive_bools)]
    fn sample_report(
        kvm: bool,
        artifacts: bool,
        apple_vz: bool,
        linux_ns: bool,
        wsl: bool,
        container: bool,
    ) -> HostRuntimeReport {
        HostRuntimeReport {
            os: "macos".to_owned(),
            arch: "aarch64".to_owned(),
            host_kernel: mabox_firecracker::HostKernelCapabilities::default(),
            firecracker: FirecrackerHostReport {
                kvm,
                vsock: false,
                tun: false,
            },
            firecracker_caps: mabox_firecracker::FirecrackerCapabilities::default(),
            cloud_hypervisor: CloudHypervisorCapabilities::default(),
            firecracker_artifacts_configured: artifacts,
            uffd_supported: false,
            lazy_memory: LazyMemoryReport {
                ublk: false,
                io_uring: false,
                soft_dirty: false,
                process_vm_readv: false,
                nvme: false,
            },
            apple_vz: AppleVzCapabilities {
                supported: apple_vz,
                save_restore_supported: apple_vz,
                helper_ready: apple_vz,
                artifacts_ready: apple_vz,
                available: apple_vz,
                kernel_path: apple_vz.then(|| PathBuf::from("/tmp/vmlinux")),
                rootfs_path: apple_vz.then(|| PathBuf::from("/tmp/rootfs.ext4")),
                macos_guest_supported: apple_vz,
                max_concurrent_macos_vms: if apple_vz { 2 } else { 0 },
                macos_image_dir: None,
                macos_guest_available: false,
                xcode_versions: Vec::new(),
                detail: None,
            },
            gvisor: GVisorCapabilities::default(),
            crun: CrunCapabilities::default(),
            isolate: IsolateCapabilities::default(),
            linux_ns: LinuxNamespaceCapabilities {
                supported: linux_ns,
                rootfs_ready: linux_ns,
                available: linux_ns,
                rootfs_dir: linux_ns.then(|| PathBuf::from("/tmp/rootfs")),
                detail: None,
            },
            wsl: WslCapabilities {
                supported: wsl,
                nested_kvm: false,
                available: wsl,
                distro: wsl.then(|| "Ubuntu".to_owned()),
                detail: None,
            },
            container: ContainerCapabilities {
                available: container,
                engine: container.then_some(super::super::ContainerEngineKind::Docker),
                binary: container.then(|| PathBuf::from("docker")),
                server_version: container.then(|| "29.0.0".to_owned()),
                detail: None,
            },
            recommended_local_backend: if kvm && artifacts {
                Some(RuntimeBackendKind::Firecracker)
            } else if apple_vz {
                Some(RuntimeBackendKind::AppleVz)
            } else if linux_ns {
                Some(RuntimeBackendKind::LinuxNamespace)
            } else if wsl {
                Some(RuntimeBackendKind::Wsl)
            } else if container {
                Some(RuntimeBackendKind::Container)
            } else {
                None
            },
        }
    }

    #[test]
    fn cloud_mode_always_forbids_non_firecracker_backends() {
        let report = sample_report(false, false, true, true, true, true);
        assert!(RuntimeSelection::Auto.resolve(&report, true).is_err());
        assert!(RuntimeSelection::AppleVz.resolve(&report, true).is_err());
        assert!(
            RuntimeSelection::LinuxNamespace
                .resolve(&report, true)
                .is_err()
        );
        assert!(RuntimeSelection::Wsl.resolve(&report, true).is_err());
        assert!(RuntimeSelection::Container.resolve(&report, true).is_err());
        assert!(RuntimeSelection::InMemory.resolve(&report, true).is_err());

        let kvm_report = sample_report(true, true, true, true, true, true);
        assert_eq!(
            RuntimeSelection::Auto
                .resolve(&kvm_report, true)
                .expect("cloud selects firecracker on kvm"),
            RuntimeBackendKind::Firecracker
        );
        assert!(
            RuntimeSelection::AppleVz
                .resolve(&kvm_report, true)
                .is_err()
        );

        // Bare-metal Mac cloud nodes explicitly permitting hardware AppleVz
        // accept AppleVz while continuing to forbid non-VM fallbacks.
        assert_eq!(
            RuntimeSelection::AppleVz
                .resolve_for_node(&report, true, true)
                .expect("bare-metal macOS cloud mode permits hardware apple-vz"),
            RuntimeBackendKind::AppleVz
        );
        assert_eq!(
            RuntimeSelection::Auto
                .resolve_for_node(&report, true, true)
                .expect("auto selects hardware apple-vz when permitted on macOS"),
            RuntimeBackendKind::AppleVz
        );
        assert!(
            RuntimeSelection::Container
                .resolve_for_node(&report, true, true)
                .is_err()
        );
        assert!(
            RuntimeSelection::LinuxNamespace
                .resolve_for_node(&report, true, true)
                .is_err()
        );
        assert!(
            RuntimeSelection::InMemory
                .resolve_for_node(&report, true, true)
                .is_err()
        );
    }

    #[test]
    fn local_auto_prefers_native_backends_before_container_fallback() {
        assert_eq!(
            RuntimeSelection::Auto
                .resolve(&sample_report(true, true, true, true, true, true), false)
                .expect("prefers firecracker"),
            RuntimeBackendKind::Firecracker
        );
        assert_eq!(
            RuntimeSelection::Auto
                .resolve(
                    &sample_report(false, false, true, false, false, true),
                    false
                )
                .expect("prefers native apple-vz over container on macOS"),
            RuntimeBackendKind::AppleVz
        );
        assert_eq!(
            RuntimeSelection::Auto
                .resolve(
                    &sample_report(false, false, false, true, false, true),
                    false
                )
                .expect("prefers native linux-ns over container on non-KVM Linux"),
            RuntimeBackendKind::LinuxNamespace
        );
        assert_eq!(
            RuntimeSelection::Auto
                .resolve(
                    &sample_report(false, false, false, false, true, true),
                    false
                )
                .expect("prefers native wsl over container on Windows"),
            RuntimeBackendKind::Wsl
        );
        assert_eq!(
            RuntimeSelection::Auto
                .resolve(
                    &sample_report(false, false, false, false, false, true),
                    false
                )
                .expect("falls back to container when native artifacts absent"),
            RuntimeBackendKind::Container
        );
        assert!(
            RuntimeSelection::Auto
                .resolve(
                    &sample_report(false, false, false, false, false, false),
                    false
                )
                .is_err()
        );
    }

    #[test]
    fn selection_parser_accepts_native_aliases_and_rejects_unknown() {
        assert_eq!(
            RuntimeSelection::parse(None).expect("default"),
            RuntimeSelection::Auto
        );
        assert_eq!(
            RuntimeSelection::parse(Some("vz")).expect("vz alias"),
            RuntimeSelection::AppleVz
        );
        assert_eq!(
            RuntimeSelection::parse(Some("linux-ns")).expect("linux-ns"),
            RuntimeSelection::LinuxNamespace
        );
        assert_eq!(
            RuntimeSelection::parse(Some("wsl2")).expect("wsl2 alias"),
            RuntimeSelection::Wsl
        );
        assert_eq!(
            RuntimeSelection::parse(Some("docker")).expect("docker alias"),
            RuntimeSelection::Container
        );
        assert_eq!(
            RuntimeSelection::parse(Some("kvm")).expect("kvm alias"),
            RuntimeSelection::Firecracker
        );
        assert!(RuntimeSelection::parse(Some("local-process")).is_err());
    }

    #[test]
    fn parses_macos_vm_stat_available_memory() {
        let sample = "\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                     8200.
Pages active:                                 288273.
Pages inactive:                               286846.
Pages speculative:                               395.
Pages wired down:                             178049.
Pages purgeable:                                9368.
";
        let info = parse_macos_vm_stat(sample, 16_384).expect("parse vm_stat");
        assert_eq!(info.total_mib, 16_384);
        // Legacy fallback when Anonymous pages and File-backed pages are absent:
        // (8200 + 286846 + 395 + 9368) * 16384 / (1024 * 1024) = 4762 MiB
        assert_eq!(info.available_mib, 4_762);
        assert!(info.used_pct() >= 70 && info.used_pct() <= 72);
    }

    #[test]
    fn parses_macos_vm_stat_accurate_pressure_under_inactive_anonymous_and_wired_vz_load() {
        // Realistic 16 GiB Apple Silicon vm_stat under Cargo builds + multiple VZ VMs:
        // Pages inactive is huge (410,000 pages = ~6.4 GiB), mostly dirty anonymous pages,
        // while wired + compressor + anonymous consume ~12.45 GiB.
        let balloon_pressure = "\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                     6000.
Pages active:                                 150000.
Pages inactive:                               410000.
Pages speculative:                               200.
Pages wired down:                             240000.
Pages purgeable:                                4000.
File-backed pages:                             90000.
Anonymous pages:                              480000.
Pages occupied by compressor:                 100000.
";
        let info = parse_macos_vm_stat(balloon_pressure, 16_384).expect("parse balloon pressure");
        // app = 480000 - 4000 = 476000; used = 476000 + 240000 + 100000 = 816000 pages = 12750 MiB
        assert_eq!(info.available_mib, 16_384 - 12_750);
        assert!(
            info.used_pct() >= 75,
            "expected >=75% so virtio-balloon triggers, got {}%",
            info.used_pct()
        );

        let oom_pressure = "\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                     2000.
Pages active:                                 210000.
Pages inactive:                               380000.
Pages speculative:                               100.
Pages wired down:                             270000.
Pages purgeable:                                4000.
File-backed pages:                             40000.
Anonymous pages:                              590000.
Pages occupied by compressor:                 120000.
";
        let info_oom = parse_macos_vm_stat(oom_pressure, 16_384).expect("parse oom pressure");
        // app = 586000; used = 586000 + 270000 + 120000 = 976000 pages = 15250 MiB
        assert_eq!(info_oom.available_mib, 16_384 - 15_250);
        assert!(
            info_oom.used_pct() >= 90,
            "expected >=90% so OOM guard triggers, got {}%",
            info_oom.used_pct()
        );
    }

    #[test]
    fn parses_macos_vm_stat_file_backed_fallback_and_edge_cases() {
        let file_backed_only = "\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                    10000.
Pages inactive:                               350000.
Pages speculative:                              1000.
Pages purgeable:                                2000.
File-backed pages:                             51000.
";
        let info = parse_macos_vm_stat(file_backed_only, 16_384).expect("parse file-backed");
        // (10000 + 1000 + 2000 + 51000) * 16384 / (1024 * 1024) = 1000 MiB
        assert_eq!(info.available_mib, 1_000);
        assert!(info.used_pct() >= 90);

        // Saturates cleanly to 0 available when used pages exceed total_mib.
        let oversubscribed = "\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages wired down:                             600000.
Anonymous pages:                              600000.
Pages occupied by compressor:                 200000.
";
        let sat = parse_macos_vm_stat(oversubscribed, 16_384).expect("parse oversubscribed");
        assert_eq!(sat.available_mib, 0);
        assert_eq!(sat.used_pct(), 100);

        assert!(parse_macos_vm_stat(oversubscribed, 0).is_none());
        assert!(parse_macos_vm_stat("unparseable header\n", 16_384).is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cloud_runtime_policy_enforces_fail_closed_tiers_gvisor_and_container_gate() {
        assert_eq!(
            RuntimeSelection::parse(Some("gvisor")).expect("gvisor"),
            RuntimeSelection::GVisor
        );
        assert_eq!(
            RuntimeSelection::parse(Some("runsc")).expect("runsc alias"),
            RuntimeSelection::GVisor
        );
        assert_eq!(
            RuntimeBackendKind::Firecracker.isolation_class(),
            IsolationClass::MicroVm
        );
        assert_eq!(
            RuntimeBackendKind::GVisor.isolation_class(),
            IsolationClass::UserKernel
        );
        assert_eq!(
            RuntimeBackendKind::LinuxNamespace.isolation_class(),
            IsolationClass::Container
        );
        assert!(
            RuntimeBackendKind::GVisor
                .default_capabilities(true)
                .contains(&RuntimeCapability::GpuNvidia)
        );
        assert!(
            !RuntimeBackendKind::Firecracker
                .default_capabilities(true)
                .contains(&RuntimeCapability::GpuNvidia)
        );

        let mut report = sample_report(false, false, false, true, false, true);
        report.gvisor = GVisorCapabilities {
            supported: true,
            available: true,
            binary: Some(PathBuf::from("/usr/bin/runsc")),
            version: Some("runsc version 2025".to_owned()),
            nvproxy_available: true,
            erofs: RunscErofsCapabilities::default(),
            gpu_arch: Some("sm_89".to_owned()),
            cuda_driver_version: Some("550.54.15".to_owned()),
            gpu_vram_mib: 24_576,
            cuda_checkpoint_available: true,
            cuda_checkpoint_binary: Some(PathBuf::from("/usr/local/bin/cuda-checkpoint")),
            detail: None,
        };
        assert!(
            RuntimeBackendKind::GVisor
                .default_capabilities_with_gpu_checkpoint(true, true)
                .contains(&RuntimeCapability::GpuMemoryCheckpoint)
        );
        assert!(
            !RuntimeBackendKind::GVisor
                .default_capabilities_with_gpu_checkpoint(true, false)
                .contains(&RuntimeCapability::GpuMemoryCheckpoint)
        );
        // RDMA passthrough is strictly advertised on L1 Crun when available, never on L0/L2/L3.
        assert!(
            RuntimeBackendKind::Crun
                .default_capabilities_with_hardware(true, false, true)
                .contains(&RuntimeCapability::RdmaPassthrough)
        );
        assert!(
            !RuntimeBackendKind::Crun
                .default_capabilities_with_hardware(true, false, false)
                .contains(&RuntimeCapability::RdmaPassthrough)
        );
        assert!(
            !RuntimeBackendKind::Isolate
                .default_capabilities_with_hardware(true, true, true)
                .contains(&RuntimeCapability::RdmaPassthrough)
        );
        assert!(
            !RuntimeBackendKind::Isolate
                .default_capabilities_with_hardware(true, true, true)
                .contains(&RuntimeCapability::GpuNvidia)
        );
        assert!(
            !RuntimeBackendKind::GVisor
                .default_capabilities_with_hardware(true, true, true)
                .contains(&RuntimeCapability::RdmaPassthrough)
        );
        assert!(
            !RuntimeBackendKind::Firecracker
                .default_capabilities_with_hardware(true, true, true)
                .contains(&RuntimeCapability::RdmaPassthrough)
        );
        let base_crun = RuntimeBackendKind::Crun.default_capabilities(true);
        assert!(
            RuntimeBackendKind::Crun
                .append_rdma_capability_if_available(base_crun.clone(), true)
                .contains(&RuntimeCapability::RdmaPassthrough)
        );
        assert!(
            !RuntimeBackendKind::Crun
                .append_rdma_capability_if_available(base_crun, false)
                .contains(&RuntimeCapability::RdmaPassthrough)
        );
        assert!(
            !RuntimeBackendKind::GVisor
                .append_rdma_capability_if_available(
                    RuntimeBackendKind::GVisor.default_capabilities(true),
                    true,
                )
                .contains(&RuntimeCapability::RdmaPassthrough)
        );

        // 1) Default cloud policy ([MicroVm]): forbids gVisor and LinuxNamespace even when installed.
        let default_policy = CloudRuntimePolicy::default();
        assert!(
            RuntimeSelection::GVisor
                .resolve_for_node_with_policy(&report, true, &default_policy)
                .is_err()
        );
        assert!(
            RuntimeSelection::LinuxNamespace
                .resolve_for_node_with_policy(&report, true, &default_policy)
                .is_err()
        );
        assert!(
            RuntimeSelection::Auto
                .resolve_for_node_with_policy(&report, true, &default_policy)
                .is_err()
        );

        // 2) UserKernel cloud policy permits gVisor when runsc is present and excludes Firecracker.
        let user_kernel_policy = CloudRuntimePolicy {
            allowed_classes: vec![IsolationClass::UserKernel],
            ..CloudRuntimePolicy::default()
        };
        assert_eq!(
            RuntimeSelection::GVisor
                .resolve_for_node_with_policy(&report, true, &user_kernel_policy)
                .expect("gVisor permitted under UserKernel policy"),
            RuntimeBackendKind::GVisor
        );
        assert_eq!(
            RuntimeSelection::Auto
                .resolve_for_node_with_policy(&report, true, &user_kernel_policy)
                .expect("auto selects gVisor"),
            RuntimeBackendKind::GVisor
        );
        assert!(
            RuntimeSelection::Firecracker
                .resolve_for_node_with_policy(&report, true, &user_kernel_policy)
                .is_err()
        );

        // When both UserKernel and MicroVm are allowed, Auto prefers stronger Firecracker when KVM exists.
        let mut kvm_and_gvisor = report.clone();
        kvm_and_gvisor.firecracker.kvm = true;
        let mixed_policy = CloudRuntimePolicy {
            allowed_classes: vec![IsolationClass::UserKernel, IsolationClass::MicroVm],
            ..CloudRuntimePolicy::default()
        };
        assert_eq!(
            RuntimeSelection::Auto
                .resolve_for_node_with_policy(&kvm_and_gvisor, true, &mixed_policy)
                .expect("auto prefers Firecracker over gVisor when KVM exists"),
            RuntimeBackendKind::Firecracker
        );
        assert_eq!(
            RuntimeSelection::Auto
                .resolve_for_node_with_policy(&report, true, &mixed_policy)
                .expect("auto selects gVisor when KVM is absent"),
            RuntimeBackendKind::GVisor
        );

        // 3) Container cloud policy fails closed without internal cluster OR single-tenant scope.
        let ungated_container = CloudRuntimePolicy {
            allowed_classes: vec![IsolationClass::Container],
            trusted_internal_cluster: false,
            trusted_tenant_scope: None,
            allow_cloud_apple_vz: false,
        };
        assert!(
            RuntimeSelection::LinuxNamespace
                .resolve_for_node_with_policy(&report, true, &ungated_container)
                .is_err()
        );
        assert!(
            RuntimeSelection::Auto
                .resolve_for_node_with_policy(&report, true, &ungated_container)
                .is_err()
        );

        // With single-tenant scope or internal cluster gate, daemonless linux-ns is allowed,
        // while Docker/Podman Container daemon and InMemory remain unconditionally forbidden!
        let gated_container = CloudRuntimePolicy {
            allowed_classes: vec![IsolationClass::Container],
            trusted_internal_cluster: false,
            trusted_tenant_scope: Some("acme".to_owned()),
            allow_cloud_apple_vz: false,
        };
        assert_eq!(
            RuntimeSelection::LinuxNamespace
                .resolve_for_node_with_policy(&report, true, &gated_container)
                .expect("scoped tenant allows daemonless linux-ns"),
            RuntimeBackendKind::LinuxNamespace
        );
        assert_eq!(
            RuntimeSelection::Auto
                .resolve_for_node_with_policy(&report, true, &gated_container)
                .expect("auto selects daemonless linux-ns when gated"),
            RuntimeBackendKind::LinuxNamespace
        );
        assert!(
            RuntimeSelection::Container
                .resolve_for_node_with_policy(&report, true, &gated_container)
                .is_err(),
            "Docker/Podman daemon must remain forbidden in cloud mode"
        );
        assert!(
            RuntimeSelection::InMemory
                .resolve_for_node_with_policy(&report, true, &gated_container)
                .is_err(),
            "InMemory must remain forbidden in cloud mode"
        );

        // 4) Crun and Isolate (wasmtime/workerd) selection and cloud policy gates.
        assert_eq!(
            RuntimeSelection::parse(Some("crun")).expect("parse crun"),
            RuntimeSelection::Crun
        );
        assert_eq!(
            RuntimeSelection::parse(Some("isolate")).expect("parse isolate"),
            RuntimeSelection::Isolate
        );
        assert_eq!(
            RuntimeSelection::parse(Some("wasmtime")).expect("parse wasmtime"),
            RuntimeSelection::Wasmtime
        );
        assert_eq!(
            RuntimeSelection::parse(Some("workerd")).expect("parse workerd"),
            RuntimeSelection::Workerd
        );
        assert_eq!(
            RuntimeSelection::Workerd.preferred_isolate_engine(),
            Some(IsolateEngineKind::Workerd)
        );
        report.crun = CrunCapabilities {
            supported: true,
            cgroup_v2: true,
            crun_version: Some("crun 1.19".to_owned()),
            erofs_fscache: crate::ErofsFscacheCapabilities::default(),
            ..CrunCapabilities::default()
        };
        assert!(
            RuntimeSelection::Crun
                .resolve_for_node_with_policy(&report, true, &ungated_container)
                .is_err()
        );
        assert_eq!(
            RuntimeSelection::Crun
                .resolve_for_node_with_policy(&report, true, &gated_container)
                .expect("scoped tenant allows daemonless crun"),
            RuntimeBackendKind::Crun
        );
        assert_eq!(
            RuntimeSelection::Auto
                .resolve_for_node_with_policy(&report, true, &gated_container)
                .expect("auto prefers crun over linux-ns when available"),
            RuntimeBackendKind::Crun
        );

        report.isolate = IsolateCapabilities {
            wasmtime_available: true,
            wasmtime_version: Some("wasmtime 30.0".to_owned()),
            workerd_available: true,
            workerd_version: Some("workerd 1.2025".to_owned()),
        };
        assert!(
            RuntimeSelection::Workerd
                .resolve_for_node_with_policy(&report, true, &gated_container)
                .is_err()
        );
        let isolate_policy = CloudRuntimePolicy {
            allowed_classes: vec![IsolationClass::Isolate],
            trusted_internal_cluster: false,
            trusted_tenant_scope: None,
            allow_cloud_apple_vz: false,
        };
        assert_eq!(
            RuntimeSelection::Workerd
                .resolve_for_node_with_policy(&report, true, &isolate_policy)
                .expect("isolate policy allows workerd"),
            RuntimeBackendKind::Isolate
        );
        assert_eq!(
            RuntimeSelection::Auto
                .resolve_for_node_with_policy(&report, true, &isolate_policy)
                .expect("auto selects isolate when allowed"),
            RuntimeBackendKind::Isolate
        );
    }

    #[cfg(unix)]
    #[test]
    fn mock_vz_helper_entry() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixListener;

        let Ok(cfg_path) = std::env::var("MABOX_MOCK_VZ_HELPER_CFG") else {
            return;
        };
        let raw = std::fs::read_to_string(&cfg_path).expect("read mock vz cfg");
        let val: serde_json::Value = serde_json::from_str(&raw).expect("parse mock vz cfg");
        let ctl_path = PathBuf::from(val["ctl_socket_path"].as_str().expect("ctl_socket_path"));
        let vsock_path = PathBuf::from(
            val["vsock_socket_path"]
                .as_str()
                .expect("vsock_socket_path"),
        );
        let _ = std::fs::remove_file(&ctl_path);
        let _ = std::fs::remove_file(&vsock_path);
        let ctl_listener = UnixListener::bind(&ctl_path).expect("bind ctl");
        let vsock_listener = UnixListener::bind(&vsock_path).expect("bind vsock");

        std::thread::spawn(move || {
            for stream in ctl_listener.incoming().flatten() {
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                let mut writer = &stream;
                let _ = writer.write_all(b"{\"ok\":true}\n");
                if line.contains("\"stop\"") {
                    break;
                }
            }
        });

        std::thread::spawn(move || {
            for stream in vsock_listener.incoming().flatten() {
                let mut reader = BufReader::new(stream);
                let mut handshake = String::new();
                if reader.read_line(&mut handshake).is_err() {
                    continue;
                }
                if reader.get_mut().write_all(b"OK 1024\n").is_err() {
                    continue;
                }
                while let Ok(frame) = mabox_protocol::read_frame(&mut reader) {
                    let reply = match frame.payload {
                        mabox_protocol::Payload::StatPath { .. } => {
                            mabox_protocol::Payload::PathStat {
                                exists: true,
                                is_dir: true,
                                is_file: false,
                                size_bytes: 0,
                                mode: 0o040_755,
                            }
                        }
                        mabox_protocol::Payload::ConfigureDefaults { .. } => {
                            mabox_protocol::Payload::Accepted
                        }
                        _ => mabox_protocol::Payload::Accepted,
                    };
                    if mabox_protocol::write_frame(
                        reader.get_mut(),
                        &mabox_protocol::Frame::new(frame.request_id, reply),
                    )
                    .is_err()
                    {
                        break;
                    }
                }
            }
        });

        // Stay alive until parent drops stdin or kills the helper process.
        let mut buf = [0_u8; 64];
        let mut stdin = std::io::stdin();
        while stdin.read(&mut buf).unwrap_or(0) > 0 {}
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn managed_runtime_exec_handle_reclaim_gc_pipe_and_copy_cover_backends() {
        use std::time::{Duration, UNIX_EPOCH};

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = env::temp_dir().join(format!("mabox-runtime-mut-{}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");

        // 1. ConcurrentExecHandle::is_cacheable returns false for AppleVz macOS guest handle.
        let vz_root = dir.join("vz");
        let macos_bundle = vz_root.join("macos-bundle");
        std::fs::create_dir_all(&macos_bundle).expect("mkdir macos bundle");
        std::fs::write(macos_bundle.join("disk.img"), b"disk").expect("disk");
        std::fs::write(macos_bundle.join("aux.img"), b"aux").expect("aux");
        std::fs::write(macos_bundle.join("hardware-model.bin"), b"hw").expect("hw");
        let dummy_kernel = vz_root.join("vmlinux");
        let dummy_rootfs = vz_root.join("rootfs.ext4");
        std::fs::write(&dummy_kernel, b"k").expect("kernel");
        std::fs::write(&dummy_rootfs, b"r").expect("rootfs");
        let exe = env::current_exe().expect("current_exe");
        let helper_wrapper = vz_root.join("mock-vz-helper.sh");
        crate::test_script_util::write_executable_test_script(
            &helper_wrapper,
            format!(
                "#!/bin/sh\nMABOX_MOCK_VZ_HELPER_CFG=\"$2\" exec \"{}\" --exact runtime::tests::mock_vz_helper_entry --nocapture\n",
                exe.display()
            ),
        );

        let mut vz_cfg =
            crate::AppleVzRuntimeConfig::new(vz_root.join("work"), &dummy_kernel, &dummy_rootfs);
        vz_cfg.helper_bin = Some(helper_wrapper);
        vz_cfg.macos_image_dir = Some(macos_bundle);
        vz_cfg.golden_snapshots = false;
        vz_cfg.startup_timeout = Duration::from_secs(3);
        let mut vz_managed = ManagedRuntime::AppleVz(Box::new(crate::AppleVzRuntime::new(vz_cfg)));
        let mac_id = SandboxId::new("sb-mac-cacheable").expect("id");
        let mac_spec = SandboxSpec {
            image_ref: "macos".to_owned(),
            vcpu_count: 1,
            memory_mib: 2048,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        vz_managed
            .launch(&mac_id, &mac_spec)
            .expect("launch mock macos vz");
        assert!(vz_managed.take_last_telemetry(&mac_id).is_some());
        assert_eq!(vz_managed.reclaim_memory_under_pressure(), 1);
        assert_eq!(vz_managed.deflate_balloon_under_relief(), (1, 0));
        assert_eq!(
            vz_managed.vz_checkpoints_root(),
            Some(vz_root.join("work").join("checkpoints"))
        );
        assert!(vz_managed.sandbox_vsock_path(&mac_id).is_some());
        let mac_handle = vz_managed
            .concurrent_exec_handle(&mac_id)
            .expect("vz exec_handle")
            .expect("some vz handle");
        assert!(
            !mac_handle.is_cacheable(),
            "macOS AppleVz handle with slot lease MUST NOT be cacheable"
        );
        drop(mac_handle);
        // Launch 2 more macOS VMs (exceeding APPLE_MAX_CONCURRENT_MACOS_VMS = 2) so `mac_id`
        // is LRU-evicted and `ensure_slot_resident(&mac_id)` swaps it back in -> Ok(true)!
        let mac_id_2 = SandboxId::new("sb-mac-slot-2").expect("id");
        let mac_id_3 = SandboxId::new("sb-mac-slot-3").expect("id");
        vz_managed
            .launch(&mac_id_2, &mac_spec)
            .expect("launch mock macos vz 2");
        vz_managed
            .launch(&mac_id_3, &mac_spec)
            .expect("launch mock macos vz 3");
        assert!(
            vz_managed
                .ensure_slot_resident(&mac_id)
                .expect("ensure_slot_resident swap-in"),
            "LRU-evicted macOS VM must swap back in via ensure_slot_resident -> Ok(true)"
        );
        vz_managed.destroy(&mac_id).expect("destroy mock macos vz");
        vz_managed
            .destroy(&mac_id_2)
            .expect("destroy mock macos vz 2");
        vz_managed
            .destroy(&mac_id_3)
            .expect("destroy mock macos vz 3");

        // Exercise AppleVz::prewarm_golden returning Err (non-default) when helper is absent.
        let mut vz_golden_cfg = crate::AppleVzRuntimeConfig::new(
            vz_root.join("work-golden"),
            &dummy_kernel,
            &dummy_rootfs,
        );
        vz_golden_cfg.golden_snapshots = true;
        vz_golden_cfg.helper_bin = Some(vz_root.join("missing-vz-helper"));
        let mut vz_golden =
            ManagedRuntime::AppleVz(Box::new(crate::AppleVzRuntime::new(vz_golden_cfg)));
        assert!(vz_golden.prewarm_golden(1, 256).is_err());

        // 2. ManagedRuntime::LinuxNamespace covers ConcurrentExecHandle::{is_cacheable, signal_exec,
        //    archive_upload}, reclaim_stale_orphan_sandbox_dirs, local_pipe_exec_spec, copy_host_file.
        let lns_dir = dir.join("lns");
        let base_rootfs = lns_dir.join("base-rootfs");
        std::fs::create_dir_all(&base_rootfs).expect("mkdir base rootfs");
        let fake_unshare = lns_dir.join("unshare.sh");
        crate::test_script_util::write_executable_test_script(
            &fake_unshare,
            "#!/bin/sh\nwhile true; do sleep 60; done\n",
        );
        let fake_nsenter = lns_dir.join("nsenter.sh");
        crate::test_script_util::write_executable_test_script(
            &fake_nsenter,
            "#!/bin/sh\nexec sleep 5\n",
        );

        let mut lns_cfg = crate::LinuxNamespaceConfig::new(lns_dir.join("work"), &base_rootfs);
        lns_cfg.unshare_bin = fake_unshare;
        lns_cfg.nsenter_bin = fake_nsenter;
        let mut lns_managed =
            ManagedRuntime::LinuxNamespace(Box::new(LinuxNamespaceRuntime::new(lns_cfg)));

        let lns_sb_root = lns_dir.join("work/sandboxes");
        std::fs::create_dir_all(lns_sb_root.join("stale-a")).expect("mkdir stale-a");
        std::fs::create_dir_all(lns_sb_root.join("stale-b")).expect("mkdir stale-b");
        assert_eq!(
            lns_managed
                .reclaim_stale_orphan_sandbox_dirs(&HashSet::new(), Duration::ZERO)
                .expect("reclaim lns"),
            2
        );

        let lns_id = SandboxId::new("sb-lns-rt").expect("id");
        let lns_spec = SandboxSpec {
            image_ref: base_rootfs.display().to_string(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        lns_managed.launch(&lns_id, &lns_spec).expect("launch lns");
        assert!(lns_managed.take_last_telemetry(&lns_id).is_some());
        assert!(lns_managed.sandbox_rootfs_dir(&lns_id).is_some());
        assert!(
            lns_managed
                .remove_checkpoint("sb-lns-rt", "cp-none")
                .expect("lns remove_checkpoint")
                .is_some()
        );
        let lns_handle = lns_managed
            .concurrent_exec_handle(&lns_id)
            .expect("lns exec_handle")
            .expect("some lns handle");
        assert!(lns_handle.is_cacheable());

        // Exercise ConcurrentExecHandle::signal_exec delivering a real signal to a running exec.
        let sig_handle = lns_handle.clone();
        let exec_thread = std::thread::spawn(move || {
            let mut noop = |_: GuestOutputStream, _: &[u8]| {};
            sig_handle.exec_streaming(
                &ExecRequest {
                    request_id: 501,
                    program: "sleep".to_owned(),
                    args: vec!["5".to_owned()],
                    cwd: None,
                    env: std::collections::BTreeMap::new(),
                    timeout_ms: Some(3_000),
                },
                Some("op-501"),
                &mut noop,
            )
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut saw_running_proc = false;
        let mut signaled = GuestExecSignalResult::default();
        while std::time::Instant::now() < deadline {
            if lns_handle
                .list_processes()
                .expect("ConcurrentExecHandle::list_processes")
                .iter()
                .any(|p| p.exec_id.as_deref() == Some("op-501"))
            {
                saw_running_proc = true;
                if let Ok(res) = lns_handle.signal_exec(None, Some("op-501"), ExecSignal::Kill)
                    && res.delivered
                {
                    signaled = res;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            saw_running_proc,
            "ConcurrentExecHandle::list_processes must report running op-501"
        );
        assert!(
            signaled.delivered && signaled.pid.is_some(),
            "ConcurrentExecHandle::signal_exec must deliver real signal"
        );
        let _ = exec_thread.join();

        // Exercise ConcurrentExecHandle::archive_upload with a real tar archive.
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let payload = b"from-rt-tar";
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "uploaded.txt", &payload[..])
                .expect("append");
            builder.finish().expect("finish");
        }
        let up_stats = lns_handle
            .archive_upload(
                "/up-dir",
                true,
                Some(tar_bytes.len() as u64),
                &mut io::Cursor::new(&tar_bytes),
            )
            .expect("ConcurrentExecHandle::archive_upload");
        assert_eq!(up_stats.total_bytes, tar_bytes.len() as u64);
        assert_eq!(up_stats.entries, 1);
        assert_eq!(
            lns_handle
                .read_file("/up-dir/uploaded.txt", None)
                .expect("read uploaded")
                .data,
            b"from-rt-tar"
        );
        let mut dl_bytes = Vec::new();
        let dl_stats = lns_handle
            .archive_download("/up-dir/uploaded.txt", None, &mut |chunk| {
                dl_bytes.extend_from_slice(chunk);
                Ok(())
            })
            .expect("ConcurrentExecHandle::archive_download");
        assert!(
            dl_stats.total_bytes > 0 && dl_stats.entries == 1 && !dl_bytes.is_empty(),
            "ConcurrentExecHandle::archive_download must stream non-empty archive"
        );
        assert!(
            lns_handle
                .list_dir("/up-dir")
                .expect("ConcurrentExecHandle::list_dir")
                .iter()
                .any(|entry| entry.name == "uploaded.txt"),
            "ConcurrentExecHandle::list_dir must return uploaded.txt"
        );

        let host_copy = dir.join("copy.bin");
        std::fs::write(&host_copy, b"copydata").expect("write copy");
        assert_eq!(
            lns_managed
                .copy_host_file_into_sandbox(&lns_id, &host_copy, "/opt/c.bin", 0o644)
                .expect("copy_host_file_into_sandbox lns"),
            Some(8)
        );
        let pipe_lns = lns_managed
            .local_pipe_exec_spec(
                &lns_id,
                "/bin/sh",
                &["-c".to_owned(), "echo hi".to_owned()],
                Some("/opt"),
                &std::collections::BTreeMap::new(),
            )
            .expect("lns pipe spec");
        assert_eq!(pipe_lns.program, "unshare");
        assert!(pipe_lns.args.iter().any(|a| a == "/opt"));
        lns_managed.destroy(&lns_id).expect("destroy lns");

        // 3. ManagedRuntime::Container covers reclaim_stale_orphan_sandbox_dirs (2 orphans!),
        //    run_local_gc, and local_pipe_exec_spec.
        let ctr_dir = dir.join("ctr");
        let fake_docker = ctr_dir.join("docker.sh");
        std::fs::create_dir_all(&ctr_dir).expect("mkdir ctr");
        crate::test_script_util::write_executable_test_script(&fake_docker, "#!/bin/sh\nexit 0\n");
        let ctr_state = ctr_dir.join("state");
        std::fs::create_dir_all(ctr_state.join("container-sandboxes/stale-1")).expect("s1");
        std::fs::create_dir_all(ctr_state.join("container-sandboxes/stale-2")).expect("s2");
        std::fs::create_dir_all(ctr_state.join("container-sandboxes/keep-1")).expect("k1");
        let ctr_managed = ManagedRuntime::Container(Box::new(ContainerRuntime::new(
            crate::ContainerRuntimeConfig::new(&fake_docker, &ctr_state),
        )));
        let mut active_ctr = HashSet::new();
        active_ctr.insert("keep-1".to_owned());
        assert_eq!(
            ctr_managed
                .reclaim_stale_orphan_sandbox_dirs(&active_ctr, Duration::ZERO)
                .expect("reclaim container"),
            2
        );
        assert!(!ctr_state.join("container-sandboxes/stale-1").exists());
        assert!(!ctr_state.join("container-sandboxes/stale-2").exists());
        assert!(ctr_state.join("container-sandboxes/keep-1").is_dir());

        // Exercise ManagedRuntime::run_local_gc for Self::Container with an expired checkpoint.
        let cp_dir = ctr_state.join("container-checkpoints/old-gc-sb");
        std::fs::create_dir_all(&cp_dir).expect("mkdir cp_dir");
        let cp_file = cp_dir.join("cp-1.json");
        std::fs::write(
            &cp_file,
            r#"{"source_sandbox":"old-gc-sb","checkpoint_id":"cp-1","image_tag":"mabox-cp-abc:latest","vcpu_count":1,"memory_mib":256,"policy":{}}"#,
        )
        .expect("write cp");
        let old_time = SystemTime::now() - Duration::from_secs(90_001);
        std::fs::File::options()
            .write(true)
            .open(&cp_file)
            .expect("open cp")
            .set_modified(old_time)
            .expect("set_modified");
        let gc_report = ctr_managed
            .run_local_gc(SystemTime::now())
            .expect("run_local_gc container")
            .expect("some GcReport");
        assert_eq!(gc_report.deleted_blobs, 2);

        let mut pipe_env = std::collections::BTreeMap::new();
        pipe_env.insert("K".to_owned(), "V".to_owned());
        let pipe_ctr = ctr_managed
            .local_pipe_exec_spec(
                &SandboxId::new("sb-ctr-pipe").expect("id"),
                "cat",
                &[],
                Some("/work"),
                &pipe_env,
            )
            .expect("container pipe spec");
        assert!(pipe_ctr.args.contains(&"-w".to_owned()));
        assert!(pipe_ctr.args.contains(&"K=V".to_owned()));

        let in_mem = ManagedRuntime::InMemory(Box::default());
        assert_eq!(
            in_mem
                .reclaim_stale_orphan_sandbox_dirs(&HashSet::new(), Duration::ZERO)
                .expect("inmem reclaim"),
            0
        );
        assert!(
            in_mem
                .local_pipe_exec_spec(
                    &SandboxId::new("sb-mem").expect("id"),
                    "cat",
                    &[],
                    None,
                    &std::collections::BTreeMap::new(),
                )
                .is_none()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn managed_runtime_crun_missing_pipe_exec_and_env_guarded_gc_and_wsl_distro() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-rt-env-guard-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");

        if let Ok(mode) = std::env::var("MABOX_TEST_RT_ENV_MODE") {
            match mode.as_str() {
                "gc_zero_ttl" => {
                    let fake_docker = dir.join("docker.sh");
                    crate::test_script_util::write_executable_test_script(
                        &fake_docker,
                        "#!/bin/sh\nexit 0\n",
                    );
                    let ctr_state = dir.join("state");
                    let cp_dir = ctr_state.join("container-checkpoints/fresh-sb");
                    std::fs::create_dir_all(&cp_dir).expect("mkdir cp_dir");
                    std::fs::write(
                        cp_dir.join("cp-fresh.json"),
                        r#"{"source_sandbox":"fresh-sb","checkpoint_id":"cp-fresh","image_tag":"mabox-cp-fresh:latest","vcpu_count":1,"memory_mib":256,"policy":{}}"#,
                    )
                    .expect("write fresh cp");
                    let ctr_managed = ManagedRuntime::Container(Box::new(ContainerRuntime::new(
                        crate::ContainerRuntimeConfig::new(&fake_docker, &ctr_state),
                    )));
                    let gc = ctr_managed
                        .run_local_gc(SystemTime::now())
                        .expect("gc")
                        .expect("some report");
                    // MABOX_LOCAL_GC_TTL_SECS=0 must be ignored (fallback to 86400s),
                    // so a freshly created checkpoint must NOT be deleted.
                    assert_eq!(gc.deleted_blobs, 0);
                }
                "gc_short_ttl" => {
                    let fake_docker = dir.join("docker.sh");
                    crate::test_script_util::write_executable_test_script(
                        &fake_docker,
                        "#!/bin/sh\nexit 0\n",
                    );
                    let ctr_state = dir.join("state");
                    let cp_dir = ctr_state.join("container-checkpoints/aged-sb");
                    std::fs::create_dir_all(&cp_dir).expect("mkdir cp_dir");
                    let cp_file = cp_dir.join("cp-aged.json");
                    std::fs::write(
                        &cp_file,
                        r#"{"source_sandbox":"aged-sb","checkpoint_id":"cp-aged","image_tag":"mabox-cp-aged:latest","vcpu_count":1,"memory_mib":256,"policy":{}}"#,
                    )
                    .expect("write aged cp");
                    std::fs::File::options()
                        .write(true)
                        .open(&cp_file)
                        .expect("open aged cp")
                        .set_modified(SystemTime::now() - std::time::Duration::from_secs(60))
                        .expect("set_modified");
                    let ctr_managed = ManagedRuntime::Container(Box::new(ContainerRuntime::new(
                        crate::ContainerRuntimeConfig::new(&fake_docker, &ctr_state),
                    )));
                    let gc = ctr_managed
                        .run_local_gc(SystemTime::now())
                        .expect("gc")
                        .expect("some report");
                    // MABOX_LOCAL_GC_TTL_SECS=1 must be honored (kills `> -> <` / `==` fallback to 86400s).
                    assert_eq!(gc.deleted_blobs, 2);
                }
                "wsl_blank_distro" => {
                    let wsl = ManagedRuntime::Wsl(Box::new(crate::WslRuntime::new(
                        crate::WslRuntimeConfig::new(dir.join("wsl")),
                    )));
                    let spec = wsl
                        .local_pipe_exec_spec(
                            &SandboxId::new("sb-wsl").expect("id"),
                            "/bin/echo",
                            &["hi".to_owned()],
                            None,
                            &std::collections::BTreeMap::new(),
                        )
                        .expect("wsl pipe spec");
                    assert_eq!(spec.program, "wsl.exe");
                    assert!(
                        !spec.args.contains(&"-d".to_owned()),
                        "blank MABOX_WSL_DISTRO must NOT emit -d flag: {:?}",
                        spec.args
                    );
                }
                "wsl_named_distro" => {
                    let wsl = ManagedRuntime::Wsl(Box::new(crate::WslRuntime::new(
                        crate::WslRuntimeConfig::new(dir.join("wsl")),
                    )));
                    let spec = wsl
                        .local_pipe_exec_spec(
                            &SandboxId::new("sb-wsl").expect("id"),
                            "/bin/echo",
                            &["hi".to_owned()],
                            Some("/work"),
                            &std::collections::BTreeMap::new(),
                        )
                        .expect("wsl pipe spec");
                    assert_eq!(spec.program, "wsl.exe");
                    assert_eq!(
                        &spec.args[..2],
                        &["-d".to_owned(), "Ubuntu-24.04".to_owned()]
                    );
                }
                other => panic!("unexpected mode {other}"),
            }
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }

        // 1. Crun local_pipe_exec_spec must return None when sandbox is absent (kills `!` deletion).
        let crun = ManagedRuntime::Crun(Box::new(
            CrunRuntime::new(crate::CrunRuntimeConfig::new(
                dir.join("crun"),
                dir.join("rootfs"),
            ))
            .expect("crun runtime"),
        ));
        assert!(
            crun.local_pipe_exec_spec(
                &SandboxId::new("missing-crun-sb").expect("id"),
                "/bin/true",
                &[],
                None,
                &std::collections::BTreeMap::new(),
            )
            .is_none()
        );

        // 2. Env-gated probes via safe child re-exec (zero unsafe set_var).
        let exe = std::env::current_exe().expect("current exe");
        let test_name = "runtime::tests::managed_runtime_crun_missing_pipe_exec_and_env_guarded_gc_and_wsl_distro";
        let cases: &[(&str, &[(&str, &str)])] = &[
            ("gc_zero_ttl", &[("MABOX_LOCAL_GC_TTL_SECS", "0")]),
            ("gc_short_ttl", &[("MABOX_LOCAL_GC_TTL_SECS", "1")]),
            ("wsl_blank_distro", &[("MABOX_WSL_DISTRO", "   ")]),
            ("wsl_named_distro", &[("MABOX_WSL_DISTRO", "Ubuntu-24.04")]),
        ];
        for (mode, envs) in cases {
            let mut cmd = std::process::Command::new(&exe);
            cmd.arg("--exact")
                .arg(test_name)
                .env_remove("MABOX_LOCAL_GC_TTL_SECS")
                .env_remove("MABOX_WSL_DISTRO")
                .env("MABOX_TEST_RT_ENV_MODE", mode);
            for (k, v) in *envs {
                cmd.env(k, v);
            }
            let out = cmd.output().expect("spawn env probe");
            assert!(
                out.status.success(),
                "env probe {mode} failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn managed_runtime_deflate_balloon_and_shared_platform_issue_145() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-runtime-deflate-shared-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let mut in_mem = ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
            crate::InMemoryRuntimeConfig::default(),
        )));
        assert_eq!(in_mem.deflate_balloon_under_relief(), (0, 0));
        assert!(in_mem.shared_engine_platform().is_none());

        let mut crun_cfg =
            crate::CrunRuntimeConfig::new(&dir, dir.join("crun-state")).with_overlayfs(false);
        crun_cfg.crun_bin = dir.join("missing-crun");
        crun_cfg.network_backend = crate::CrunNetworkBackend::DryRun;
        let mut crun_rt =
            ManagedRuntime::Crun(Box::new(crate::CrunRuntime::new(crun_cfg).expect("crun")));
        assert!(crun_rt.shared_engine_platform().is_some());
        assert_eq!(crun_rt.deflate_balloon_under_relief(), (0, 0));

        let mut gv_cfg =
            crate::GVisorRuntimeConfig::new(dir.join("missing-runsc"), &dir, dir.join("gv-state"))
                .with_overlayfs(false);
        gv_cfg.network_backend = crate::GVisorNetworkBackend::DryRun;
        let gv_rt = ManagedRuntime::GVisor(Box::new(crate::GVisorRuntime::new(gv_cfg)));
        assert!(gv_rt.shared_engine_platform().is_some());

        // Exercise ManagedRuntime::fork_volume & remove_volume across Firecracker, Crun, GVisor, AppleVz, InMemory (#144).
        let sp_mgr = std::sync::Arc::new(
            crate::shared_posix::SharedPosixVolumeManager::new(dir.join("shared-posix"), "rt-node")
                .with_kernel_mounts_enabled(false),
        );
        let m_seed = sp_mgr
            .acquire_mount("acme", "ws-rt-src", "sb-seed", 64, 1, None, None)
            .expect("seed ws");
        std::fs::write(m_seed.host_path.join("seed.txt"), b"rt-seed").expect("write seed");

        assert_eq!(
            in_mem
                .fork_volume("acme", "ws-rt-src", "ws-rt-inmem", 64)
                .expect("inmem fork"),
            None
        );

        let crun_mgr_rt = ManagedRuntime::Crun(Box::new(
            crate::CrunRuntime::new(
                crate::CrunRuntimeConfig::new(&dir, dir.join("crun-sp-state"))
                    .with_overlayfs(false),
            )
            .expect("crun sp")
            .with_shared_posix_volumes(std::sync::Arc::clone(&sp_mgr)),
        ));
        let crun_fork = crun_mgr_rt
            .fork_volume("acme", "ws-rt-src", "ws-rt-crun-b", 64)
            .expect("crun fork")
            .expect("some crun fork");
        assert_eq!(crun_fork.target_volume_id, "ws-rt-crun-b");
        assert!(
            crun_mgr_rt
                .remove_volume("acme", "ws-rt-crun-b")
                .expect("crun rm")
        );

        let gv_mgr_rt = ManagedRuntime::GVisor(Box::new(
            crate::GVisorRuntime::new(
                crate::GVisorRuntimeConfig::new(
                    dir.join("missing-runsc"),
                    &dir,
                    dir.join("gv-sp-state"),
                )
                .with_overlayfs(false),
            )
            .with_shared_posix_volumes(std::sync::Arc::clone(&sp_mgr)),
        ));
        let gv_fork = gv_mgr_rt
            .fork_volume("acme", "ws-rt-src", "ws-rt-gv-b", 64)
            .expect("gv fork")
            .expect("some gv fork");
        assert_eq!(gv_fork.target_volume_id, "ws-rt-gv-b");
        assert!(
            gv_mgr_rt
                .remove_volume("acme", "ws-rt-gv-b")
                .expect("gv rm")
        );

        let vz_state = dir.join("vz-sp-state");
        let vz_sp_mgr = crate::shared_posix::SharedPosixVolumeManager::shared_for_root(
            vz_state.join("shared-posix"),
            "vz-node",
        );
        let vz_src = vz_sp_mgr
            .acquire_mount("acme", "ws-vz-src", "sb-vz-seed", 64, 1, None, None)
            .expect("vz seed");
        std::fs::write(vz_src.host_path.join("seed.txt"), b"vz").expect("write vz seed");
        vz_sp_mgr.release_sandbox("sb-vz-seed");
        let vz_mgr_rt = ManagedRuntime::AppleVz(Box::new(crate::AppleVzRuntime::new(
            crate::AppleVzRuntimeConfig::new(vz_state, dir.join("kernel"), dir.join("initrd")),
        )));
        let vz_fork = vz_mgr_rt
            .fork_volume("acme", "ws-vz-src", "ws-rt-vz-b", 64)
            .expect("vz fork")
            .expect("some vz fork");
        assert_eq!(vz_fork.target_volume_id, "ws-rt-vz-b");
        assert!(
            vz_mgr_rt
                .remove_volume("acme", "ws-rt-vz-b")
                .expect("vz rm")
        );
        assert!(
            vz_mgr_rt
                .remove_volume("acme", "ws-vz-src")
                .expect("vz rm src")
        );

        let fc_mgr_rt = ManagedRuntime::Firecracker(Box::new(
            crate::FirecrackerRuntime::new(crate::FirecrackerRuntimeConfig::new(
                dir.join("firecracker"),
                dir.join("kernel"),
                dir.join("fc-sp-state"),
            ))
            .with_shared_posix_volumes(std::sync::Arc::clone(&sp_mgr)),
        ));
        let fc_fork = fc_mgr_rt
            .fork_volume("acme", "ws-rt-src", "ws-rt-fc-b", 64)
            .expect("fc fork")
            .expect("some fc fork");
        assert_eq!(fc_fork.target_volume_id, "ws-rt-fc-b");
        assert!(
            fc_mgr_rt
                .remove_volume("acme", "ws-rt-fc-b")
                .expect("fc rm")
        );
        assert!(
            !fc_mgr_rt
                .remove_volume("acme", "ws-rt-missing")
                .expect("fc rm missing")
        );

        sp_mgr.release_sandbox("sb-seed");
        assert!(
            fc_mgr_rt
                .remove_volume("acme", "ws-rt-src")
                .expect("rm src")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[derive(Debug)]
    struct BlockingObjectStore {
        gate: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }

    impl mabox_storage::ObjectStore for BlockingObjectStore {
        fn put(
            &self,
            _key: &str,
            source: &std::path::Path,
        ) -> Result<u64, mabox_storage::StorageError> {
            let (lock, cv) = &*self.gate;
            let mut open = lock.lock().expect("lock gate");
            while !*open {
                open = cv.wait(open).expect("wait gate");
            }
            Ok(std::fs::metadata(source).map_or(0, |m| m.len()))
        }
        fn get(
            &self,
            _key: &str,
            _destination: &std::path::Path,
        ) -> Result<u64, mabox_storage::StorageError> {
            Err(mabox_storage::StorageError::Backend("none".into()))
        }
        fn delete(&self, _key: &str) -> Result<(), mabox_storage::StorageError> {
            Ok(())
        }
        fn list(&self, _prefix: &str) -> Result<Vec<String>, mabox_storage::StorageError> {
            Ok(Vec::new())
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cloud_hypervisor_selection_capabilities_and_managed_dispatch_issue_107() {
        assert_eq!(
            RuntimeSelection::parse(Some("cloud-hypervisor")).expect("parse cloud-hypervisor"),
            RuntimeSelection::CloudHypervisor
        );
        assert_eq!(
            RuntimeSelection::parse(Some("cloud_hypervisor")).expect("parse alias"),
            RuntimeSelection::CloudHypervisor
        );
        assert_eq!(
            RuntimeSelection::parse(Some("ch")).expect("parse ch alias"),
            RuntimeSelection::CloudHypervisor
        );
        assert_eq!(
            RuntimeBackendKind::CloudHypervisor.to_string(),
            "cloud-hypervisor"
        );
        assert_eq!(
            RuntimeBackendKind::CloudHypervisor.isolation_class(),
            IsolationClass::MicroVm
        );

        // Capability separation: Firecracker owns MemoryCheckpoint/CrossSandboxFork,
        // Cloud Hypervisor owns L3Dax + VfioGpu (when GPUs present).
        let ch_without_gpu = RuntimeBackendKind::CloudHypervisor.default_capabilities(false);
        assert!(ch_without_gpu.contains(&RuntimeCapability::L3Dax));
        assert!(ch_without_gpu.contains(&RuntimeCapability::GuestFuse));
        assert!(ch_without_gpu.contains(&RuntimeCapability::TapNetworking));
        assert!(!ch_without_gpu.contains(&RuntimeCapability::VfioGpu));
        assert!(!ch_without_gpu.contains(&RuntimeCapability::GpuNvidia));
        assert!(!ch_without_gpu.contains(&RuntimeCapability::MemoryCheckpoint));
        assert!(!ch_without_gpu.contains(&RuntimeCapability::CrossSandboxFork));

        let ch_with_gpu = RuntimeBackendKind::CloudHypervisor.default_capabilities(true);
        assert!(ch_with_gpu.contains(&RuntimeCapability::VfioGpu));
        assert!(ch_with_gpu.contains(&RuntimeCapability::GpuNvidia));
        assert!(ch_with_gpu.contains(&RuntimeCapability::L3Dax));
        assert!(!ch_with_gpu.contains(&RuntimeCapability::GpuMemoryCheckpoint));

        let fc_gpu = RuntimeBackendKind::Firecracker.default_capabilities(true);
        assert!(!fc_gpu.contains(&RuntimeCapability::VfioGpu));
        assert!(!fc_gpu.contains(&RuntimeCapability::L3Dax));
        assert!(fc_gpu.contains(&RuntimeCapability::MemoryCheckpoint));

        // Cloud policy admission: requires IsolationClass::MicroVm AND available binary+KVM.
        let mut report = sample_report(true, true, false, false, false, false);
        assert!(
            RuntimeSelection::CloudHypervisor
                .resolve(&report, true)
                .is_err(),
            "unavailable cloud-hypervisor must fail closed in cloud mode"
        );
        assert!(
            RuntimeSelection::CloudHypervisor
                .resolve(&report, false)
                .is_err(),
            "unavailable cloud-hypervisor must fail closed in local mode"
        );
        report.cloud_hypervisor = CloudHypervisorCapabilities {
            supported: true,
            available: true,
            binary: Some(PathBuf::from("/usr/local/bin/cloud-hypervisor")),
            version: Some("44.0".to_owned()),
            vfio_gpus: vec![
                crate::VfioGpuDeviceInfo {
                    bdf: "0000:00:04.0".to_owned(),
                    iommu_group: 12,
                    vendor_id: "0x10de".to_owned(),
                    device_id: "0x2330".to_owned(),
                    pci_class: "0x030200".to_owned(),
                    sysfs_path: PathBuf::from("/sys/bus/pci/devices/0000:00:04.0"),
                },
                crate::VfioGpuDeviceInfo {
                    bdf: "0000:00:05.0".to_owned(),
                    iommu_group: 13,
                    vendor_id: "0x10de".to_owned(),
                    device_id: "0x2330".to_owned(),
                    pci_class: "0x030200".to_owned(),
                    sysfs_path: PathBuf::from("/sys/bus/pci/devices/0000:00:05.0"),
                },
            ],
            detail: None,
        };
        assert_eq!(
            default_advertised_gpu_capacity(RuntimeBackendKind::CloudHypervisor, &report),
            2
        );
        assert_eq!(
            default_advertised_gpu_capacity(RuntimeBackendKind::Firecracker, &report),
            0
        );
        assert_eq!(
            RuntimeSelection::CloudHypervisor
                .resolve(&report, true)
                .expect("micro_vm cloud policy allows available cloud-hypervisor"),
            RuntimeBackendKind::CloudHypervisor
        );
        assert_eq!(
            RuntimeSelection::CloudHypervisor
                .resolve(&report, false)
                .expect("local mode allows available cloud-hypervisor"),
            RuntimeBackendKind::CloudHypervisor
        );
        // Auto continues preferring Firecracker when KVM exists so CPU defaults stay untouched.
        assert_eq!(
            RuntimeSelection::Auto
                .resolve(&report, true)
                .expect("auto keeps Firecracker as default L3"),
            RuntimeBackendKind::Firecracker
        );
        let uk_only = CloudRuntimePolicy {
            allowed_classes: vec![IsolationClass::UserKernel],
            ..CloudRuntimePolicy::default()
        };
        assert!(
            RuntimeSelection::CloudHypervisor
                .resolve_for_node_with_policy(&report, true, &uk_only)
                .is_err(),
            "cloud policy excluding micro_vm must forbid cloud-hypervisor"
        );

        // ManagedRuntime::CloudHypervisor lifecycle/storage/volume dispatch sanity check.
        let dir = env::temp_dir().join(format!(
            "mabox-rt-ch-dispatch-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ch_rt = crate::CloudHypervisorRuntime::with_vfio_devices(
            crate::CloudHypervisorRuntimeConfig::new(
                dir.join("cloud-hypervisor"),
                dir.join("vmlinux"),
                dir.join("ch-state"),
            ),
            Vec::new(),
        )
        .expect("init CloudHypervisorRuntime");
        let mut managed = ManagedRuntime::CloudHypervisor(Box::new(ch_rt));
        assert_eq!(managed.backend_kind(), RuntimeBackendKind::CloudHypervisor);
        assert!(managed.shared_storage().is_some());
        assert!(managed.shared_layer_store().is_some());
        assert_eq!(
            managed.storage_root(),
            Some(dir.join("ch-state").join("storage"))
        );
        assert_eq!(managed.cleanup_orphans().expect("cleanup"), 0);
        assert_eq!(
            managed
                .reattach_sandboxes()
                .expect("reattach")
                .reattached
                .len(),
            0
        );
        assert_eq!(managed.prepare_for_upgrade().detached_for_reattach.len(), 0);
        assert!(!managed.remove_volume("acme", "missing").expect("rm vol"));
        assert!(managed.fork_volume("acme", "a", "b", 64).is_err());
        let sb_id = SandboxId::new("sb-ch-missing").expect("id");
        assert!(!managed.is_egress_fenced(&sb_id));
        assert!(managed.sandbox_vsock_path(&sb_id).is_none());
        assert!(managed.sandbox_ingress_target(&sb_id).is_none());
        assert!(managed.oci_prewarm_target().is_none());
        assert!(managed.take_last_telemetry(&sb_id).is_none());
        assert!(managed.take_last_consumed_cpu_usec(&sb_id).is_none());
        assert!(!managed.take_last_checkpoint_upload_pending(&sb_id));
        assert!(!managed.take_last_checkpoint_local_only(&sb_id));
        assert!(managed.take_last_restore_outcome(&sb_id).is_none());
        assert!(managed.shared_upload_manager().is_none());
        assert!(
            managed
                .wait_for_pending_uploads(std::time::Duration::from_millis(1))
                .is_ok()
        );
        assert_eq!(managed.reclaim_memory_under_pressure(), 0);
        assert_eq!(managed.deflate_balloon_under_relief(), (0, 0));
        assert!(!managed.reclaim_sandbox_memory(&sb_id, 4096));
        assert!(managed.sandbox_memory_limit_bytes(&sb_id).is_none());
        assert!(!managed.ensure_slot_resident(&sb_id).expect("resident"));
        assert!(managed.concurrent_exec_handle(&sb_id).is_err());
        assert!(!managed.prewarm_golden(1, 512).expect("prewarm"));
        assert!(managed.host_compat_class_id().is_none());
        assert!(managed.shared_tap_pool().is_none());
        assert!(managed.shared_engine_platform().is_none());
        assert!(managed.shared_cpu_allocator().is_none());
        assert_eq!(managed.active_tap_slots(), Vec::<u32>::new());
        assert!(managed.vz_checkpoints_root().is_none());
        assert!(
            managed
                .run_local_gc(SystemTime::now())
                .expect("gc")
                .is_some()
        );
        assert!(
            managed
                .remove_checkpoint_local_only("sb", "cp")
                .expect("rm cp local")
                .is_none()
        );
        assert!(
            managed
                .remove_checkpoint("sb", "cp")
                .expect("rm cp")
                .is_none()
        );
        assert!(managed.container_name(&sb_id).is_none());
        assert!(
            managed
                .local_pipe_exec_spec(
                    &sb_id,
                    "true",
                    &[],
                    None,
                    &std::collections::BTreeMap::new(),
                )
                .is_none()
        );
        assert!(managed.sandbox_policy(&sb_id).is_none());
        managed.update_sandbox_fence_metadata(&sb_id, 1, 1);
        assert_eq!(managed.observed_egress_hosts(&sb_id), Vec::<String>::new());
        assert_eq!(
            managed.egress_hosts_reader(&sb_id).observed_egress_hosts(),
            Vec::<String>::new()
        );
        assert!(
            managed
                .update_egress_proxy_policy(&sb_id, &mabox_control::NetworkPolicy::default(), false)
                .is_err()
        );
        assert!(managed.sandbox_rootfs_dir(&sb_id).is_none());
        assert!(managed.apply_dormant_upper_tar(&sb_id, Vec::new()).is_err());
        assert!(managed.destroy(&sb_id).is_ok());
        let cp = CheckpointRef::new("cp-1");
        let spec = SandboxSpec {
            image_ref: "/nonexistent/rootfs.ext4".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: std::time::Duration::from_secs(30),
        };
        assert!(managed.launch(&sb_id, &spec).is_err());
        assert!(
            managed
                .launch_with_policy(&sb_id, &spec, &SandboxPolicy::default())
                .is_err()
        );
        assert!(
            managed
                .exec(
                    &sb_id,
                    &ExecRequest {
                        request_id: 1,
                        program: "true".to_owned(),
                        args: Vec::new(),
                        cwd: None,
                        env: std::collections::BTreeMap::new(),
                        timeout_ms: None,
                    }
                )
                .is_err()
        );
        assert!(managed.pause(&sb_id).is_err());
        assert!(managed.resume(&sb_id).is_err());
        assert!(managed.snapshot(&sb_id, &cp).is_err());
        assert!(
            managed
                .live_disk_snapshot(&sb_id, &cp, &std::collections::BTreeMap::new())
                .is_err()
        );
        assert!(managed.restore(&sb_id, &cp).is_err());
        assert!(
            managed
                .restore_with_policy(&sb_id, &cp, &SandboxPolicy::default())
                .is_err()
        );
        assert!(managed.restore_from(&sb_id, "src", &cp).is_err());
        assert!(
            managed
                .restore_from_with_policy(&sb_id, "src", &cp, &SandboxPolicy::default())
                .is_err()
        );
        assert!(
            managed
                .restore_from_with_spec_and_policy(
                    &sb_id,
                    &spec,
                    "src",
                    &cp,
                    &SandboxPolicy::default()
                )
                .is_err()
        );
        assert!(managed.fence_egress(&sb_id).is_err());
        assert_eq!(
            managed
                .copy_host_file_into_sandbox(
                    &sb_id,
                    std::path::Path::new("/nonexistent"),
                    "/a",
                    0o644
                )
                .expect("default copy_host_file_into_sandbox returns Ok(None)"),
            None
        );
        // Exercise EngineHostPresetConfig::resolve for CloudHypervisor across all 3 presets.
        for preset in [
            crate::HostPreset::Balanced,
            crate::HostPreset::AgentDensity,
            crate::HostPreset::CiDedicated,
        ] {
            let resolved = crate::engine_kit::EngineHostPresetConfig::resolve(
                RuntimeBackendKind::CloudHypervisor,
                preset,
            );
            assert!(resolved.overcommit.cpu_ratio >= 1.0);
        }

        // Exercise non-default outcomes on ManagedRuntime dispatchers touched by CloudHypervisor
        // variant addition so dynamic mutation tests verify every arm cleanly:
        // 1. CloudHypervisor: prepare_for_upgrade, sandbox_vsock_path, cleanup_orphans_skipping_with_slots.
        let ch_test_id = SandboxId::new("sb-ch-rt-test").expect("id");
        let ch_vsock = dir.join("ch-state/sandboxes/sb-ch-rt-test/guest.vsock");
        if let ManagedRuntime::CloudHypervisor(ref mut inner) = managed {
            inner.insert_test_sandbox_for_unit_test(ch_test_id.clone(), ch_vsock.clone());
        }
        assert_eq!(
            managed.sandbox_vsock_path(&ch_test_id),
            Some(ch_vsock.clone())
        );
        assert!(managed.sandbox_ingress_target(&ch_test_id).is_some());
        assert_eq!(
            managed.prepare_for_upgrade().detached_for_reattach,
            vec!["sb-ch-rt-test"]
        );
        #[cfg(unix)]
        {
            let mut orphan = std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .expect("spawn orphan sleep");
            let orphan_dir = dir.join("ch-state/sandboxes/sb-ch-rt-orphan");
            std::fs::create_dir_all(&orphan_dir).expect("mkdir orphan");
            std::fs::write(
                orphan_dir.join("cloud-hypervisor.pid"),
                orphan.id().to_string(),
            )
            .expect("write pid");
            let cleaned = managed
                .cleanup_orphans_skipping_with_slots(
                    &HashSet::new(),
                    &std::collections::BTreeSet::new(),
                )
                .expect("cleanup orphan");
            let _ = orphan.kill();
            let _ = orphan.wait();
            assert_eq!(cleaned, 1);
        }

        // 2. InMemory: update_sandbox_fence_metadata updates sandbox_policy labels.
        let mut in_mem = ManagedRuntime::InMemory(Box::default());
        let mem_id = SandboxId::new("sb-mem-fence").expect("id");
        in_mem.launch(&mem_id, &spec).expect("launch in_mem");
        in_mem.update_sandbox_fence_metadata(&mem_id, 7, 99);
        let mem_pol = in_mem.sandbox_policy(&mem_id).expect("mem policy");
        assert_eq!(
            mem_pol.labels.get("mabox.generation").map(String::as_str),
            Some("7")
        );
        assert_eq!(
            mem_pol.labels.get("mabox.fence_token").map(String::as_str),
            Some("99")
        );

        // 3. Crun reattach: sandbox_memory_limit_bytes + sandbox_rootfs_dir (non-None).
        #[cfg(unix)]
        {
            let fake_crun = dir.join("fake-crun.sh");
            crate::test_script_util::write_executable_test_script(
                &fake_crun,
                "#!/bin/sh\nif [ \"$1\" = \"--root\" ]; then shift 2; fi\nif [ \"$1\" = \"state\" ]; then echo '{\"status\":\"running\",\"pid\":12345}'; fi\nexit 0\n",
            );
            let mut crun_cfg =
                crate::CrunRuntimeConfig::new(dir.join("crun-base"), dir.join("crun-rt"))
                    .with_overlayfs(false);
            crun_cfg.crun_bin = fake_crun;
            crun_cfg.network_backend = crate::CrunNetworkBackend::DryRun;
            let crun_rt = crate::CrunRuntime::new(crun_cfg).expect("crun rt");
            let crun_rootfs = dir.join("crun-rt/sandboxes/sb-crun-mem/rootfs");
            std::fs::create_dir_all(&crun_rootfs).expect("mkdir crun rootfs");
            crun_rt
                .shared_platform()
                .reattach_ledger()
                .record(&crate::engine_kit::DetachedSandboxRecord {
                    sandbox_id: "sb-crun-mem".to_owned(),
                    engine: "crun".to_owned(),
                    tenant: Some("acme".to_owned()),
                    bundle_dir: dir.join("crun-rt/sandboxes/sb-crun-mem"),
                    rootfs_dir: crun_rootfs.clone(),
                    overlay_mounted: false,
                    net_slot: None,
                    host_ip: None,
                    container_ip: None,
                    netns_name: None,
                    host_veth: None,
                    container_veth: None,
                    nft_table: None,
                    proxy_port: None,
                    share_host_network: false,
                    pinned_cpus: Vec::new(),
                    cpu_millicores: 1000,
                    memory_mib: 512,
                    allocated_gpus: Vec::new(),
                    service_port: None,
                    nvproxy_enabled: false,
                    started_unix_ms: 1,
                })
                .expect("record crun ledger");
            let mut crun_managed = ManagedRuntime::Crun(Box::new(crun_rt));
            assert!(crun_managed.oci_prewarm_target().is_some());
            let rep = crun_managed.reattach_sandboxes().expect("crun reattach");
            assert_eq!(rep.reattached.len(), 1);
            let crun_sb = SandboxId::new("sb-crun-mem").expect("id");
            assert_eq!(
                crun_managed.sandbox_memory_limit_bytes(&crun_sb),
                Some(512 * 1024 * 1024)
            );
            assert_eq!(crun_managed.sandbox_rootfs_dir(&crun_sb), Some(crun_rootfs));
            let _ = crun_managed.prepare_for_upgrade();
        }

        // 4. Firecracker: host_compat_class_id, active_tap_slots, take_last_checkpoint_upload_pending,
        //    run_remote_gc_with_authoritative_live_set, remove_checkpoint, wait_for_pending_uploads.
        let mut tap_cfg = crate::TapNetworkConfig {
            enabled: true,
            backend: crate::TapBackendKind::DryRun,
            ..crate::TapNetworkConfig::default()
        };
        tap_cfg.pool.enabled = true;
        tap_cfg.pool.new_slots_target = 1;
        let tap_pool = crate::TapSlotPool::new(tap_cfg).expect("dry-run tap pool");
        let wait_pool = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while tap_pool.active_slot_ids().is_empty() && std::time::Instant::now() < wait_pool {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        let gate = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let blocking_backend: std::sync::Arc<dyn mabox_storage::ArtifactBackend> =
            std::sync::Arc::new(mabox_storage::ObjectArtifactBackend::new(
                BlockingObjectStore {
                    gate: std::sync::Arc::clone(&gate),
                },
            ));
        let blocking_store = mabox_storage::LayerStore::with_backend(
            dir.join("fc-block-store"),
            mabox_storage::LayerStoreConfig::default(),
            blocking_backend,
        );
        let blob_src = dir.join("blob.bin");
        std::fs::write(&blob_src, b"pending-upload-blob").expect("write blob");
        let blob_ref = blocking_store
            .put_file_local_only(&blob_src)
            .expect("put local blob");
        let uploader = mabox_storage::CheckpointUploadManager::new(
            blocking_store.clone(),
            mabox_storage::CheckpointUploadConfig::default(),
        );
        uploader
            .enqueue_raw_blob("sb-up", "pack-1", &blob_ref.digest, blob_ref.bytes)
            .expect("enqueue raw blob");

        let mut fc_rt = crate::FirecrackerRuntime::new_with_shared_resources(
            crate::FirecrackerRuntimeConfig::new(
                dir.join("fc"),
                dir.join("vmlinux"),
                dir.join("fc-state"),
            ),
            blocking_store,
            Some(uploader.clone()),
            Some(tap_pool),
        );
        let fc_sb = SandboxId::new("sb-fc-pending").expect("id");
        fc_rt
            .last_checkpoint_upload_pending
            .insert(fc_sb.clone(), true);
        fc_rt.last_checkpoint_local_only.insert(fc_sb.clone(), true);
        fc_rt.last_consumed_cpu_usec.insert(fc_sb.clone(), 42);
        fc_rt.last_restore_outcome.insert(
            fc_sb.clone(),
            mabox_control::RestoreOutcome {
                mode: mabox_control::RestoreMode::Memory,
                fallback_reason: None,
            },
        );
        let mut fc_managed = ManagedRuntime::Firecracker(Box::new(fc_rt));
        assert!(fc_managed.host_compat_class_id().is_some());
        assert!(fc_managed.shared_tap_pool().is_some());
        assert!(fc_managed.shared_cpu_allocator().is_some());
        assert!(fc_managed.shared_upload_manager().is_some());
        assert_ne!(fc_managed.active_tap_slots(), Vec::<u32>::new());
        assert!(fc_managed.take_last_checkpoint_upload_pending(&fc_sb));
        assert!(fc_managed.take_last_checkpoint_local_only(&fc_sb));
        assert_eq!(fc_managed.take_last_consumed_cpu_usec(&fc_sb), Some(42));
        assert!(fc_managed.take_last_restore_outcome(&fc_sb).is_some());
        assert!(
            fc_managed
                .remove_checkpoint_local_only("sb-none", "cp-none")
                .expect("fc remove_checkpoint_local_only")
                .is_some()
        );
        let ctr_rt = ManagedRuntime::Container(Box::new(ContainerRuntime::new(
            crate::ContainerRuntimeConfig::new(dir.join("docker"), dir.join("ctr-state")),
        )));
        assert!(ctr_rt.container_name(&fc_sb).is_some());
        assert!(
            fc_managed
                .wait_for_pending_uploads(std::time::Duration::from_millis(5))
                .is_err(),
            "blocked upload must cause wait_for_pending_uploads to time out"
        );
        {
            let (lock, cv) = &*gate;
            *lock.lock().expect("unlock gate") = true;
            cv.notify_all();
        }
        fc_managed
            .wait_for_pending_uploads(std::time::Duration::from_secs(5))
            .expect("released upload drains cleanly");
        uploader.shutdown();
        let remote_gc = fc_managed
            .run_remote_gc_with_authoritative_live_set(
                &std::collections::BTreeSet::new(),
                SystemTime::now(),
            )
            .expect("remote gc")
            .expect("some RemoteGcReport");
        assert!(
            remote_gc.manifest_gets_avoided,
            "authoritative live-set remote GC must set manifest_gets_avoided=true"
        );
        assert!(
            fc_managed
                .remove_checkpoint("sb-none", "cp-none")
                .expect("fc remove_checkpoint")
                .is_some()
        );

        // PR 240-1 ManagedRuntime dispatch checks: remove_volume, clone_volume,
        // get_service_process_status, and AppleVz sandbox_ingress_target.
        let lns_rt = ManagedRuntime::LinuxNamespace(Box::new(LinuxNamespaceRuntime::new(
            crate::LinuxNamespaceConfig::new(dir.join("lns-work"), dir.join("lns-rootfs")),
        )));
        let lns_vol_dir = dir.join("lns-work").join("volumes").join("acme").join("v1");
        std::fs::create_dir_all(&lns_vol_dir).expect("mkdir lns vol");
        std::fs::write(lns_vol_dir.join("data.txt"), b"v1").expect("write");
        let lns_cloned = lns_rt
            .clone_volume("acme", "v1", "v2")
            .expect("lns clone_volume");
        assert!(lns_cloned.join("data.txt").is_file());
        assert!(lns_rt.remove_volume("acme", "v1").expect("lns remove v1"));
        assert!(
            !lns_rt
                .remove_volume("acme", "v1")
                .expect("lns remove absent")
        );
        assert!(lns_rt.get_service_process_status(&fc_sb, 1024).is_err());

        let vz_rt = ManagedRuntime::AppleVz(Box::new(AppleVzRuntime::new(
            crate::AppleVzRuntimeConfig::new(
                dir.join("vz-work"),
                dir.join("vmlinux"),
                dir.join("rootfs.img"),
            ),
        )));
        assert!(vz_rt.sandbox_ingress_target(&fc_sb).is_none());
        assert!(vz_rt.get_service_process_status(&fc_sb, 1024).is_err());
        assert!(vz_rt.clone_volume("acme", "missing", "dst").is_err());

        // Issue #243 ManagedRuntime migration dispatch coverage across runtimes.
        assert_eq!(
            fc_managed.migration_runtime_kind(),
            mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::Firecracker
        );
        assert_eq!(
            vz_rt.migration_runtime_kind(),
            mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::AppleVz
        );
        assert_eq!(
            lns_rt.migration_runtime_kind(),
            mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::LinuxNs
        );
        assert_eq!(
            ctr_rt.migration_runtime_kind(),
            mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::Container
        );
        let in_mem = ManagedRuntime::InMemory(Box::new(InMemoryRuntime::new(
            crate::InMemoryRuntimeConfig::default(),
        )));
        assert_eq!(
            in_mem.migration_runtime_kind(),
            mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::InMemory
        );
        let wsl_rt = ManagedRuntime::Wsl(Box::new(WslRuntime::new(crate::WslRuntimeConfig::new(
            dir.join("wsl-work"),
        ))));
        assert_eq!(
            wsl_rt.migration_runtime_kind(),
            mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::Wsl
        );
        let ch_rt = ManagedRuntime::CloudHypervisor(Box::new(
            CloudHypervisorRuntime::new(crate::CloudHypervisorRuntimeConfig::new(
                dir.join("ch-work"),
                dir.join("vmlinux"),
                dir.join("rootfs.img"),
            ))
            .expect("ch runtime"),
        ));
        assert_eq!(
            ch_rt.migration_runtime_kind(),
            mabox_core::fsm::cross_plane_migration::MigrationRuntimeKind::CloudHypervisor
        );

        // Unsupported runtime fails closed for every migration path/export/import helper.
        assert!(in_mem.migration_volume_path("acme", "v1").is_err());
        assert!(
            in_mem
                .prepare_migration_volume_export("acme", "v1")
                .is_err()
        );
        assert!(
            in_mem
                .finalize_migration_volume_import("acme", "v1", &dir)
                .is_err()
        );
        assert!(in_mem.migration_checkpoint_dir("sb-1", "cp-1").is_err());
        assert!(
            in_mem
                .prepare_migration_checkpoint_export("sb-1", "cp-1", false)
                .is_err()
        );
        assert!(
            in_mem
                .finalize_migration_checkpoint_import("sb-1", "cp-1", &dir, false)
                .is_err()
        );

        // AppleVz dispatch
        let vz_vol_path = vz_rt
            .migration_volume_path("acme", "v1")
            .expect("vz vol path");
        assert_eq!(
            vz_rt
                .prepare_migration_volume_export("acme", "v1")
                .expect("vz export vol"),
            vz_vol_path
        );
        vz_rt
            .finalize_migration_volume_import("acme", "v1", &vz_vol_path)
            .expect("vz finalize vol");
        let vz_checkpoint_dir = vz_rt
            .migration_checkpoint_dir("sb-1", "cp-1")
            .expect("vz cp dir");
        assert_eq!(
            vz_rt
                .prepare_migration_checkpoint_export("sb-1", "cp-1", true)
                .expect("vz export cp"),
            vz_checkpoint_dir
        );
        vz_rt
            .finalize_migration_checkpoint_import("sb-1", "cp-1", &vz_checkpoint_dir, true)
            .expect("vz finalize cp");

        // Firecracker dispatch
        let fc_vol_path = fc_managed
            .migration_volume_path("acme", "v1")
            .expect("fc vol path");
        assert_eq!(
            fc_managed
                .prepare_migration_volume_export("acme", "v1")
                .expect("fc export vol"),
            fc_vol_path
        );
        fc_managed
            .finalize_migration_volume_import("acme", "v1", &fc_vol_path)
            .expect("fc finalize vol");
        let fc_checkpoint_dir = fc_managed
            .migration_checkpoint_dir("sb-1", "cp-1")
            .expect("fc cp dir");
        assert!(fc_checkpoint_dir.ends_with(std::path::Path::new("sb-1").join("cp-1")));
        let fc_in = dir.join("fc-mig-in");
        std::fs::create_dir_all(&fc_in).expect("fc_in");
        std::fs::write(fc_in.join("rootfs.ext4"), b"fc-rt-dispatch-rootfs").expect("fc rootfs");
        fc_managed
            .finalize_migration_checkpoint_import("sb-fc-mig", "cp-fc-mig", &fc_in, false)
            .expect("fc finalize cp");
        let fc_out = fc_managed
            .prepare_migration_checkpoint_export("sb-fc-mig", "cp-fc-mig", false)
            .expect("fc export cp");
        assert_eq!(
            std::fs::read(fc_out.join("rootfs.ext4")).expect("read fc exported"),
            b"fc-rt-dispatch-rootfs"
        );

        // LinuxNamespace dispatch
        let lns_vol_path = lns_rt
            .migration_volume_path("acme", "v2")
            .expect("lns vol path");
        assert!(lns_vol_path.ends_with(std::path::Path::new("acme").join("v2.ext4")));
        let lns_checkpoint_dir = lns_rt
            .migration_checkpoint_dir("sb-lns", "cp-lns")
            .expect("lns cp dir");
        assert!(lns_checkpoint_dir.ends_with(std::path::Path::new("sb-lns").join("cp-lns")));
        let has_e2fs = cfg!(target_os = "linux")
            || ["mke2fs", "debugfs"].iter().all(|tool| {
                let bin = ["/sbin", "/usr/sbin", "/opt/homebrew/opt/e2fsprogs/sbin"]
                    .iter()
                    .map(|prefix| std::path::Path::new(prefix).join(tool))
                    .find(|p| p.is_file())
                    .unwrap_or_else(|| std::path::PathBuf::from(tool));
                std::process::Command::new(bin)
                    .arg("-V")
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            });
        if has_e2fs {
            let lns_exported_vol = lns_rt
                .prepare_migration_volume_export("acme", "v2")
                .expect("lns export vol");
            lns_rt
                .finalize_migration_volume_import("acme", "v3", &lns_exported_vol)
                .expect("lns finalize vol");
            assert!(
                dir.join("lns-work")
                    .join("volumes")
                    .join("acme")
                    .join("v3")
                    .join("data.txt")
                    .is_file()
            );
            let lns_src_cp = dir
                .join("lns-work")
                .join("checkpoints")
                .join("sb-lns")
                .join("cp-lns")
                .join("rootfs");
            std::fs::create_dir_all(&lns_src_cp).expect("lns src cp");
            std::fs::write(lns_src_cp.join("marker.txt"), b"lns-cp").expect("marker");
            let lns_out_cp = lns_rt
                .prepare_migration_checkpoint_export("sb-lns", "cp-lns", false)
                .expect("lns export cp");
            lns_rt
                .finalize_migration_checkpoint_import("sb-lns-dst", "cp-lns", &lns_out_cp, false)
                .expect("lns finalize cp");
            assert!(
                dir.join("lns-work")
                    .join("checkpoints")
                    .join("sb-lns-dst")
                    .join("cp-lns")
                    .join("rootfs")
                    .join("marker.txt")
                    .is_file()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
