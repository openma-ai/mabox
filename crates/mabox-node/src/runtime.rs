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
use mabox_core::{SandboxId, SandboxSpec};
use mabox_storage::GcReport;
use mabox_uffd::is_supported as uffd_is_supported;
use serde::{Deserialize, Serialize};

use super::{
    ActiveExecProcess, AppleVzCapabilities, AppleVzRuntime, AppleVzRuntimeError, CheckpointRef,
    ContainerCapabilities, ContainerRuntime, ContainerRuntimeError, ExecRequest, ExecSignal,
    FirecrackerExecHandle, FirecrackerRuntime, FirecrackerRuntimeError, GuestArchiveStats,
    GuestDirEntry, GuestExecResult, GuestExecSignalResult, GuestFileData, GuestOutputStream,
    GuestPathStat, HostCapabilities, HostMemoryInfo, InMemoryExecHandle, InMemoryRuntime,
    InMemoryRuntimeError, LazyMemoryCapabilities, LinuxNamespaceCapabilities, LinuxNamespaceError,
    LinuxNamespaceRuntime, ReattachReport, RuntimeControl, SandboxTelemetrySnapshot,
    TemplateBuildOutcome, UpgradeDrainReport, VzExecHandle, WslCapabilities, WslRuntime,
    WslRuntimeError, probe_apple_vz_capabilities, probe_container_capabilities,
    probe_host_capabilities, probe_lazy_memory_capabilities, probe_linux_namespace_capabilities,
    probe_wsl_capabilities,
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
    AppleVz,
    LinuxNamespace,
    Wsl,
    Container,
    InMemory,
}

impl fmt::Display for RuntimeBackendKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Firecracker => formatter.write_str("firecracker"),
            Self::AppleVz => formatter.write_str("apple-vz"),
            Self::LinuxNamespace => formatter.write_str("linux-ns"),
            Self::Wsl => formatter.write_str("wsl"),
            Self::Container => formatter.write_str("container"),
            Self::InMemory => formatter.write_str("in-memory"),
        }
    }
}

/// Requested runtime selection policy from CLI flags or `MABOX_RUNTIME`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RuntimeSelection {
    #[default]
    Auto,
    Firecracker,
    AppleVz,
    LinuxNamespace,
    Wsl,
    Container,
    InMemory,
}

impl RuntimeSelection {
    /// Parses a `MABOX_RUNTIME` or `--runtime` string (`auto`, `firecracker`,
    /// `apple-vz`, `linux-ns`, `wsl`, `container`, `in-memory`).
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
            "apple-vz" | "apple_vz" | "vz" | "virtualization" => Ok(Self::AppleVz),
            "linux-ns" | "linux_ns" | "namespace" | "ns" => Ok(Self::LinuxNamespace),
            "wsl" | "wsl2" | "hyperv" | "hyper-v" => Ok(Self::Wsl),
            "container" | "docker" | "podman" => Ok(Self::Container),
            "in-memory" | "in_memory" | "memory" => Ok(Self::InMemory),
            other => Err(format!(
                "unsupported runtime {other:?}; use auto, firecracker, apple-vz, linux-ns, wsl, container, or in-memory"
            )),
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
    #[allow(clippy::too_many_lines)]
    pub fn resolve_for_node(
        self,
        report: &HostRuntimeReport,
        cloud_only: bool,
        allow_cloud_apple_vz: bool,
    ) -> Result<RuntimeBackendKind, String> {
        if cloud_only {
            return match self {
                Self::Auto => {
                    if report.firecracker.kvm {
                        Ok(RuntimeBackendKind::Firecracker)
                    } else if allow_cloud_apple_vz
                        && report.os == "macos"
                        && report.apple_vz.available
                    {
                        Ok(RuntimeBackendKind::AppleVz)
                    } else {
                        Err("cloud mode requires Linux KVM (/dev/kvm) and Firecracker; weaker fallbacks are forbidden".to_owned())
                    }
                }
                Self::Firecracker => {
                    if report.firecracker.kvm {
                        Ok(RuntimeBackendKind::Firecracker)
                    } else {
                        Err("cloud mode requires Linux KVM (/dev/kvm) and Firecracker; weaker fallbacks are forbidden".to_owned())
                    }
                }
                Self::AppleVz if allow_cloud_apple_vz => {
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
                Self::AppleVz
                | Self::LinuxNamespace
                | Self::Wsl
                | Self::Container
                | Self::InMemory => Err(format!(
                    "cloud mode forbids non-Firecracker runtime {self:?}; unset MABOX_CLOUD_ONLY / MABOX_PROFILE=cloud for local development"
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

/// Complete observational host capability report across Firecracker/KVM,
/// OS-native virtualization/namespaces, and optional container engines.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HostRuntimeReport {
    pub os: String,
    pub arch: String,
    pub firecracker: FirecrackerHostReport,
    pub firecracker_artifacts_configured: bool,
    pub uffd_supported: bool,
    pub lazy_memory: LazyMemoryReport,
    pub apple_vz: AppleVzCapabilities,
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

/// Probes every host capability needed by `mabox doctor`, `mabox dev`, and
/// `mabox-node-agent preflight`.
#[must_use]
pub fn probe_host_runtime_report() -> HostRuntimeReport {
    let host = probe_host_capabilities();
    let lazy = probe_lazy_memory_capabilities();
    let apple_vz = probe_apple_vz_capabilities();
    let linux_ns = probe_linux_namespace_capabilities();
    let wsl = probe_wsl_capabilities();
    let container = probe_container_capabilities();
    let firecracker_bin = env::var_os("MABOX_FIRECRACKER_BIN")
        .map(PathBuf::from)
        .filter(|path| path.is_file());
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
        firecracker: host.into(),
        firecracker_artifacts_configured,
        uffd_supported: uffd_is_supported(),
        lazy_memory: lazy.into(),
        apple_vz,
        linux_ns,
        wsl,
        container,
        recommended_local_backend,
    }
}

/// Parses macOS `vm_stat` output together with total physical memory (`total_mib`)
/// to estimate immediately reclaimable/available host RAM for overcommit and
/// `virtio-balloon` pressure control.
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
    let mut reclaimable_pages: u64 = 0;
    let mut parsed_any = false;
    for line in vm_stat_output.lines() {
        if let Some(rest) = line.split("page size of ").nth(1)
            && let Some(bytes_str) = rest.split_whitespace().next()
            && let Ok(bytes) = bytes_str.parse::<u64>()
            && bytes >= 4096
        {
            page_size = bytes;
            continue;
        }
        let is_reclaimable = line.starts_with("Pages free:")
            || line.starts_with("Pages inactive:")
            || line.starts_with("Pages speculative:")
            || line.starts_with("Pages purgeable:");
        if is_reclaimable
            && let Some((_, rhs)) = line.split_once(':')
            && let Ok(pages) = rhs.trim().trim_end_matches('.').parse::<u64>()
        {
            reclaimable_pages = reclaimable_pages.saturating_add(pages);
            parsed_any = true;
        }
    }
    if !parsed_any {
        return None;
    }
    let available_mib = reclaimable_pages
        .saturating_mul(page_size)
        .saturating_div(1024 * 1024)
        .min(total_mib);
    Some(HostMemoryInfo {
        total_mib,
        available_mib,
    })
}

/// Detects total and currently available physical host memory across Linux
/// (`/proc/meminfo`), macOS (`sysctl hw.memsize` + `vm_stat`), and Windows.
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
    AppleVz(AppleVzRuntimeError),
    LinuxNamespace(LinuxNamespaceError),
    Wsl(WslRuntimeError),
    Container(ContainerRuntimeError),
    InMemory(InMemoryRuntimeError),
}

impl fmt::Display for ManagedRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Firecracker(error) => error.fmt(formatter),
            Self::AppleVz(error) => error.fmt(formatter),
            Self::LinuxNamespace(error) => error.fmt(formatter),
            Self::Wsl(error) => error.fmt(formatter),
            Self::Container(error) => error.fmt(formatter),
            Self::InMemory(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for ManagedRuntimeError {}

/// Runtime dispatcher unifying cloud Firecracker, OS-native local runtimes
/// (`AppleVz`, `LinuxNamespace`, `Wsl`), optional `Container`, and `InMemory`
/// behind the exact same [`RuntimeControl`] contract.
#[derive(Debug)]
pub enum ManagedRuntime {
    Firecracker(Box<FirecrackerRuntime>),
    AppleVz(Box<AppleVzRuntime>),
    LinuxNamespace(Box<LinuxNamespaceRuntime>),
    Wsl(Box<WslRuntime>),
    Container(Box<ContainerRuntime>),
    InMemory(Box<InMemoryRuntime>),
}

/// Lock-free handle allowing concurrent guest `exec`, signal delivery, native
/// binary `fs`, and streaming tar `archive` RPCs against the same running
/// sandbox without holding the runtime mutex.
#[derive(Clone, Debug)]
pub enum ConcurrentExecHandle {
    Firecracker(FirecrackerExecHandle),
    AppleVz(VzExecHandle),
    InMemory(InMemoryExecHandle),
}

impl ConcurrentExecHandle {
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
            Self::InMemory(handle) => handle
                .archive_upload(dest_dir, create_parents, max_bytes, reader)
                .map_err(ManagedRuntimeError::InMemory),
        }
    }
}

impl ManagedRuntime {
    /// Returns the active backend kind.
    #[must_use]
    pub const fn backend_kind(&self) -> RuntimeBackendKind {
        match self {
            Self::Firecracker(_) => RuntimeBackendKind::Firecracker,
            Self::AppleVz(_) => RuntimeBackendKind::AppleVz,
            Self::LinuxNamespace(_) => RuntimeBackendKind::LinuxNamespace,
            Self::Wsl(_) => RuntimeBackendKind::Wsl,
            Self::Container(_) => RuntimeBackendKind::Container,
            Self::InMemory(_) => RuntimeBackendKind::InMemory,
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
        match self {
            Self::Firecracker(runtime) => runtime
                .cleanup_orphaned_processes_skipping(skip_sandboxes)
                .map(|count| usize::try_from(count).unwrap_or(usize::MAX))
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(runtime) => runtime
                .cleanup_orphaned_processes()
                .map_err(ManagedRuntimeError::AppleVz),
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
            Self::AppleVz(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => Ok(ReattachReport::default()),
        }
    }

    /// Prepares live sandboxes for a rolling worker restart, detaching
    /// reattachable microVMs without killing them when supported.
    pub fn prepare_for_upgrade(&mut self) -> UpgradeDrainReport {
        match self {
            Self::Firecracker(runtime) => runtime.prepare_for_upgrade(),
            Self::AppleVz(_)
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
            Self::LinuxNamespace(runtime) => runtime.take_last_telemetry(id),
            Self::Wsl(runtime) => runtime.take_last_telemetry(id),
            Self::Container(runtime) => runtime.take_last_telemetry(id),
            Self::InMemory(_) => None,
        }
    }

    /// Takes and clears whether the most recent snapshot for `id` queued a
    /// background remote upload (`CheckpointRemoteState::Uploading`).
    pub fn take_last_checkpoint_upload_pending(&mut self, id: &SandboxId) -> bool {
        match self {
            Self::Firecracker(runtime) => runtime.take_last_checkpoint_upload_pending(id),
            Self::AppleVz(_)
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
            Self::AppleVz(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => false,
        }
    }

    /// Returns a cloned handle to the shared node-wide background checkpoint
    /// upload manager when enabled.
    #[must_use]
    pub fn shared_upload_manager(&self) -> Option<mabox_storage::CheckpointUploadManager> {
        match self {
            Self::Firecracker(runtime) => runtime.shared_upload_manager(),
            Self::AppleVz(_)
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
            Self::AppleVz(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => Ok(()),
        }
    }

    /// Triggers progressive `virtio-balloon` memory reclaim when supported.
    pub fn reclaim_memory_under_pressure(&mut self) -> usize {
        match self {
            Self::Firecracker(runtime) => runtime.reclaim_memory_under_pressure(),
            Self::AppleVz(runtime) => runtime.reclaim_memory_under_pressure(),
            Self::LinuxNamespace(_) | Self::Wsl(_) | Self::Container(_) | Self::InMemory(_) => 0,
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
            Self::AppleVz(runtime) => runtime
                .exec_handle(id)
                .map(|handle| Some(ConcurrentExecHandle::AppleVz(handle)))
                .map_err(ManagedRuntimeError::AppleVz),
            Self::InMemory(runtime) => runtime
                .exec_handle(id)
                .map(|handle| Some(ConcurrentExecHandle::InMemory(handle)))
                .map_err(ManagedRuntimeError::InMemory),
            Self::LinuxNamespace(_) | Self::Wsl(_) | Self::Container(_) => Ok(None),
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
            Self::AppleVz(_)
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
            Self::AppleVz(runtime) => Some(runtime.storage().clone()),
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
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Returns the backing `LayerStore` root directory for lock-free
    /// cache-affinity scanning when the backend uses CAS storage.
    #[must_use]
    pub fn storage_root(&self) -> Option<PathBuf> {
        match self {
            Self::Firecracker(runtime) => Some(runtime.storage().root().to_path_buf()),
            Self::AppleVz(runtime) => Some(runtime.storage().root().to_path_buf()),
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
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
        }
    }

    /// Runs local storage GC when backed by a CAS layer store.
    ///
    /// # Errors
    ///
    /// Returns any storage GC error from the backing local layer store.
    pub fn run_local_gc(&self, now: SystemTime) -> Result<Option<GcReport>, ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime.storage().gc(now).map(Some).map_err(|error| {
                ManagedRuntimeError::Firecracker(FirecrackerRuntimeError::Storage(error))
            }),
            Self::AppleVz(runtime) => {
                runtime.storage().gc(now).map(Some).map_err(|error| {
                    ManagedRuntimeError::AppleVz(AppleVzRuntimeError::Storage(error))
                })
            }
            Self::LinuxNamespace(runtime) => runtime.storage().gc(now).map(Some).map_err(|error| {
                ManagedRuntimeError::LinuxNamespace(LinuxNamespaceError::Storage(error))
            }),
            Self::Wsl(_) | Self::Container(_) | Self::InMemory(_) => Ok(None),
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
            Self::AppleVz(_) | Self::LinuxNamespace(_) | Self::Wsl(_) | Self::Container(_) => {
                self.remove_checkpoint(source_sandbox, checkpoint_id)
            }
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

    /// Removes one persistent volume's backing storage from the active backend
    /// and runs a best-effort GC pass to reclaim unreferenced blobs.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedRuntimeError`] when removing the volume or running
    /// storage GC fails.
    pub fn remove_volume(
        &mut self,
        volume_id: &str,
    ) -> Result<Option<GcReport>, ManagedRuntimeError> {
        match self {
            Self::Firecracker(runtime) => runtime
                .remove_volume(volume_id)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(runtime) => runtime
                .remove_volume(volume_id)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::LinuxNamespace(runtime) => runtime
                .remove_volume(volume_id)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime
                .remove_volume(volume_id)
                .map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime
                .remove_volume(volume_id)
                .map(|()| None)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => {
                runtime.remove_volume(volume_id);
                Ok(None)
            }
        }
    }

    /// Takes any `(volume_id, storage_digest_hex)` volume sync results captured
    /// when `id` paused or was destroyed.
    #[must_use]
    pub fn take_last_volume_syncs(&mut self, id: &SandboxId) -> Vec<(String, String)> {
        match self {
            Self::Firecracker(runtime) => runtime.take_last_volume_syncs(id),
            Self::AppleVz(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => Vec::new(),
        }
    }

    /// Drains any completed asynchronous background volume `CAS` publish
    /// results as `(sandbox_id, volume_id, storage_digest_hex)` tuples.
    #[must_use]
    pub fn drain_completed_async_volume_syncs(&mut self) -> Vec<(String, String, String)> {
        match self {
            Self::Firecracker(runtime) => runtime.drain_completed_async_volume_syncs(),
            Self::AppleVz(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => Vec::new(),
        }
    }

    /// Waits for any in-flight background asynchronous volume `CAS` publish
    /// threads to finish (used during graceful worker drain).
    pub fn wait_for_pending_volume_syncs(&mut self) {
        if let Self::Firecracker(runtime) = self {
            runtime.wait_for_pending_volume_syncs();
        }
    }

    /// Returns the container name for `id` when running on [`ContainerRuntime`].
    #[must_use]
    pub fn container_name(&self, id: &SandboxId) -> Option<String> {
        match self {
            Self::Container(runtime) => Some(runtime.container_name(id)),
            Self::Firecracker(_)
            | Self::AppleVz(_)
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
        match self {
            Self::Firecracker(runtime) => runtime
                .build_template(tenant, template_id, version, spec)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(runtime) => runtime
                .build_template(tenant, template_id, version, spec)
                .map_err(ManagedRuntimeError::AppleVz),
            Self::LinuxNamespace(runtime) => runtime
                .build_template(tenant, template_id, version, spec)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Container(runtime) => runtime
                .build_template(tenant, template_id, version, spec)
                .map_err(ManagedRuntimeError::Container),
            Self::InMemory(_) => {
                let mut oci_metadata = mabox_control::TemplateOciMetadata::default();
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
            Self::Wsl(_) => Err(ManagedRuntimeError::Wsl(WslRuntimeError::CommandFailed(
                "template builds on Windows require WSL2 Firecracker or --runtime container"
                    .to_owned(),
            ))),
        }
    }

    /// Returns the host-side Firecracker `vsock` Unix domain socket path for a
    /// currently running sandbox, when backed by [`FirecrackerRuntime`].
    #[must_use]
    pub fn sandbox_vsock_path(&self, id: &SandboxId) -> Option<PathBuf> {
        match self {
            Self::Firecracker(runtime) => runtime.sandbox_vsock_path(id),
            Self::AppleVz(_)
            | Self::LinuxNamespace(_)
            | Self::Wsl(_)
            | Self::Container(_)
            | Self::InMemory(_) => None,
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
            Self::AppleVz(runtime) => runtime
                .launch(id, spec)
                .map_err(ManagedRuntimeError::AppleVz),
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
            Self::AppleVz(runtime) => runtime
                .launch_with_policy(id, spec, policy)
                .map_err(ManagedRuntimeError::AppleVz),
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
            Self::AppleVz(runtime) => runtime
                .exec(id, request)
                .map_err(ManagedRuntimeError::AppleVz),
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
            Self::AppleVz(runtime) => runtime.pause(id).map_err(ManagedRuntimeError::AppleVz),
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
            Self::AppleVz(runtime) => runtime
                .snapshot(id, checkpoint)
                .map_err(ManagedRuntimeError::AppleVz),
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

    fn restore(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        match self {
            Self::Firecracker(runtime) => runtime
                .restore(id, checkpoint)
                .map_err(ManagedRuntimeError::Firecracker),
            Self::AppleVz(runtime) => runtime
                .restore(id, checkpoint)
                .map_err(ManagedRuntimeError::AppleVz),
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
            Self::AppleVz(runtime) => runtime
                .restore_with_policy(id, checkpoint, policy)
                .map_err(ManagedRuntimeError::AppleVz),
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
            Self::AppleVz(runtime) => runtime
                .restore_from(id, source_sandbox, checkpoint)
                .map_err(ManagedRuntimeError::AppleVz),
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
            Self::AppleVz(runtime) => runtime
                .restore_from_with_policy(id, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::AppleVz),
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
            Self::AppleVz(runtime) => runtime
                .restore_from_with_spec_and_policy(id, spec, source_sandbox, checkpoint, policy)
                .map_err(ManagedRuntimeError::AppleVz),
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
            Self::AppleVz(runtime) => runtime.resume(id).map_err(ManagedRuntimeError::AppleVz),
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
            Self::AppleVz(runtime) => runtime.destroy(id).map_err(ManagedRuntimeError::AppleVz),
            Self::LinuxNamespace(runtime) => runtime
                .destroy(id)
                .map_err(ManagedRuntimeError::LinuxNamespace),
            Self::Wsl(runtime) => runtime.destroy(id).map_err(ManagedRuntimeError::Wsl),
            Self::Container(runtime) => runtime.destroy(id).map_err(ManagedRuntimeError::Container),
            Self::InMemory(runtime) => runtime.destroy(id).map_err(ManagedRuntimeError::InMemory),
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
            firecracker: FirecrackerHostReport {
                kvm,
                vsock: false,
                tun: false,
            },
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
        // (8200 + 286846 + 395 + 9368) * 16384 / (1024 * 1024) = 4762 MiB
        assert_eq!(info.available_mib, 4_762);
        assert!(info.used_pct() >= 70 && info.used_pct() <= 72);
    }
}
