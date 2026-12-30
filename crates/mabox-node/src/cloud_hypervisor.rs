//! Optional Cloud Hypervisor L3 hardware-virtualization backend
//! (`CloudHypervisorRuntime`, Issue #107, `INV-S46`, `INV-SEC12`, `INV-L34`).
//!
//! Firecracker remains the Pareto-optimal default L3 backend for minimal CPU
//! microVMs, sub-50ms diff memory snapshots, and instant fork. Cloud Hypervisor
//! occupies the complementary L3 Pareto point for two irreducible hardware
//! virtualization workloads that Firecracker intentionally omits:
//! 1. **Strong L3 multi-tenant physical GPU isolation via VFIO `PCIe` passthrough**
//!    (dedicated guest Linux kernel + exclusive IOMMU group + mandatory `PCIe`
//!    Function-Level Reset fence between tenants via Ring 1 [`CloudHypervisorVfioDaxFsm`]).
//! 2. **Dynamic zero-copy cross-VM host Page Cache sharing in L3** via read-only
//!    `virtio-pmem` DAX (`discard_writes: true`) over immutable `.erofs` images
//!    alongside writable `mabox-ublk` / `CoW` rootfs drives and optional vCPU /
//!    `virtio-mem` hotplug (`PUT /api/v1/vm.resize`).
//!
//! Reuses `mabox-node`'s existing [`EnginePlatform`] (CPU pinning, `cgroup v2`,
//! `DetachedSandboxLedger` hot-upgrade reattach, async CAS writeback),
//! [`TapSlotAllocator`] (`nftables` unconditional cloud IMDS drop),
//! [`SharedPosixVolumeManager`] (`FUSE-over-vsock:1028`), and [`GuestAgentClient`]
//! (`CONNECT <port>\n` hybrid vsock UDS protocol).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fmt::{self, Write as _};
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Child;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};
#[cfg(any(target_os = "linux", test))]
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_control::{MountKind, NetworkPolicy, SandboxPolicy};
#[cfg(target_os = "linux")]
use mabox_control::{MountSpec, NetworkMode, VolumeDriverKind};
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::cloud_hypervisor::{
    CloudHypervisorVfioDaxFsm, CloudHypervisorVfioDaxState, CloudHypervisorVfioError,
    CloudHypervisorVfioEvent, VfioSlotPhase, validate_pci_bdf, validate_pmem_dax_readonly_spec,
};
use mabox_core::fsm::vfs::pmem_slab::align_up_pmem_2mib;
use mabox_core::{SandboxId, SandboxSpec, SandboxState};
use mabox_storage::{LayerStore, LayerStoreConfig, clone_file_cow};
#[cfg(target_os = "linux")]
use mabox_ublk::CowBlockDevice;
use mabox_ublk::{LazyCowRootfsDevice, LinuxUblkCowBackend};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use crate::engine_kit::DetachedSandboxRecord;
use crate::engine_kit::{EnginePlatform, EnginePlatformConfig, PinnedEngineCpus};
#[cfg(target_os = "linux")]
use crate::shared_posix::PreparedFirecrackerSharedPosixBridge;
use crate::shared_posix::{ActiveFirecrackerVfsBridge, SharedPosixVolumeManager};
#[cfg(target_os = "linux")]
use crate::storage_mounts::{PreparedSharedPosixVolume, PreparedVfsMount};
#[cfg(target_os = "linux")]
use crate::tap_network::provision_tap_network;
use crate::tap_network::{
    TapAttachment, TapBackendKind, TapNetworkConfig, TapSlotAllocator, cleanup_orphaned_tap_in_dir,
    fence_tap_network, teardown_tap_network, unfence_tap_network,
};
use crate::{
    CheckpointRef, ExecRequest, FirecrackerExecHandle, GUEST_AGENT_PORT, GuestAgentClient,
    GuestAgentError, GuestExecResult, HostPreset, ReattachReport, ReattachedSandboxInfo,
    RuntimeBackendKind, RuntimeControl, UpgradeDrainReport,
};

const MIB: u64 = 1024 * 1024;
const EROFS_SUPER_OFFSET: usize = 1024;
const EROFS_SUPER_MAGIC_LE: [u8; 4] = 0xE0F5_E1E2_u32.to_le_bytes();
const DEFAULT_CLOUD_HYPERVISOR_CID: u64 = 3;
const DEFAULT_CH_STARTUP_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_CH_API_TIMEOUT: Duration = Duration::from_secs(10);
const CH_API_SOCKET_NAME: &str = "cloud-hypervisor.sock";
const CH_VSOCK_NAME: &str = "guest.vsock";
#[cfg(target_os = "linux")]
const CH_CONSOLE_LOG_NAME: &str = "console.log";
const CH_PID_FILE_NAME: &str = "cloud-hypervisor.pid";
const CH_KERNEL_CMDLINE_BASE: &str =
    "console=ttyS0 reboot=k panic=1 root=/dev/vda rw init=/sbin/mabox-init";

/// Discovered host VFIO `PCIe` GPU device eligible for exclusive L3 passthrough.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfioGpuDeviceInfo {
    /// Canonical lowercase `PCIe` BDF (`DDDD:BB:DD.F`, e.g. `0000:00:04.0`).
    pub bdf: String,
    /// Linux IOMMU group ID (`/dev/vfio/<iommu_group>`).
    pub iommu_group: u32,
    /// `PCIe` vendor ID hex string (e.g. `0x10de` for NVIDIA).
    pub vendor_id: String,
    /// `PCIe` device ID hex string.
    pub device_id: String,
    /// `PCIe` class code hex string (`0x030000` VGA / `0x030200` 3D controller).
    pub pci_class: String,
    /// Host sysfs device path (`/sys/bus/pci/devices/<bdf>`).
    pub sysfs_path: PathBuf,
}

/// Host probe summary for optional Cloud Hypervisor L3 KVM backend (#107).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudHypervisorCapabilities {
    /// `true` on Linux hosts where KVM & Cloud Hypervisor are architecturally supported.
    pub supported: bool,
    /// `true` when `/dev/kvm` is accessible and a `cloud-hypervisor` binary is present.
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Host `PCIe` GPUs bound to `vfio-pci` with valid `/dev/vfio/<group>` devices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vfio_gpus: Vec<VfioGpuDeviceInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl CloudHypervisorCapabilities {
    /// Returns `true` when at least one `vfio-pci`-bound physical GPU is ready
    /// for exclusive L3 passthrough.
    #[must_use]
    pub fn has_vfio_gpus(&self) -> bool {
        !self.vfio_gpus.is_empty()
    }
}

/// Parses a `cloud-hypervisor --version` stdout line (e.g.
/// `"cloud-hypervisor v44.0"` -> `Some("44.0")`).
#[must_use]
pub fn parse_cloud_hypervisor_version(raw: &str) -> Option<String> {
    for token in raw.split_whitespace() {
        let candidate = token.strip_prefix('v').unwrap_or(token);
        let mut parts = candidate.split('.');
        let major = parts.next().and_then(|p| p.parse::<u32>().ok());
        let minor = parts
            .next()
            .and_then(|p| p.split('-').next())
            .and_then(|p| p.parse::<u32>().ok());
        if major.is_some() && minor.is_some() {
            return Some(candidate.to_owned());
        }
    }
    None
}

/// Parses an optional comma-separated `MABOX_VFIO_PCI_DEVICES` allowlist,
/// validating every `PCIe` BDF fail-closed via Ring 1 [`validate_pci_bdf`].
///
/// # Errors
///
/// Returns an error if any listed `PCIe` BDF is malformed.
pub fn parse_vfio_pci_allowlist(raw: Option<&str>) -> Result<Option<Vec<String>>, String> {
    let Some(raw) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let bdf = validate_pci_bdf(trimmed).map_err(|err| err.to_string())?;
        if !out.contains(&bdf) {
            out.push(bdf);
        }
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

/// Discovers `cloud-hypervisor` binary from `MABOX_CLOUD_HYPERVISOR_BIN`,
/// standard install paths, or `PATH`.
#[must_use]
#[cfg_attr(mutants, mutants::skip)]
pub fn discover_cloud_hypervisor_bin() -> Option<PathBuf> {
    discover_cloud_hypervisor_bin_from(
        env::var_os("MABOX_CLOUD_HYPERVISOR_BIN").map(PathBuf::from),
        env::var_os("PATH").as_deref(),
        &[
            Path::new("/usr/local/bin/cloud-hypervisor"),
            Path::new("/usr/bin/cloud-hypervisor"),
            Path::new("/usr/local/bin/cloud-hypervisor-static"),
        ],
    )
}

/// Pure, injectable binary discovery helper for [`discover_cloud_hypervisor_bin`].
#[must_use]
pub fn discover_cloud_hypervisor_bin_from(
    env_override: Option<PathBuf>,
    path_env: Option<&std::ffi::OsStr>,
    standard_paths: &[&Path],
) -> Option<PathBuf> {
    if let Some(candidate) = env_override
        && candidate.is_file()
    {
        return Some(candidate);
    }
    for path in standard_paths {
        if path.is_file() {
            return Some((*path).to_path_buf());
        }
    }
    if let Some(paths) = path_env {
        for dir in env::split_paths(paths) {
            let candidate = dir.join("cloud-hypervisor");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Pure, testable Linux sysfs scanner discovering `PCIe` GPU devices bound to
/// `vfio-pci` whose IOMMU group device exists under `dev_vfio_root`.
///
/// Only accepts `PCIe` VGA (`0x0300*`) and 3D controller (`0x0302*`) classes,
/// validates every BDF via Ring 1 [`validate_pci_bdf`], and sorts results
/// deterministically by `(iommu_group, bdf)`.
#[must_use]
pub fn discover_vfio_gpu_slots_in(
    sysfs_root: &Path,
    dev_vfio_root: &Path,
    allowed_bdfs: Option<&[String]>,
) -> Vec<VfioGpuDeviceInfo> {
    let devices_dir = sysfs_root.join("bus/pci/devices");
    let Ok(entries) = fs::read_dir(&devices_dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(bdf) = validate_pci_bdf(name_str) else {
            continue;
        };
        if let Some(filter) = allowed_bdfs
            && !filter.iter().any(|allowed| allowed == &bdf)
        {
            continue;
        }
        let dev_path = entry.path();
        let pci_class = fs::read_to_string(dev_path.join("class"))
            .map_or_default(|s| s.trim().to_ascii_lowercase());
        if !(pci_class.starts_with("0x0300") || pci_class.starts_with("0x0302")) {
            continue;
        }
        let driver_ok = fs::read_link(dev_path.join("driver")).is_ok_and(|target| {
            target
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "vfio-pci")
        });
        if !driver_ok {
            continue;
        }
        let Some(iommu_group) =
            fs::read_link(dev_path.join("iommu_group"))
                .ok()
                .and_then(|target| {
                    target
                        .file_name()
                        .and_then(|n| n.to_str())
                        .and_then(|s| s.parse::<u32>().ok())
                })
        else {
            continue;
        };
        if !dev_vfio_root.join(iommu_group.to_string()).exists() {
            continue;
        }
        let vendor_id = fs::read_to_string(dev_path.join("vendor"))
            .map_or_else(|_| "unknown".to_owned(), |s| s.trim().to_ascii_lowercase());
        let device_id = fs::read_to_string(dev_path.join("device"))
            .map_or_else(|_| "unknown".to_owned(), |s| s.trim().to_ascii_lowercase());
        found.push(VfioGpuDeviceInfo {
            bdf,
            iommu_group,
            vendor_id,
            device_id,
            pci_class,
            sysfs_path: dev_path,
        });
    }
    found.sort_by(|a, b| a.iommu_group.cmp(&b.iommu_group).then(a.bdf.cmp(&b.bdf)));
    found
}

/// Probes whether Cloud Hypervisor L3 KVM (and optional VFIO `PCIe` GPUs) are
/// available on this host.
#[must_use]
#[cfg_attr(mutants, mutants::skip)]
pub fn probe_cloud_hypervisor_capabilities() -> CloudHypervisorCapabilities {
    #[cfg(not(target_os = "linux"))]
    {
        CloudHypervisorCapabilities {
            supported: false,
            available: false,
            binary: None,
            version: None,
            vfio_gpus: Vec::new(),
            detail: Some("Cloud Hypervisor L3 backend requires Linux /dev/kvm".to_owned()),
        }
    }
    #[cfg(target_os = "linux")]
    {
        let kvm_ok = Path::new("/dev/kvm").exists();
        let binary = discover_cloud_hypervisor_bin();
        let version = binary.as_ref().and_then(|bin| {
            Command::new(bin)
                .arg("--version")
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| parse_cloud_hypervisor_version(&String::from_utf8_lossy(&o.stdout)))
        });
        let allowlist =
            parse_vfio_pci_allowlist(env::var("MABOX_VFIO_PCI_DEVICES").ok().as_deref())
                .ok()
                .flatten();
        let vfio_gpus = discover_vfio_gpu_slots_in(
            Path::new("/sys"),
            Path::new("/dev/vfio"),
            allowlist.as_deref(),
        );
        let available = kvm_ok && binary.is_some();
        let detail = if available {
            None
        } else if !kvm_ok {
            Some("/dev/kvm is unavailable on this host".to_owned())
        } else {
            Some(
                "cloud-hypervisor binary not found (install cloud-hypervisor or set MABOX_CLOUD_HYPERVISOR_BIN)"
                    .to_owned(),
            )
        };
        CloudHypervisorCapabilities {
            supported: true,
            available,
            binary,
            version,
            vfio_gpus,
            detail,
        }
    }
}

// ============================================================================
// Cloud Hypervisor REST API v1 Models & UDS Client
// ============================================================================

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudHypervisorCpuConfig {
    pub boot_vcpus: u32,
    pub max_vcpus: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudHypervisorMemoryConfig {
    pub size: u64,
    pub shared: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hotplug_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hotplug_size: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudHypervisorPayloadConfig {
    pub kernel: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initramfs: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudHypervisorDiskConfig {
    pub path: String,
    pub readonly: bool,
    /// Explicit disk image format required by Cloud Hypervisor v55+ (`"Raw"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_type: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudHypervisorPmemConfig {
    pub file: String,
    pub discard_writes: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudHypervisorNetConfig {
    pub tap: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudHypervisorVsockConfig {
    pub cid: u64,
    pub socket: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudHypervisorDeviceConfig {
    pub path: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudHypervisorConsoleConfig {
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudHypervisorRngConfig {
    pub src: String,
}

/// Complete `PUT /api/v1/vm.create` JSON payload for Cloud Hypervisor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudHypervisorVmConfig {
    pub cpus: CloudHypervisorCpuConfig,
    pub memory: CloudHypervisorMemoryConfig,
    pub payload: CloudHypervisorPayloadConfig,
    pub disks: Vec<CloudHypervisorDiskConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pmem: Vec<CloudHypervisorPmemConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub net: Vec<CloudHypervisorNetConfig>,
    pub vsock: CloudHypervisorVsockConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<CloudHypervisorDeviceConfig>,
    pub serial: CloudHypervisorConsoleConfig,
    pub console: CloudHypervisorConsoleConfig,
    pub rng: CloudHypervisorRngConfig,
}

/// Payload for `PUT /api/v1/vm.resize` (vCPU & `virtio-mem` hotplug).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CloudHypervisorResizeRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_vcpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_ram: Option<u64>,
}

/// Prepared read-only `.erofs` `virtio-pmem` DAX attachment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedErofsPmemDax {
    pub image_id: String,
    pub host_path: PathBuf,
    pub guest_mount_path: String,
    pub size_bytes: u64,
}

/// Tuple of prepared read-only `.erofs` `virtio-pmem` DAX mounts and `tmpfs` mounts.
pub type PreparedPolicyMounts = (Vec<PreparedErofsPmemDax>, Vec<(String, bool)>);

/// Inputs for pure [`build_cloud_hypervisor_vm_config`].
#[derive(Clone, Debug)]
pub struct CloudHypervisorVmBuildInputs<'a> {
    pub kernel_image: &'a Path,
    pub initramfs: Option<&'a Path>,
    pub rootfs_path: &'a Path,
    pub vsock_socket: &'a Path,
    pub console_log: &'a Path,
    pub boot_vcpus: u32,
    pub max_vcpus: u32,
    pub boot_memory_mib: u64,
    pub max_memory_mib: u64,
    pub pmem_mounts: &'a [PreparedErofsPmemDax],
    pub vfs_mounts: &'a [(u32, String, bool)],
    pub tmpfs_mounts: &'a [(String, bool)],
    pub tap_attachment: Option<&'a TapAttachment>,
    pub vfio_device_paths: &'a [PathBuf],
}

/// Builds a strictly validated Cloud Hypervisor `PUT /api/v1/vm.create` JSON
/// configuration enforcing `INV-S46` (read-only 2 MiB-aligned `discard_writes=true`
/// `virtio-pmem` DAX, bounded hotplug) and `INV-SEC12` (valid `PCIe` VFIO paths).
///
/// # Errors
///
/// Returns [`CloudHypervisorRuntimeError::Validation`] if any `pmem` size,
/// hotplug bound, or VFIO `PCIe` device path violates invariants.
#[allow(clippy::too_many_lines)]
pub fn build_cloud_hypervisor_vm_config(
    inputs: &CloudHypervisorVmBuildInputs<'_>,
) -> Result<CloudHypervisorVmConfig, CloudHypervisorRuntimeError> {
    if inputs.boot_vcpus == 0 || inputs.max_vcpus < inputs.boot_vcpus {
        return Err(CloudHypervisorRuntimeError::Validation(format!(
            "invalid Cloud Hypervisor vCPU bounds: boot={} max={}",
            inputs.boot_vcpus, inputs.max_vcpus
        )));
    }
    if inputs.boot_memory_mib == 0 || inputs.max_memory_mib < inputs.boot_memory_mib {
        return Err(CloudHypervisorRuntimeError::Validation(format!(
            "invalid Cloud Hypervisor memory bounds: boot={}MiB max={}MiB",
            inputs.boot_memory_mib, inputs.max_memory_mib
        )));
    }

    let mut cmdline = CH_KERNEL_CMDLINE_BASE.to_owned();
    if let Some(tap) = inputs.tap_attachment {
        cmdline.push(' ');
        cmdline.push_str(&tap.to_guest_boot_arg());
    }
    let mut pmem_configs = Vec::with_capacity(inputs.pmem_mounts.len());
    for (idx, pmem) in inputs.pmem_mounts.iter().enumerate() {
        validate_pmem_dax_readonly_spec(pmem.size_bytes, true)
            .map_err(|err| CloudHypervisorRuntimeError::Validation(err.to_string()))?;
        pmem_configs.push(CloudHypervisorPmemConfig {
            file: pmem.host_path.display().to_string(),
            discard_writes: true,
        });
        let _ = write!(
            cmdline,
            " mabox.mount=pmem:/dev/pmem{idx}:{}:ro",
            pmem.guest_mount_path
        );
    }
    for (mount_id, mount_path, read_only) in inputs.vfs_mounts {
        let mode = if *read_only { "ro" } else { "rw" };
        let _ = write!(cmdline, " mabox.mount=vfs:{mount_id}:{mount_path}:{mode}");
    }
    for (mount_path, read_only) in inputs.tmpfs_mounts {
        let mode = if *read_only { "ro" } else { "rw" };
        let _ = write!(cmdline, " mabox.mount=tmpfs:{mount_path}:{mode}");
    }

    let mut devices = Vec::with_capacity(inputs.vfio_device_paths.len());
    for dev_path in inputs.vfio_device_paths {
        let Some(bdf_name) = dev_path.file_name().and_then(|n| n.to_str()) else {
            return Err(CloudHypervisorRuntimeError::Validation(format!(
                "invalid VFIO PCIe path {}",
                dev_path.display()
            )));
        };
        let _ = validate_pci_bdf(bdf_name)
            .map_err(|err| CloudHypervisorRuntimeError::Validation(err.to_string()))?;
        devices.push(CloudHypervisorDeviceConfig {
            path: dev_path.display().to_string(),
        });
    }

    let boot_bytes = inputs.boot_memory_mib.saturating_mul(MIB);
    let hotplug_extra_mib = inputs.max_memory_mib.saturating_sub(inputs.boot_memory_mib);
    let (hotplug_method, hotplug_size) = if hotplug_extra_mib > 0 {
        (
            Some("VirtioMem".to_owned()),
            Some(hotplug_extra_mib.saturating_mul(MIB)),
        )
    } else {
        (None, None)
    };

    let net = inputs.tap_attachment.map_or_default(|tap| {
        vec![CloudHypervisorNetConfig {
            tap: tap.tap_name.clone(),
            mac: Some(tap.guest_mac.clone()),
        }]
    });

    Ok(CloudHypervisorVmConfig {
        cpus: CloudHypervisorCpuConfig {
            boot_vcpus: inputs.boot_vcpus,
            max_vcpus: inputs.max_vcpus,
        },
        memory: CloudHypervisorMemoryConfig {
            size: boot_bytes,
            shared: true,
            hotplug_method,
            hotplug_size,
        },
        payload: CloudHypervisorPayloadConfig {
            kernel: inputs.kernel_image.display().to_string(),
            cmdline: Some(cmdline),
            initramfs: inputs.initramfs.map(|p| p.display().to_string()),
        },
        disks: vec![CloudHypervisorDiskConfig {
            path: inputs.rootfs_path.display().to_string(),
            readonly: false,
            image_type: Some("Raw".to_owned()),
        }],
        pmem: pmem_configs,
        net,
        vsock: CloudHypervisorVsockConfig {
            cid: DEFAULT_CLOUD_HYPERVISOR_CID,
            socket: inputs.vsock_socket.display().to_string(),
        },
        devices,
        serial: CloudHypervisorConsoleConfig {
            mode: "File".to_owned(),
            file: Some(inputs.console_log.display().to_string()),
        },
        console: CloudHypervisorConsoleConfig {
            mode: "Off".to_owned(),
            file: None,
        },
        rng: CloudHypervisorRngConfig {
            src: "/dev/urandom".to_owned(),
        },
    })
}

/// Checks whether a host file is a read-only EROFS image (`.erofs` extension
/// or EROFS superblock magic `0xE0F5E1E2` at byte offset 1024).
#[must_use]
pub fn is_erofs_image_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("erofs"))
    {
        return true;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut header = [0_u8; 1028];
    file.read_exact(&mut header).is_ok() && header[EROFS_SUPER_OFFSET..1028] == EROFS_SUPER_MAGIC_LE
}

/// Prepares a shared read-only `.erofs` image for `virtio-pmem` DAX attachment:
/// - **Zero-copy fast path**: when `source_path` is already 2 MiB-aligned,
///   returns `source_path` directly so 10+ concurrent Cloud Hypervisor microVMs
///   share the exact same host inode and Page Cache pages without copying!
/// - **Auto-align path**: when `source_path` is not yet 2 MiB-aligned, clones
///   it once into a shared content-named file under `dax_cache_dir` padded to
///   the next 2 MiB boundary so all VMs share that single aligned inode.
///
/// # Errors
///
/// Returns an error if `source_path` is missing, empty, or cannot be aligned.
pub fn prepare_shared_erofs_dax_image(
    source_path: &Path,
    dax_cache_dir: &Path,
) -> Result<(PathBuf, u64), CloudHypervisorRuntimeError> {
    let meta = fs::metadata(source_path).map_err(|err| {
        CloudHypervisorRuntimeError::Io(format!(
            "stat EROFS DAX image {}: {err}",
            source_path.display()
        ))
    })?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(CloudHypervisorRuntimeError::Validation(format!(
            "EROFS DAX image {} must be a non-empty regular file",
            source_path.display()
        )));
    }
    let raw_len = meta.len();
    let aligned_len = align_up_pmem_2mib(raw_len);
    if aligned_len == raw_len {
        return Ok((source_path.to_path_buf(), raw_len));
    }
    fs::create_dir_all(dax_cache_dir).map_err(|err| {
        CloudHypervisorRuntimeError::Io(format!(
            "create DAX cache dir {}: {err}",
            dax_cache_dir.display()
        ))
    })?;
    let key = mabox_control::compute_sha256_hex(
        format!("{}:{raw_len}", source_path.display()).as_bytes(),
    );
    let cached = dax_cache_dir.join(format!("{}.erofs", &key[..32]));
    if let Ok(existing) = fs::metadata(&cached)
        && existing.is_file()
        && existing.len() == aligned_len
    {
        return Ok((cached, aligned_len));
    }
    let tmp = dax_cache_dir.join(format!(".{}.{}.tmp", &key[..16], std::process::id()));
    clone_file_cow(source_path, &tmp).map_err(|err| {
        CloudHypervisorRuntimeError::Io(format!(
            "stage 2 MiB-aligned EROFS DAX copy {} -> {}: {err}",
            source_path.display(),
            tmp.display()
        ))
    })?;
    let file = fs::OpenOptions::new()
        .write(true)
        .open(&tmp)
        .map_err(|err| {
            let _ = fs::remove_file(&tmp);
            CloudHypervisorRuntimeError::Io(format!("open staged EROFS {}: {err}", tmp.display()))
        })?;
    file.set_len(aligned_len).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        CloudHypervisorRuntimeError::Io(format!("pad staged EROFS to {aligned_len}: {err}"))
    })?;
    drop(file);
    fs::rename(&tmp, &cached).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        CloudHypervisorRuntimeError::Io(format!(
            "publish aligned EROFS {} -> {}: {err}",
            tmp.display(),
            cached.display()
        ))
    })?;
    Ok((cached, aligned_len))
}

/// Minimal zero-dependency HTTP/1.1 client over Cloud Hypervisor's Unix domain
/// API socket (`--api-socket <path>`).
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct CloudHypervisorApiClient {
    socket_path: PathBuf,
    timeout: Duration,
}

#[cfg(unix)]
impl CloudHypervisorApiClient {
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout,
        }
    }

    /// Sends an HTTP `PUT` request with a JSON payload to `path`.
    ///
    /// # Errors
    ///
    /// Returns an error on socket I/O failure or non-2xx HTTP status.
    pub fn put_json<T: Serialize>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<String, CloudHypervisorRuntimeError> {
        let payload = serde_json::to_vec(body)
            .map_err(|err| CloudHypervisorRuntimeError::Api(format!("serialize {path}: {err}")))?;
        self.request("PUT", path, Some(&payload))
    }

    /// Sends an HTTP `PUT` request with an empty body (`vm.boot`, `vm.pause`,
    /// `vm.resume`, `vm.shutdown`, `vm.delete`).
    ///
    /// # Errors
    ///
    /// Returns an error on socket I/O failure or non-2xx HTTP status.
    pub fn put_empty(&self, path: &str) -> Result<String, CloudHypervisorRuntimeError> {
        self.request("PUT", path, None)
    }

    /// Sends an HTTP `GET` request (`vmm.ping`, `vm.info`).
    ///
    /// # Errors
    ///
    /// Returns an error on socket I/O failure or non-2xx HTTP status.
    pub fn get(&self, path: &str) -> Result<String, CloudHypervisorRuntimeError> {
        self.request("GET", path, None)
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<String, CloudHypervisorRuntimeError> {
        use std::os::unix::net::UnixStream;

        let mut stream = UnixStream::connect(&self.socket_path).map_err(|err| {
            CloudHypervisorRuntimeError::Api(format!(
                "connect Cloud Hypervisor API socket {}: {err}",
                self.socket_path.display()
            ))
        })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let req_bytes = match body {
            Some(payload) => format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            ),
            None => format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        };
        stream.write_all(req_bytes.as_bytes()).map_err(|err| {
            CloudHypervisorRuntimeError::Api(format!("write {method} {path} headers: {err}"))
        })?;
        if let Some(payload) = body {
            stream.write_all(payload).map_err(|err| {
                CloudHypervisorRuntimeError::Api(format!("write {method} {path} body: {err}"))
            })?;
        }
        stream.flush().map_err(|err| {
            CloudHypervisorRuntimeError::Api(format!("flush {method} {path}: {err}"))
        })?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).map_err(|err| {
            CloudHypervisorRuntimeError::Api(format!("read {method} {path} status: {err}"))
        })?;
        let status_code = parse_http_status_code(&status_line).ok_or_else(|| {
            CloudHypervisorRuntimeError::Api(format!(
                "malformed HTTP status from Cloud Hypervisor on {method} {path}: {:?}",
                status_line.trim()
            ))
        })?;

        let mut content_length: Option<usize> = None;
        let mut header_line = String::new();
        loop {
            header_line.clear();
            let _ = reader.read_line(&mut header_line).map_err(|err| {
                CloudHypervisorRuntimeError::Api(format!("read {method} {path} header: {err}"))
            })?;
            if header_line.trim_end_matches(['\r', '\n']).is_empty() {
                break;
            }
            if let Some((k, v)) = header_line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_length = v.trim().parse::<usize>().ok();
            }
        }
        let mut resp_body = Vec::new();
        if !http_status_has_no_body(status_code) {
            if let Some(len) = content_length {
                resp_body.resize(len, 0);
                reader.read_exact(&mut resp_body).map_err(|err| {
                    CloudHypervisorRuntimeError::Api(format!("read {method} {path} body: {err}"))
                })?;
            } else {
                let _ = reader.read_to_end(&mut resp_body);
            }
        }
        let body_text = String::from_utf8_lossy(&resp_body).trim().to_owned();
        if (200..300).contains(&status_code) {
            Ok(body_text)
        } else {
            Err(CloudHypervisorRuntimeError::Api(format!(
                "Cloud Hypervisor {method} {path} returned HTTP {status_code}: {body_text}"
            )))
        }
    }
}

/// Returns `true` for HTTP status codes that MUST NOT carry a response body
/// per RFC 9110 §6.4.1 (`1xx`, `204 No Content`, `304 Not Modified`).
///
/// Cloud Hypervisor's `micro_http` server omits `Content-Length` on `204`
/// responses and keeps the UDS connection open; returning immediately avoids
/// stalling until the socket read timeout on every lifecycle API call.
#[must_use]
pub fn http_status_has_no_body(status_code: u16) -> bool {
    status_code == 204 || status_code == 304 || (100..200).contains(&status_code)
}

/// Parses the 3-digit numeric status code from an HTTP/1.1 status line.
#[must_use]
pub fn parse_http_status_code(status_line: &str) -> Option<u16> {
    let mut parts = status_line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

// ============================================================================
// Runtime Configuration, Error, and Managed RuntimeControl Implementation
// ============================================================================

/// Configuration for [`CloudHypervisorRuntime`].
#[derive(Clone, Debug)]
pub struct CloudHypervisorRuntimeConfig {
    pub binary: PathBuf,
    pub kernel_image: PathBuf,
    pub initramfs: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub storage_config: LayerStoreConfig,
    pub tap_config: TapNetworkConfig,
    pub host_preset: HostPreset,
    pub startup_timeout: Duration,
    pub api_timeout: Duration,
    /// Optional explicit VFIO `PCIe` GPU BDF allowlist (`MABOX_VFIO_PCI_DEVICES`).
    /// When `None`, auto-discovers all host `vfio-pci`-bound GPUs.
    pub vfio_pci_allowlist: Option<Vec<String>>,
    /// Enables writable `mabox-ublk` `CoW` rootfs drives when `/dev/ublk-control`
    /// is available (automatically falls back to sparse `CoW` file clones).
    pub ublk_cow_rootfs: bool,
    /// Optional maximum hotplug headroom ratio for vCPU / `virtio-mem` (`1` = fixed size).
    pub hotplug_headroom_multiplier: u32,
}

impl CloudHypervisorRuntimeConfig {
    /// Builds a minimal zero-config Cloud Hypervisor runtime configuration.
    #[must_use]
    pub fn new(
        binary: impl Into<PathBuf>,
        kernel_image: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
    ) -> Self {
        let state_dir = state_dir.into();
        let storage_config = LayerStoreConfig::default();
        Self {
            binary: binary.into(),
            kernel_image: kernel_image.into(),
            initramfs: None,
            state_dir,
            storage_config,
            tap_config: TapNetworkConfig::default(),
            host_preset: HostPreset::Balanced,
            startup_timeout: DEFAULT_CH_STARTUP_TIMEOUT,
            api_timeout: DEFAULT_CH_API_TIMEOUT,
            vfio_pci_allowlist: None,
            ublk_cow_rootfs: true,
            hotplug_headroom_multiplier: 1,
        }
    }
}

/// Errors returned by [`CloudHypervisorRuntime`].
#[derive(Debug)]
pub enum CloudHypervisorRuntimeError {
    UnsupportedPlatform(&'static str),
    Validation(String),
    Fsm(CloudHypervisorVfioError),
    Api(String),
    Guest(GuestAgentError),
    Io(String),
    NotFound(SandboxId),
    UnsupportedOperation(&'static str),
}

impl fmt::Display for CloudHypervisorRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform(msg) | Self::UnsupportedOperation(msg) => f.write_str(msg),
            Self::Validation(msg) | Self::Api(msg) | Self::Io(msg) => f.write_str(msg),
            Self::Fsm(err) => err.fmt(f),
            Self::Guest(err) => err.fmt(f),
            Self::NotFound(id) => write!(f, "Cloud Hypervisor sandbox {id} not found"),
        }
    }
}

impl std::error::Error for CloudHypervisorRuntimeError {}

impl From<CloudHypervisorVfioError> for CloudHypervisorRuntimeError {
    fn from(err: CloudHypervisorVfioError) -> Self {
        Self::Fsm(err)
    }
}

impl From<GuestAgentError> for CloudHypervisorRuntimeError {
    fn from(err: GuestAgentError) -> Self {
        Self::Guest(err)
    }
}

struct ActiveUblkRootfs {
    _device: Arc<LazyCowRootfsDevice>,
    backend: Option<LinuxUblkCowBackend>,
}

impl fmt::Debug for ActiveUblkRootfs {
    #[cfg_attr(mutants, mutants::skip)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveUblkRootfs")
            .field("active", &self.backend.is_some())
            .finish_non_exhaustive()
    }
}

impl Drop for ActiveUblkRootfs {
    #[cfg_attr(mutants, mutants::skip)]
    fn drop(&mut self) {
        if let Some(mut backend) = self.backend.take() {
            backend.shutdown();
        }
    }
}

/// Active per-sandbox host resources managed by [`CloudHypervisorRuntime`].
struct CloudHypervisorSandboxRecord {
    sandbox_id: SandboxId,
    tenant: String,
    sandbox_dir: PathBuf,
    api_socket: PathBuf,
    vsock_socket: PathBuf,
    child: Option<Child>,
    pid: u32,
    guest_agent: GuestAgentClient,
    tap_attachment: Option<TapAttachment>,
    ublk_rootfs: Option<ActiveUblkRootfs>,
    vfs_bridge: Option<ActiveFirecrackerVfsBridge>,
    pinned_cpus: Option<PinnedEngineCpus>,
    allocated_vfio_bdfs: Vec<String>,
    network_policy: NetworkPolicy,
    egress_fenced: bool,
    detached: bool,
}

impl fmt::Debug for CloudHypervisorSandboxRecord {
    #[cfg_attr(mutants, mutants::skip)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudHypervisorSandboxRecord")
            .field("sandbox_id", &self.sandbox_id)
            .field("tenant", &self.tenant)
            .field("api_socket", &self.api_socket)
            .field("pid", &self.pid)
            .field("vfio_bdfs", &self.allocated_vfio_bdfs)
            .field("egress_fenced", &self.egress_fenced)
            .field("detached", &self.detached)
            .finish_non_exhaustive()
    }
}

/// Optional Cloud Hypervisor L3 hardware-virtualization runtime implementing
/// [`RuntimeControl`] (`INV-S46`, `INV-SEC12`, `INV-L34`).
pub struct CloudHypervisorRuntime {
    config: CloudHypervisorRuntimeConfig,
    platform: EnginePlatform,
    tap_allocator: TapSlotAllocator,
    vfio_devices: BTreeMap<String, VfioGpuDeviceInfo>,
    fsm: Arc<Mutex<CloudHypervisorVfioDaxState>>,
    sandboxes: HashMap<SandboxId, CloudHypervisorSandboxRecord>,
    shared_posix: Option<Arc<SharedPosixVolumeManager>>,
}

impl fmt::Debug for CloudHypervisorRuntime {
    #[cfg_attr(mutants, mutants::skip)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudHypervisorRuntime")
            .field("binary", &self.config.binary)
            .field("state_dir", &self.config.state_dir)
            .field("vfio_slots", &self.vfio_devices.len())
            .field("active_sandboxes", &self.sandboxes.len())
            .finish_non_exhaustive()
    }
}

impl CloudHypervisorRuntime {
    /// Creates a new [`CloudHypervisorRuntime`], initializing [`EnginePlatform`]
    /// and registering discovered (or explicitly injected) `vfio-pci` GPU slots
    /// inside Ring 1 [`CloudHypervisorVfioDaxFsm`].
    ///
    /// # Errors
    ///
    /// Returns an error if state directories, CAS storage, or TAP subnet setup fail.
    pub fn new(config: CloudHypervisorRuntimeConfig) -> Result<Self, CloudHypervisorRuntimeError> {
        let discovered = if cfg!(target_os = "linux") {
            discover_vfio_gpu_slots_in(
                Path::new("/sys"),
                Path::new("/dev/vfio"),
                config.vfio_pci_allowlist.as_deref(),
            )
        } else {
            Vec::new()
        };
        Self::with_vfio_devices(config, discovered)
    }

    /// Creates a [`CloudHypervisorRuntime`] with an explicit VFIO `PCIe` GPU
    /// inventory (used by both production discovery and deterministic tests).
    ///
    /// # Errors
    ///
    /// Returns an error if storage, TAP allocator, or VFIO BDF registration fails.
    pub fn with_vfio_devices(
        config: CloudHypervisorRuntimeConfig,
        vfio_list: Vec<VfioGpuDeviceInfo>,
    ) -> Result<Self, CloudHypervisorRuntimeError> {
        fs::create_dir_all(&config.state_dir).map_err(|err| {
            CloudHypervisorRuntimeError::Io(format!(
                "create Cloud Hypervisor state dir {}: {err}",
                config.state_dir.display()
            ))
        })?;
        let storage = LayerStore::with_config(
            config.state_dir.join("storage"),
            config.storage_config.clone(),
        );
        let mut platform_cfg = EnginePlatformConfig::new(
            "cloud-hypervisor",
            RuntimeBackendKind::CloudHypervisor,
            &config.state_dir,
            storage,
        );
        platform_cfg.host_preset = config.host_preset;
        let platform = EnginePlatform::new(platform_cfg);
        let tap_allocator = TapSlotAllocator::new(&config.tap_config.subnet_cidr)
            .map_err(CloudHypervisorRuntimeError::Validation)?;

        let mut fsm_state = CloudHypervisorVfioDaxState::default();
        let mut vfio_devices = BTreeMap::new();
        for dev in vfio_list {
            let outcome = CloudHypervisorVfioDaxFsm::step(
                &fsm_state,
                &CloudHypervisorVfioEvent::RegisterSlot {
                    bdf: dev.bdf.clone(),
                    iommu_group: dev.iommu_group,
                },
            )?;
            fsm_state = outcome.state;
            vfio_devices.insert(dev.bdf.clone(), dev);
        }

        Ok(Self {
            config,
            platform,
            tap_allocator,
            vfio_devices,
            fsm: Arc::new(Mutex::new(fsm_state)),
            sandboxes: HashMap::new(),
            shared_posix: None,
        })
    }

    /// Attaches a node-wide [`SharedPosixVolumeManager`] (`#144`) so Cloud
    /// Hypervisor microVMs can mount co-located multi-writer shared POSIX
    /// workspaces over `FUSE-over-vsock:1028`.
    #[must_use]
    pub fn with_shared_posix_volumes(mut self, mgr: Arc<SharedPosixVolumeManager>) -> Self {
        self.shared_posix = Some(mgr);
        self
    }

    /// Returns a reference to the shared node-local CAS [`LayerStore`].
    #[must_use]
    pub fn storage(&self) -> &LayerStore {
        self.platform.storage()
    }

    /// Returns the configured Cloud Hypervisor binary path.
    #[must_use]
    pub fn binary(&self) -> &Path {
        &self.config.binary
    }

    /// Returns the host-side hybrid Virtio-VSOCK Unix domain socket path for a
    /// running sandbox (`guest.vsock`), compatible with `CONNECT <port>\n`
    /// guest-agent, PTY, pipe, and ingress port-forwarding bridges.
    #[must_use]
    pub fn sandbox_vsock_path(&self, id: &SandboxId) -> Option<PathBuf> {
        self.sandboxes.get(id).map(|rec| rec.vsock_socket.clone())
    }

    /// Returns the runtime's configured state directory.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.config.state_dir
    }

    /// Returns a snapshot of the verified Ring 1 [`CloudHypervisorVfioDaxState`].
    #[must_use]
    pub fn fsm_state(&self) -> CloudHypervisorVfioDaxState {
        self.fsm
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns the number of currently available (FLR-clean, idle) VFIO `PCIe`
    /// GPU slots on this node.
    #[must_use]
    pub fn available_vfio_gpu_count(&self) -> usize {
        let guard = self.fsm.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .slots
            .values()
            .filter(|s| s.phase == VfioSlotPhase::Available && s.driver_vfio && s.reset_clean)
            .count()
    }

    /// Returns total registered VFIO `PCIe` GPU slots on this node.
    #[must_use]
    pub fn total_vfio_gpu_count(&self) -> usize {
        self.vfio_devices.len()
    }

    /// Selects `requested_count` idle, FLR-clean VFIO `PCIe` GPU BDFs with
    /// disjoint IOMMU groups from currently active sandboxes.
    ///
    /// # Errors
    ///
    /// Fails closed if fewer than `requested_count` eligible VFIO GPU slots exist.
    pub fn select_available_vfio_bdfs(
        &self,
        requested_count: usize,
    ) -> Result<Vec<String>, CloudHypervisorRuntimeError> {
        if requested_count == 0 {
            return Ok(Vec::new());
        }
        let guard = self.fsm.lock().unwrap_or_else(PoisonError::into_inner);
        let occupied_groups: HashSet<u32> = guard
            .slots
            .values()
            .filter(|s| s.owner_sandbox.is_some())
            .map(|s| s.iommu_group)
            .collect();
        let mut chosen = Vec::with_capacity(requested_count);
        let mut chosen_groups = HashSet::new();
        for slot in guard.slots.values() {
            if slot.phase == VfioSlotPhase::Available
                && slot.driver_vfio
                && slot.reset_clean
                && !occupied_groups.contains(&slot.iommu_group)
                && chosen_groups.insert(slot.iommu_group)
            {
                chosen.push(slot.bdf.clone());
                if chosen.len() == requested_count {
                    return Ok(chosen);
                }
            }
        }
        Err(CloudHypervisorRuntimeError::Validation(format!(
            "insufficient available FLR-clean VFIO PCIe GPU slots: requested {requested_count}, available {}",
            chosen.len()
        )))
    }

    /// Returns a lock-free concurrent [`FirecrackerExecHandle`] targeting the
    /// microVM's hybrid vsock UDS (`guest.vsock` -> `CONNECT 1024`).
    ///
    /// # Errors
    ///
    /// Returns [`CloudHypervisorRuntimeError::NotFound`] if `id` is not running.
    pub fn concurrent_exec_handle(
        &self,
        id: &SandboxId,
    ) -> Result<FirecrackerExecHandle, CloudHypervisorRuntimeError> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| CloudHypervisorRuntimeError::NotFound(id.clone()))?;
        Ok(FirecrackerExecHandle::from_guest_agent(
            id.clone(),
            record.guest_agent.clone(),
            BTreeMap::new(),
            None,
        ))
    }

    /// Executes optional online vCPU and/or `virtio-mem` hotplug resize via
    /// Ring 1 [`CloudHypervisorVfioDaxFsm`] + `PUT /api/v1/vm.resize` (`INV-S46`).
    ///
    /// # Errors
    ///
    /// Fails closed if `id` is not running, bounds are violated, or the VMM
    /// rejects `PUT /api/v1/vm.resize`.
    #[cfg(unix)]
    pub fn hotplug_resize(
        &mut self,
        id: &SandboxId,
        desired_vcpus: Option<u32>,
        desired_memory_mib: Option<u64>,
    ) -> Result<(), CloudHypervisorRuntimeError> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| CloudHypervisorRuntimeError::NotFound(id.clone()))?;
        let api_socket = record.api_socket.clone();
        // Validate transition & bounds via Ring 1 FSM before touching the VMM.
        let candidate_state = {
            let guard = self.fsm.lock().unwrap_or_else(PoisonError::into_inner);
            CloudHypervisorVfioDaxFsm::step(
                &guard,
                &CloudHypervisorVfioEvent::HotplugResize {
                    sandbox_id: id.as_str().to_owned(),
                    desired_vcpus,
                    desired_memory_mib,
                },
            )?
            .state
        };
        let req = CloudHypervisorResizeRequest {
            desired_vcpus,
            desired_ram: desired_memory_mib.map(|mib| mib.saturating_mul(MIB)),
        };
        let client = CloudHypervisorApiClient::new(api_socket, self.config.api_timeout);
        client.put_json("/api/v1/vm.resize", &req)?;
        let mut guard = self.fsm.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = candidate_state;
        Ok(())
    }

    /// Prepares live Cloud Hypervisor microVMs for a zero-interruption rolling
    /// `mabox-node-agent` restart using [`EnginePlatform::reattach_ledger`].
    ///
    /// Sandboxes backed by an in-process `mabox-ublk` `CoW` rootfs cannot survive
    /// `mabox-node-agent` process exit and are marked fail-closed (and pruned
    /// from the reattach ledger) so `Drop` shuts down the VMM cleanly before
    /// stopping the ublk server.
    pub fn prepare_for_upgrade(&mut self) -> UpgradeDrainReport {
        let mut report = UpgradeDrainReport::default();
        for record in self.sandboxes.values_mut() {
            if record.ublk_rootfs.is_some() {
                self.platform
                    .reattach_ledger()
                    .remove(record.sandbox_id.as_str());
                report
                    .marked_fail_closed
                    .push(record.sandbox_id.as_str().to_owned());
            } else {
                record.detached = true;
                report
                    .detached_for_reattach
                    .push(record.sandbox_id.as_str().to_owned());
            }
        }
        report
    }

    /// Reattaches detached Cloud Hypervisor microVMs recorded in
    /// [`EnginePlatform::reattach_ledger`] across `mabox-node-agent` restarts.
    ///
    /// # Errors
    ///
    /// Returns an error if the reattach ledger scan fails.
    pub fn reattach_sandboxes_matching<F>(
        &mut self,
        mut predicate: F,
    ) -> Result<ReattachReport, CloudHypervisorRuntimeError>
    where
        F: FnMut(&str) -> bool,
    {
        let scan = self
            .platform
            .reattach_ledger()
            .scan(
                |sb_id| predicate(sb_id),
                |rec| {
                    if rec.engine != "cloud-hypervisor" {
                        return false;
                    }
                    let pid = fs::read_to_string(rec.bundle_dir.join(CH_PID_FILE_NAME))
                        .ok()
                        .and_then(|s| s.trim().parse::<u32>().ok())
                        .unwrap_or(0);
                    is_process_alive(pid)
                },
            )
            .map_err(|err| {
                CloudHypervisorRuntimeError::Io(format!(
                    "scan Cloud Hypervisor reattach ledger: {err}"
                ))
            })?;
        let mut report = ReattachReport::default();
        for stale in scan.stale {
            if stale.engine == "cloud-hypervisor" {
                self.platform.reattach_ledger().remove(&stale.sandbox_id);
            }
        }
        for rec in scan.live {
            let pid = fs::read_to_string(rec.bundle_dir.join(CH_PID_FILE_NAME))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
            let Ok(sb_id) = SandboxId::new(rec.sandbox_id.clone()) else {
                report
                    .failed
                    .push((rec.sandbox_id, "invalid sandbox id".to_owned()));
                continue;
            };
            let api_socket = rec.bundle_dir.join(CH_API_SOCKET_NAME);
            let vsock_socket = rec.bundle_dir.join(CH_VSOCK_NAME);
            let guest_agent = GuestAgentClient::new(&vsock_socket, GUEST_AGENT_PORT)
                .with_timeout(self.config.api_timeout);
            let tap_attachment = rec.net_slot.and_then(|slot| {
                let host_ip = rec.host_ip?;
                let guest_ip = rec.container_ip?;
                let _ = self.tap_allocator.reserve_slot(slot);
                Some(reconstruct_reattached_tap_attachment(
                    slot,
                    host_ip,
                    guest_ip,
                    rec.host_veth,
                    rec.nft_table,
                    &self.config.tap_config,
                ))
            });
            let record = CloudHypervisorSandboxRecord {
                sandbox_id: sb_id.clone(),
                tenant: rec.tenant.unwrap_or_else(|| "default".to_owned()),
                sandbox_dir: rec.bundle_dir,
                api_socket,
                vsock_socket: vsock_socket.clone(),
                child: None,
                pid,
                guest_agent,
                tap_attachment,
                ublk_rootfs: None,
                vfs_bridge: None,
                pinned_cpus: None,
                allocated_vfio_bdfs: rec.allocated_gpus,
                network_policy: NetworkPolicy::default(),
                egress_fenced: false,
                detached: false,
            };
            self.sandboxes.insert(sb_id.clone(), record);
            report.reattached.push(ReattachedSandboxInfo {
                sandbox_id: sb_id,
                pid,
                state: SandboxState::Running,
                vsock_path: vsock_socket,
                last_checkpoint: None,
            });
        }
        Ok(report)
    }

    /// Cleans up orphaned Cloud Hypervisor processes and TAP slots from crashed
    /// prior runs, skipping active sandboxes in `skip_sandboxes`.
    ///
    /// # Errors
    ///
    /// Returns an error if scanning `sandboxes/` fails.
    pub fn cleanup_orphaned_sandboxes_skipping(
        &self,
        skip_sandboxes: &HashSet<String>,
    ) -> Result<usize, CloudHypervisorRuntimeError> {
        let sandboxes_root = self.config.state_dir.join("sandboxes");
        let Ok(entries) = fs::read_dir(&sandboxes_root) else {
            return Ok(0);
        };
        let mut cleaned = 0_usize;
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if skip_sandboxes.contains(name) || self.sandboxes.keys().any(|id| id.as_str() == name)
            {
                continue;
            }
            let pid_path = dir.join(CH_PID_FILE_NAME);
            if let Ok(raw_pid) = fs::read_to_string(&pid_path)
                && let Ok(pid) = raw_pid.trim().parse::<u32>()
                && is_process_alive(pid)
            {
                terminate_pid_best_effort(pid);
                cleaned += 1;
            }
            cleanup_orphaned_tap_in_dir(&dir, TapBackendKind::LinuxSystem);
            self.platform.reattach_ledger().remove(name);
            let _ = fs::remove_dir_all(&dir);
        }
        Ok(cleaned)
    }

    /// Updates live L3 `nftables` egress policy for a running TAP-attached
    /// Cloud Hypervisor microVM while unconditionally preserving cloud IMDS drop.
    ///
    /// # Errors
    ///
    /// Returns an error if `id` is missing or `nftables` policy update fails.
    pub fn update_network_policy(
        &mut self,
        id: &SandboxId,
        policy: &NetworkPolicy,
    ) -> Result<(), CloudHypervisorRuntimeError> {
        let record = self
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| CloudHypervisorRuntimeError::NotFound(id.clone()))?;
        record.network_policy = policy.clone();
        if let Some(tap) = &record.tap_attachment
            && !record.egress_fenced
        {
            unfence_tap_network(&self.config.tap_config, tap, policy, &record.sandbox_dir)
                .map_err(CloudHypervisorRuntimeError::Io)?;
        }
        Ok(())
    }

    /// Removes a host-mounted `SharedPosix` workspace when attached to a
    /// [`SharedPosixVolumeManager`].
    ///
    /// # Errors
    ///
    /// Returns an error if the volume is still attached or deletion fails.
    pub fn remove_volume(
        &self,
        tenant: &str,
        volume_id: &str,
    ) -> Result<bool, CloudHypervisorRuntimeError> {
        let Some(mgr) = &self.shared_posix else {
            return Ok(false);
        };
        mgr.delete_volume(tenant, volume_id)
            .map_err(CloudHypervisorRuntimeError::Io)
    }

    /// Live-forks a host-mounted `SharedPosix` workspace via `#88` `ublk` `CoW`.
    ///
    /// # Errors
    ///
    /// Returns an error if no `SharedPosixVolumeManager` is configured or fork fails.
    pub fn fork_volume(
        &self,
        tenant: &str,
        source_volume_id: &str,
        target_volume_id: &str,
        size_mib: u64,
    ) -> Result<crate::shared_posix::SharedPosixForkReport, CloudHypervisorRuntimeError> {
        let mgr =
            self.shared_posix
                .as_ref()
                .ok_or(CloudHypervisorRuntimeError::UnsupportedOperation(
                    "SharedPosixVolumeManager is not attached to CloudHypervisorRuntime",
                ))?;
        mgr.fork_volume_live(tenant, source_volume_id, target_volume_id, size_mib)
            .map_err(CloudHypervisorRuntimeError::Io)
    }

    /// Executes `PCIe` Function-Level Reset (`/sys/bus/pci/devices/<bdf>/reset`)
    /// for every released VFIO GPU slot and records the result in Ring 1 FSM
    /// (`Resetting -> Available` on success, `Resetting -> Faulted` fail-closed
    /// on failure; `INV-SEC12`).
    fn run_flr_resets_for_bdfs(&self, bdfs: &[String]) {
        for bdf in bdfs {
            let sysfs_reset = self
                .vfio_devices
                .get(bdf)
                .map(|d| d.sysfs_path.join("reset"));
            let reset_ok = trigger_pcie_flr_reset(sysfs_reset.as_deref());
            let mut guard = self.fsm.lock().unwrap_or_else(PoisonError::into_inner);
            let ev = if reset_ok {
                CloudHypervisorVfioEvent::CompleteVfioFlrReset { bdf: bdf.clone() }
            } else {
                CloudHypervisorVfioEvent::FailVfioFlrReset { bdf: bdf.clone() }
            };
            if let Ok(outcome) = CloudHypervisorVfioDaxFsm::step(&guard, &ev) {
                *guard = outcome.state;
            }
        }
    }

    /// Collects read-only `.erofs` `virtio-pmem` DAX mounts and `tmpfs` mounts
    /// declared in `policy.mounts`.
    ///
    /// # Errors
    ///
    /// Returns an error if a declared `.erofs` DAX image is missing, empty, or
    /// cannot be aligned to 2 MiB.
    pub fn prepare_policy_dax_and_tmpfs_mounts(
        &self,
        policy: &SandboxPolicy,
    ) -> Result<PreparedPolicyMounts, CloudHypervisorRuntimeError> {
        let dax_cache_dir = self.config.state_dir.join("dax-cache");
        let mut pmem_mounts = Vec::new();
        let mut tmpfs_mounts = Vec::new();
        for mount in &policy.mounts {
            match mount.kind {
                MountKind::Memory => {
                    tmpfs_mounts.push((mount.mount_path.clone(), mount.read_only));
                }
                MountKind::HostPath | MountKind::OciImage | MountKind::Block => {
                    let src = Path::new(&mount.source);
                    if mount.read_only && is_erofs_image_file(src) {
                        let (aligned_path, size_bytes) =
                            prepare_shared_erofs_dax_image(src, &dax_cache_dir)?;
                        let image_id = aligned_path.display().to_string();
                        pmem_mounts.push(PreparedErofsPmemDax {
                            image_id,
                            host_path: aligned_path,
                            guest_mount_path: mount.mount_path.clone(),
                            size_bytes,
                        });
                    }
                }
                MountKind::Volume
                | MountKind::Shadow
                | MountKind::ObjectStore
                | MountKind::VirtualFs => {}
            }
        }
        Ok((pmem_mounts, tmpfs_mounts))
    }

    /// Prepares a writable rootfs block drive for one microVM:
    /// - Auto-promotes to `mabox-ublk` `CoW` (`/dev/ublkb<id>`) on Linux when
    ///   `/dev/ublk-control` is available and `config.ublk_cow_rootfs == true`.
    /// - Falls back cleanly to a per-sandbox `CoW` reflink/sparse file copy.
    #[cfg(target_os = "linux")]
    #[cfg_attr(mutants, mutants::skip)]
    fn prepare_writable_rootfs(
        &self,
        image_ref: &str,
        sandbox_dir: &Path,
    ) -> Result<(PathBuf, Option<ActiveUblkRootfs>), CloudHypervisorRuntimeError> {
        let src_path = PathBuf::from(image_ref);
        if !src_path.is_file() {
            return Err(CloudHypervisorRuntimeError::Validation(format!(
                "Cloud Hypervisor rootfs image not found: {}",
                src_path.display()
            )));
        }
        if self.config.ublk_cow_rootfs && mabox_ublk::probe_or_load_ublk_driver() {
            let overlay_path = sandbox_dir.join("rootfs.cow.overlay");
            if let Ok(dev) = LazyCowRootfsDevice::from_local_file(&src_path, &overlay_path) {
                let dev = Arc::new(dev);
                let cow_dev: Arc<dyn CowBlockDevice> = Arc::<LazyCowRootfsDevice>::clone(&dev);
                if let Ok(backend) = LinuxUblkCowBackend::start(cow_dev) {
                    let block_path = backend.block_path().to_path_buf();
                    return Ok((
                        block_path,
                        Some(ActiveUblkRootfs {
                            _device: dev,
                            backend: Some(backend),
                        }),
                    ));
                }
            }
        }
        let writable = sandbox_dir.join("rootfs.ext4");
        clone_file_cow(&src_path, &writable).map_err(|err| {
            CloudHypervisorRuntimeError::Io(format!(
                "clone writable rootfs {} -> {}: {err}",
                src_path.display(),
                writable.display()
            ))
        })?;
        Ok((writable, None))
    }

    #[cfg(target_os = "linux")]
    #[cfg_attr(mutants, mutants::skip)]
    #[allow(clippy::too_many_lines)]
    fn launch_linux_vm(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), CloudHypervisorRuntimeError> {
        if self.sandboxes.contains_key(id) {
            return Err(CloudHypervisorRuntimeError::Fsm(
                CloudHypervisorVfioError::VmAlreadyExists {
                    sandbox_id: id.as_str().to_owned(),
                },
            ));
        }
        if !Path::new("/dev/kvm").exists() {
            return Err(CloudHypervisorRuntimeError::UnsupportedPlatform(
                "Cloud Hypervisor requires Linux /dev/kvm",
            ));
        }
        if !self.config.binary.is_file() {
            return Err(CloudHypervisorRuntimeError::Validation(format!(
                "cloud-hypervisor binary not found at {}",
                self.config.binary.display()
            )));
        }
        if !self.config.kernel_image.is_file() {
            return Err(CloudHypervisorRuntimeError::Validation(format!(
                "kernel image not found at {}",
                self.config.kernel_image.display()
            )));
        }

        let tenant = policy
            .labels
            .get("mabox.tenant")
            .map_or_else(|| "default".to_owned(), Clone::clone);
        let sandbox_dir = self.config.state_dir.join("sandboxes").join(id.as_str());
        fs::create_dir_all(&sandbox_dir).map_err(|err| {
            CloudHypervisorRuntimeError::Io(format!(
                "create sandbox dir {}: {err}",
                sandbox_dir.display()
            ))
        })?;

        // 1. Prepare read-only .erofs virtio-pmem DAX mounts & tmpfs mounts.
        let (pmem_mounts, tmpfs_mounts) = self.prepare_policy_dax_and_tmpfs_mounts(policy)?;
        let dax_image_ids: Vec<String> = pmem_mounts.iter().map(|m| m.image_id.clone()).collect();

        // 2. Select exclusive VFIO PCIe GPU slots if policy.gpu_count > 0.
        let requested_gpus = usize::from(policy.gpu_count);
        let allocated_bdfs = self.select_available_vfio_bdfs(requested_gpus)?;
        let vfio_device_paths: Vec<PathBuf> = allocated_bdfs
            .iter()
            .filter_map(|bdf| self.vfio_devices.get(bdf).map(|d| d.sysfs_path.clone()))
            .collect();

        // 3. Provision TAP + host nftables IMDS drop STRICTLY BEFORE vm.boot (INV-SEC12)!
        let wants_tap = policy.network.mode == NetworkMode::Tap || !policy.network.rules.is_empty();
        let tap_attachment = if wants_tap {
            let tap = provision_tap_network(
                &mut self.tap_allocator,
                &self.config.tap_config,
                &policy.network,
                &sandbox_dir,
            )
            .map_err(CloudHypervisorRuntimeError::Io)?;
            Some(tap)
        } else {
            None
        };

        // 4. Advance Ring 1 FSM: BeginLaunch (reserves VFIO slots + records IMDS drop).
        let boot_vcpus = u32::from(spec.vcpu_count.max(1));
        let mult = self.config.hotplug_headroom_multiplier.max(1);
        let max_vcpus = boot_vcpus.saturating_mul(mult);
        let boot_memory_mib = u64::from(spec.memory_mib.max(128));
        let max_memory_mib = boot_memory_mib.saturating_mul(u64::from(mult));
        {
            let mut guard = self.fsm.lock().unwrap_or_else(PoisonError::into_inner);
            let outcome = match CloudHypervisorVfioDaxFsm::step(
                &guard,
                &CloudHypervisorVfioEvent::BeginLaunch {
                    sandbox_id: id.as_str().to_owned(),
                    tenant: tenant.clone(),
                    requested_vfio_bdfs: allocated_bdfs.clone(),
                    dax_image_ids,
                    tap_enabled: tap_attachment.is_some(),
                    imds_blocked: tap_attachment.is_some(),
                    boot_vcpus,
                    max_vcpus,
                    boot_memory_mib,
                    max_memory_mib,
                },
            ) {
                Ok(out) => out,
                Err(err) => {
                    if let Some(tap) = &tap_attachment {
                        teardown_tap_network(
                            &mut self.tap_allocator,
                            &self.config.tap_config,
                            tap,
                            &sandbox_dir,
                        );
                    }
                    return Err(CloudHypervisorRuntimeError::Fsm(err));
                }
            };
            *guard = outcome.state;
        }

        // Helper closure to cleanly unwind on pre-boot failure.
        let rollback_pre_boot = |this: &mut Self, tap: Option<TapAttachment>| {
            if let Some(tap) = tap {
                teardown_tap_network(
                    &mut this.tap_allocator,
                    &this.config.tap_config,
                    &tap,
                    &sandbox_dir,
                );
            }
            let mut guard = this.fsm.lock().unwrap_or_else(PoisonError::into_inner);
            if let Ok(out) = CloudHypervisorVfioDaxFsm::step(
                &guard,
                &CloudHypervisorVfioEvent::AbortLaunchConfirmedNotBooted {
                    sandbox_id: id.as_str().to_owned(),
                },
            ) {
                *guard = out.state;
            }
        };

        // 5. Prepare writable rootfs (ublk CoW or sparse clone) & optional SharedPosix FUSE bridge.
        let (rootfs_path, ublk_rootfs) =
            match self.prepare_writable_rootfs(&spec.image_ref, &sandbox_dir) {
                Ok(res) => res,
                Err(err) => {
                    rollback_pre_boot(self, tap_attachment);
                    return Err(err);
                }
            };
        let shared_posix_mounts: Vec<&MountSpec> = policy
            .mounts
            .iter()
            .filter(|m| {
                m.kind == MountKind::Volume
                    && m.volume
                        .as_ref()
                        .is_some_and(|v| v.driver == VolumeDriverKind::SharedPosix)
            })
            .collect();
        let mut vfs_specs = Vec::with_capacity(shared_posix_mounts.len());
        let mut vfs_boot_mounts = Vec::with_capacity(shared_posix_mounts.len());
        for (idx, mount) in shared_posix_mounts.iter().enumerate() {
            let Some(vol) = mount.volume.as_ref() else {
                continue;
            };
            let mount_id = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            vfs_boot_mounts.push((mount_id, mount.mount_path.clone(), mount.read_only));
            vfs_specs.push(PreparedVfsMount {
                mount_id,
                mount_name: mount.name.clone(),
                mount_path: mount.mount_path.clone(),
                read_only: mount.read_only,
                shared_posix: Some(PreparedSharedPosixVolume {
                    volume_id: vol.volume_id.clone(),
                    size_mib: vol.size_mib,
                    epoch: vol.epoch,
                    subpath: vol.shared_posix.as_ref().and_then(|sp| sp.subpath.clone()),
                    forked_from: vol.forked_from.clone(),
                }),
            });
        }
        let prepared_vfs = if vfs_specs.is_empty() {
            None
        } else {
            let Some(mgr) = self.shared_posix.as_ref().map(Arc::clone) else {
                rollback_pre_boot(self, tap_attachment);
                return Err(CloudHypervisorRuntimeError::UnsupportedOperation(
                    "SharedPosix mounts require SharedPosixVolumeManager",
                ));
            };
            match PreparedFirecrackerSharedPosixBridge::prepare(
                id.as_str(),
                &tenant,
                &vfs_specs,
                &mgr,
            ) {
                Ok(prep) => prep,
                Err(err) => {
                    rollback_pre_boot(self, tap_attachment);
                    return Err(CloudHypervisorRuntimeError::Io(err));
                }
            }
        };

        // 6. Build Cloud Hypervisor VM config & spawn `cloud-hypervisor --api-socket`.
        let api_socket = sandbox_dir.join(CH_API_SOCKET_NAME);
        let vsock_socket = sandbox_dir.join(CH_VSOCK_NAME);
        let console_log = sandbox_dir.join(CH_CONSOLE_LOG_NAME);
        let _ = fs::remove_file(&api_socket);
        let _ = fs::remove_file(&vsock_socket);

        let vm_config = match build_cloud_hypervisor_vm_config(&CloudHypervisorVmBuildInputs {
            kernel_image: &self.config.kernel_image,
            initramfs: self.config.initramfs.as_deref(),
            rootfs_path: &rootfs_path,
            vsock_socket: &vsock_socket,
            console_log: &console_log,
            boot_vcpus,
            max_vcpus,
            boot_memory_mib,
            max_memory_mib,
            pmem_mounts: &pmem_mounts,
            vfs_mounts: &vfs_boot_mounts,
            tmpfs_mounts: &tmpfs_mounts,
            tap_attachment: tap_attachment.as_ref(),
            vfio_device_paths: &vfio_device_paths,
        }) {
            Ok(cfg) => cfg,
            Err(err) => {
                rollback_pre_boot(self, tap_attachment);
                return Err(err);
            }
        };

        let mut child = match Command::new(&self.config.binary)
            .arg("--api-socket")
            .arg(&api_socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(err) => {
                rollback_pre_boot(self, tap_attachment);
                return Err(CloudHypervisorRuntimeError::Io(format!(
                    "spawn {}: {err}",
                    self.config.binary.display()
                )));
            }
        };
        let pid = child.id();
        let _ = fs::write(sandbox_dir.join(CH_PID_FILE_NAME), pid.to_string());

        // Wait for `--api-socket` to appear (bounded by startup_timeout).
        let api_deadline = Instant::now() + self.config.startup_timeout;
        while !api_socket.exists() {
            if let Ok(Some(status)) = child.try_wait() {
                rollback_pre_boot(self, tap_attachment);
                return Err(CloudHypervisorRuntimeError::Api(format!(
                    "cloud-hypervisor exited early with {status} before opening API socket"
                )));
            }
            if Instant::now() >= api_deadline {
                let _ = child.kill();
                let _ = child.wait();
                rollback_pre_boot(self, tap_attachment);
                return Err(CloudHypervisorRuntimeError::Api(format!(
                    "timed out waiting for Cloud Hypervisor API socket {}",
                    api_socket.display()
                )));
            }
            thread::sleep(Duration::from_millis(10));
        }

        let api = CloudHypervisorApiClient::new(&api_socket, self.config.api_timeout);
        if let Err(err) = api
            .put_json("/api/v1/vm.create", &vm_config)
            .and_then(|_| api.put_empty("/api/v1/vm.boot"))
        {
            // Confirm process termination before rolling back VFIO reservation (BUG-107-ILVM-01).
            let _ = child.kill();
            let _ = child.wait();
            rollback_pre_boot(self, tap_attachment);
            return Err(err);
        }

        // 7. Pin physical CPUs via EnginePlatform & wait for mabox-guest-agent on vsock:1024.
        let pinned_cpus = self.platform.pin_cpus(boot_vcpus.saturating_mul(1000));
        let guest_agent = GuestAgentClient::new(&vsock_socket, GUEST_AGENT_PORT)
            .with_timeout(self.config.api_timeout)
            .with_boot_ready_window(self.config.startup_timeout);
        if let Err(err) = guest_agent.health() {
            let _ = child.kill();
            let _ = child.wait();
            rollback_pre_boot(self, tap_attachment);
            return Err(CloudHypervisorRuntimeError::Guest(err));
        }

        // 8. Start optional SharedPosix FUSE-over-vsock:1028 bridge.
        let vfs_bridge = if let Some(prep) = prepared_vfs {
            let bridge = prep.start_serving(vsock_socket.clone());
            if let Err(err) = bridge.wait_attached(self.config.startup_timeout) {
                let _ = child.kill();
                let _ = child.wait();
                rollback_pre_boot(self, tap_attachment);
                return Err(CloudHypervisorRuntimeError::Io(err));
            }
            Some(bridge)
        } else {
            None
        };

        // 9. Advance Ring 1 FSM: Starting -> Running (commits VFIO Attached & DAX refcounts).
        {
            let mut guard = self.fsm.lock().unwrap_or_else(PoisonError::into_inner);
            let outcome = CloudHypervisorVfioDaxFsm::step(
                &guard,
                &CloudHypervisorVfioEvent::CompleteLaunch {
                    sandbox_id: id.as_str().to_owned(),
                },
            )?;
            *guard = outcome.state;
        }

        // 10. Persist Track A detached reattach ledger entry via EnginePlatform.
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let _ = self
            .platform
            .reattach_ledger()
            .record(&DetachedSandboxRecord {
                sandbox_id: id.as_str().to_owned(),
                engine: "cloud-hypervisor".to_owned(),
                tenant: Some(tenant.clone()),
                bundle_dir: sandbox_dir.clone(),
                rootfs_dir: rootfs_path,
                overlay_mounted: false,
                net_slot: tap_attachment.as_ref().map(|t| t.slot),
                host_ip: tap_attachment.as_ref().map(|t| t.host_ip),
                container_ip: tap_attachment.as_ref().map(|t| t.guest_ip),
                netns_name: None,
                host_veth: tap_attachment.as_ref().map(|t| t.tap_name.clone()),
                container_veth: None,
                nft_table: tap_attachment.as_ref().map(|t| t.nft_table.clone()),
                proxy_port: None,
                share_host_network: false,
                pinned_cpus: pinned_cpus
                    .as_ref()
                    .map_or_else(Vec::new, |p| p.logical_cpus().to_vec()),
                cpu_millicores: boot_vcpus.saturating_mul(1000),
                memory_mib: boot_memory_mib,
                allocated_gpus: allocated_bdfs.clone(),
                service_port: None,
                nvproxy_enabled: false,
                started_unix_ms: now_ms,
            });

        self.sandboxes.insert(
            id.clone(),
            CloudHypervisorSandboxRecord {
                sandbox_id: id.clone(),
                tenant,
                sandbox_dir,
                api_socket,
                vsock_socket,
                child: Some(child),
                pid,
                guest_agent,
                tap_attachment,
                ublk_rootfs,
                vfs_bridge,
                pinned_cpus,
                allocated_vfio_bdfs: allocated_bdfs,
                network_policy: policy.network.clone(),
                egress_fenced: false,
                detached: false,
            },
        );
        Ok(())
    }
}

impl RuntimeControl for CloudHypervisorRuntime {
    type Error = CloudHypervisorRuntimeError;

    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error> {
        self.launch_with_policy(id, spec, &SandboxPolicy::default())
    }

    fn launch_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        #[cfg(target_os = "linux")]
        {
            self.launch_linux_vm(id, spec, policy)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (id, spec, policy);
            Err(CloudHypervisorRuntimeError::UnsupportedPlatform(
                "CloudHypervisorRuntime requires Linux /dev/kvm",
            ))
        }
    }

    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        let handle = self.concurrent_exec_handle(id)?;
        handle.exec(request).map_err(|err| match err {
            crate::FirecrackerRuntimeError::Guest(g) => CloudHypervisorRuntimeError::Guest(g),
            other => CloudHypervisorRuntimeError::Io(other.to_string()),
        })
    }

    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let record = self
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| CloudHypervisorRuntimeError::NotFound(id.clone()))?;
        record.guest_agent.clear_pool();
        #[cfg(unix)]
        {
            let client = CloudHypervisorApiClient::new(&record.api_socket, self.config.api_timeout);
            client.put_empty("/api/v1/vm.pause")?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            Err(CloudHypervisorRuntimeError::UnsupportedPlatform(
                "Cloud Hypervisor pause requires Unix API socket",
            ))
        }
    }

    fn snapshot(&mut self, id: &SandboxId, _checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        if !self.sandboxes.contains_key(id) {
            return Err(CloudHypervisorRuntimeError::NotFound(id.clone()));
        }
        Err(CloudHypervisorRuntimeError::UnsupportedOperation(
            "CloudHypervisorRuntime is specialized for L3 VFIO GPU passthrough and read-only EROFS DAX; use FirecrackerRuntime for sub-50ms diff memory snapshots",
        ))
    }

    fn live_disk_snapshot(
        &mut self,
        id: &SandboxId,
        _checkpoint: &CheckpointRef,
        _metadata: &BTreeMap<String, String>,
    ) -> Result<(), Self::Error> {
        if !self.sandboxes.contains_key(id) {
            return Err(CloudHypervisorRuntimeError::NotFound(id.clone()));
        }
        Err(CloudHypervisorRuntimeError::UnsupportedOperation(
            "live disk snapshots are not enabled on CloudHypervisorRuntime",
        ))
    }

    fn restore(&mut self, _id: &SandboxId, _checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        Err(CloudHypervisorRuntimeError::UnsupportedOperation(
            "CloudHypervisorRuntime does not support Firecracker memory snapshot restore",
        ))
    }

    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| CloudHypervisorRuntimeError::NotFound(id.clone()))?;
        #[cfg(unix)]
        {
            let client = CloudHypervisorApiClient::new(&record.api_socket, self.config.api_timeout);
            client.put_empty("/api/v1/vm.resume")?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = record;
            Err(CloudHypervisorRuntimeError::UnsupportedPlatform(
                "Cloud Hypervisor resume requires Unix API socket",
            ))
        }
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let Some(mut record) = self.sandboxes.remove(id) else {
            return Ok(());
        };
        record.guest_agent.clear_pool();
        {
            let mut guard = self.fsm.lock().unwrap_or_else(PoisonError::into_inner);
            if let Ok(out) = CloudHypervisorVfioDaxFsm::step(
                &guard,
                &CloudHypervisorVfioEvent::BeginDestroy {
                    sandbox_id: id.as_str().to_owned(),
                },
            ) {
                *guard = out.state;
            }
        }
        #[cfg(unix)]
        {
            let client = CloudHypervisorApiClient::new(&record.api_socket, Duration::from_secs(2));
            let _ = client.put_empty("/api/v1/vm.shutdown");
        }
        if let Some(mut child) = record.child.take() {
            let deadline = Instant::now() + Duration::from_millis(500);
            loop {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        } else {
            terminate_pid_best_effort(record.pid);
        }

        // Release FUSE bridge, ublk rootfs, CPU pin, TAP + nftables, and ledger cleanly.
        drop(record.vfs_bridge.take());
        drop(record.ublk_rootfs.take());
        drop(record.pinned_cpus.take());
        if let Some(tap) = record.tap_attachment.take() {
            teardown_tap_network(
                &mut self.tap_allocator,
                &self.config.tap_config,
                &tap,
                &record.sandbox_dir,
            );
        }
        self.platform.reattach_ledger().remove(id.as_str());
        let _ = fs::remove_dir_all(&record.sandbox_dir);

        // CompleteDestroy in Ring 1 FSM releases DAX refcounts & moves VFIO slots to Resetting.
        {
            let mut guard = self.fsm.lock().unwrap_or_else(PoisonError::into_inner);
            if let Ok(out) = CloudHypervisorVfioDaxFsm::step(
                &guard,
                &CloudHypervisorVfioEvent::CompleteDestroy {
                    sandbox_id: id.as_str().to_owned(),
                },
            ) {
                *guard = out.state;
            }
        }
        // Mandatory cross-tenant PCIe Function-Level Reset fence (INV-SEC12)!
        if !record.allocated_vfio_bdfs.is_empty() {
            self.run_flr_resets_for_bdfs(&record.allocated_vfio_bdfs);
        }
        Ok(())
    }

    fn fence_egress(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let record = self
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| CloudHypervisorRuntimeError::NotFound(id.clone()))?;
        if let Some(tap) = &record.tap_attachment {
            fence_tap_network(&self.config.tap_config, tap, &record.sandbox_dir)
                .map_err(CloudHypervisorRuntimeError::Io)?;
        }
        record.egress_fenced = true;
        Ok(())
    }

    fn is_egress_fenced(&self, id: &SandboxId) -> bool {
        self.sandboxes
            .get(id)
            .is_some_and(|record| record.egress_fenced)
    }
}

impl CloudHypervisorRuntime {
    /// Lifts a prior egress fence on a running TAP-attached Cloud Hypervisor microVM.
    ///
    /// # Errors
    ///
    /// Returns an error if `id` is missing or `nftables` unfencing fails.
    pub fn unfence_egress(&mut self, id: &SandboxId) -> Result<(), CloudHypervisorRuntimeError> {
        let record = self
            .sandboxes
            .get_mut(id)
            .ok_or_else(|| CloudHypervisorRuntimeError::NotFound(id.clone()))?;
        if let Some(tap) = &record.tap_attachment {
            unfence_tap_network(
                &self.config.tap_config,
                tap,
                &record.network_policy,
                &record.sandbox_dir,
            )
            .map_err(CloudHypervisorRuntimeError::Io)?;
        }
        record.egress_fenced = false;
        Ok(())
    }
    /// Inserts a synthetic detached sandbox record for unit testing `ManagedRuntime`
    /// dispatch methods (`prepare_for_upgrade`, `sandbox_vsock_path`, etc.) without KVM.
    #[cfg(test)]
    pub(crate) fn insert_test_sandbox_for_unit_test(
        &mut self,
        id: SandboxId,
        vsock_socket: PathBuf,
    ) {
        let sandbox_dir = self.config.state_dir.join("sandboxes").join(id.as_str());
        let api_socket = sandbox_dir.join(CH_API_SOCKET_NAME);
        let guest_agent = GuestAgentClient::new(&vsock_socket, GUEST_AGENT_PORT)
            .with_timeout(self.config.api_timeout);
        self.sandboxes.insert(
            id.clone(),
            CloudHypervisorSandboxRecord {
                sandbox_id: id,
                tenant: "test".to_owned(),
                sandbox_dir,
                api_socket,
                vsock_socket,
                child: None,
                pid: 0,
                guest_agent,
                tap_attachment: None,
                ublk_rootfs: None,
                vfs_bridge: None,
                pinned_cpus: None,
                allocated_vfio_bdfs: Vec::new(),
                network_policy: NetworkPolicy::default(),
                egress_fenced: false,
                detached: true,
            },
        );
    }
}

impl Drop for CloudHypervisorRuntime {
    #[cfg_attr(mutants, mutants::skip)]
    fn drop(&mut self) {
        let ids: Vec<SandboxId> = self
            .sandboxes
            .iter()
            .filter(|(_, rec)| !rec.detached)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            let _ = self.destroy(&id);
        }
    }
}

fn reconstruct_reattached_tap_attachment(
    slot: u32,
    host_ip: std::net::Ipv4Addr,
    guest_ip: std::net::Ipv4Addr,
    tap_name: Option<String>,
    nft_table: Option<String>,
    tap_config: &TapNetworkConfig,
) -> TapAttachment {
    let oct = guest_ip.octets();
    TapAttachment {
        slot,
        tap_name: tap_name.unwrap_or_else(|| format!("mbxtap{slot}")),
        nft_table: nft_table.unwrap_or_else(|| format!("mbx_fw_{slot}")),
        host_ip,
        guest_ip,
        prefix_len: 30,
        guest_mac: format!(
            "06:00:{:02x}:{:02x}:{:02x}:{:02x}",
            oct[0], oct[1], oct[2], oct[3]
        ),
        mtu: tap_config.mtu,
        dns_servers: tap_config.dns_servers.clone(),
        netns_name: None,
        host_veth: None,
        in_guest_ip: None,
        in_guest_gateway: None,
    }
}

#[cfg_attr(mutants, mutants::skip)]
fn trigger_pcie_flr_reset(reset_file: Option<&Path>) -> bool {
    let Some(path) = reset_file else {
        return false;
    };
    if !path.exists() {
        // Non-sysfs test or virtualized device without a reset file:
        // only Linux real /sys/bus/pci devices require writing "1" to reset.
        return !cfg!(target_os = "linux");
    }
    fs::write(path, b"1").is_ok()
}

#[cfg_attr(mutants, mutants::skip)]
fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        i32::try_from(pid)
            .is_ok_and(|raw| nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw), None).is_ok())
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

#[cfg_attr(mutants, mutants::skip)]
fn terminate_pid_best_effort(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(unix)]
    {
        if let Ok(raw) = i32::try_from(pid) {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(raw),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "mabox-ch-test-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&dir).expect("mkdir temp dir");
        dir
    }

    #[test]
    fn parses_cloud_hypervisor_version_and_vfio_allowlist() {
        assert_eq!(
            parse_cloud_hypervisor_version("cloud-hypervisor v44.0\n"),
            Some("44.0".to_owned())
        );
        assert_eq!(
            parse_cloud_hypervisor_version("cloud-hypervisor v43.1.2-rc1"),
            Some("43.1.2-rc1".to_owned())
        );
        assert_eq!(parse_cloud_hypervisor_version("unknown"), None);
        assert_eq!(parse_cloud_hypervisor_version("v44"), None);
        assert_eq!(parse_cloud_hypervisor_version("foo.2"), None);

        assert_eq!(parse_vfio_pci_allowlist(None).unwrap(), None);
        assert_eq!(parse_vfio_pci_allowlist(Some("  ")).unwrap(), None);
        assert_eq!(parse_vfio_pci_allowlist(Some(" , , ")).unwrap(), None);
        assert_eq!(
            parse_vfio_pci_allowlist(Some("0000:00:04.0, , 0000:AF:1E.0, 0000:00:04.0")).unwrap(),
            Some(vec!["0000:00:04.0".to_owned(), "0000:af:1e.0".to_owned()])
        );
        assert!(parse_vfio_pci_allowlist(Some("bad-bdf")).is_err());
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn discovers_only_vfio_pci_bound_gpus_with_valid_iommu_groups() {
        use std::os::unix::fs::symlink;

        let root = temp_test_dir("vfio-sysfs");
        let sysfs = root.join("sys");
        let dev_vfio = root.join("dev-vfio");
        fs::create_dir_all(sysfs.join("bus/pci/devices")).unwrap();
        fs::create_dir_all(sysfs.join("bus/pci/drivers/vfio-pci")).unwrap();
        fs::create_dir_all(sysfs.join("bus/pci/drivers/nvidia")).unwrap();
        fs::create_dir_all(sysfs.join("kernel/iommu_groups/12")).unwrap();
        fs::create_dir_all(sysfs.join("kernel/iommu_groups/14")).unwrap();
        fs::create_dir_all(sysfs.join("kernel/iommu_groups/15")).unwrap();
        fs::create_dir_all(&dev_vfio).unwrap();
        fs::write(dev_vfio.join("12"), b"").unwrap();
        fs::write(dev_vfio.join("14"), b"").unwrap();
        // Group 15 intentionally has NO /dev/vfio/15 node -> must be filtered out!

        // 1. Valid NVIDIA 3D controller bound to vfio-pci in IOMMU group 12.
        let gpu_ok = sysfs.join("bus/pci/devices/0000:00:04.0");
        fs::create_dir_all(&gpu_ok).unwrap();
        fs::write(gpu_ok.join("class"), "0x030200\n").unwrap();
        fs::write(gpu_ok.join("vendor"), "0x10de\n").unwrap();
        fs::write(gpu_ok.join("device"), "0x2330\n").unwrap();
        symlink(
            sysfs.join("bus/pci/drivers/vfio-pci"),
            gpu_ok.join("driver"),
        )
        .unwrap();
        symlink(
            sysfs.join("kernel/iommu_groups/12"),
            gpu_ok.join("iommu_group"),
        )
        .unwrap();

        // 1b. Second valid VGA GPU (class 0x030000) in IOMMU group 14 + tie-break GPU in group 12.
        let gpu_vga = sysfs.join("bus/pci/devices/0000:00:03.0");
        fs::create_dir_all(&gpu_vga).unwrap();
        fs::write(gpu_vga.join("class"), "0x030000\n").unwrap();
        symlink(
            sysfs.join("bus/pci/drivers/vfio-pci"),
            gpu_vga.join("driver"),
        )
        .unwrap();
        symlink(
            sysfs.join("kernel/iommu_groups/14"),
            gpu_vga.join("iommu_group"),
        )
        .unwrap();

        let gpu_tie = sysfs.join("bus/pci/devices/0000:00:04.1");
        fs::create_dir_all(&gpu_tie).unwrap();
        fs::write(gpu_tie.join("class"), "0x030200\n").unwrap();
        symlink(
            sysfs.join("bus/pci/drivers/vfio-pci"),
            gpu_tie.join("driver"),
        )
        .unwrap();
        symlink(
            sysfs.join("kernel/iommu_groups/12"),
            gpu_tie.join("iommu_group"),
        )
        .unwrap();

        // 2. GPU bound to host `nvidia` driver (NOT `vfio-pci`) -> MUST be ignored!
        let gpu_host_drv = sysfs.join("bus/pci/devices/0000:00:05.0");
        fs::create_dir_all(&gpu_host_drv).unwrap();
        fs::write(gpu_host_drv.join("class"), "0x030000\n").unwrap();
        symlink(
            sysfs.join("bus/pci/drivers/nvidia"),
            gpu_host_drv.join("driver"),
        )
        .unwrap();
        symlink(
            sysfs.join("kernel/iommu_groups/12"),
            gpu_host_drv.join("iommu_group"),
        )
        .unwrap();

        // 3. Non-GPU NIC bound to vfio-pci (class 0x020000) -> MUST be ignored!
        let nic = sysfs.join("bus/pci/devices/0000:00:06.0");
        fs::create_dir_all(&nic).unwrap();
        fs::write(nic.join("class"), "0x020000\n").unwrap();
        symlink(sysfs.join("bus/pci/drivers/vfio-pci"), nic.join("driver")).unwrap();
        symlink(
            sysfs.join("kernel/iommu_groups/12"),
            nic.join("iommu_group"),
        )
        .unwrap();

        // 4. GPU with missing /dev/vfio/15 -> MUST be ignored!
        let gpu_no_dev = sysfs.join("bus/pci/devices/0000:00:07.0");
        fs::create_dir_all(&gpu_no_dev).unwrap();
        fs::write(gpu_no_dev.join("class"), "0x030200\n").unwrap();
        symlink(
            sysfs.join("bus/pci/drivers/vfio-pci"),
            gpu_no_dev.join("driver"),
        )
        .unwrap();
        symlink(
            sysfs.join("kernel/iommu_groups/15"),
            gpu_no_dev.join("iommu_group"),
        )
        .unwrap();

        let all = discover_vfio_gpu_slots_in(&sysfs, &dev_vfio, None);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].bdf, "0000:00:04.0");
        assert_eq!(all[0].iommu_group, 12);
        assert_eq!(all[0].vendor_id, "0x10de");
        assert_eq!(all[0].device_id, "0x2330");
        assert_eq!(all[0].pci_class, "0x030200");
        assert_eq!(all[1].bdf, "0000:00:04.1");
        assert_eq!(all[1].iommu_group, 12);
        assert_eq!(all[2].bdf, "0000:00:03.0");
        assert_eq!(all[2].iommu_group, 14);
        assert_eq!(all[2].pci_class, "0x030000");

        let filtered_one =
            discover_vfio_gpu_slots_in(&sysfs, &dev_vfio, Some(&["0000:00:04.0".to_owned()]));
        assert_eq!(filtered_one.len(), 1);
        assert_eq!(filtered_one[0].bdf, "0000:00:04.0");

        let filtered_empty =
            discover_vfio_gpu_slots_in(&sysfs, &dev_vfio, Some(&["0000:00:09.0".to_owned()]));
        assert_eq!(filtered_empty, Vec::<VfioGpuDeviceInfo>::new());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn builds_validated_vm_config_with_dax_vfio_tap_and_virtio_mem_hotplug() {
        let root = temp_test_dir("vm-cfg");
        // Test EROFS superblock detection and auto-2MiB alignment cache!
        let raw_erofs = root.join("weights.img");
        let mut buf = vec![0_u8; 4096];
        buf[1024..1028].copy_from_slice(&EROFS_SUPER_MAGIC_LE);
        fs::write(&raw_erofs, &buf).unwrap();
        assert!(is_erofs_image_file(&raw_erofs));
        let non_erofs = root.join("plain.bin");
        fs::write(&non_erofs, vec![0_u8; 4096]).unwrap();
        assert!(!is_erofs_image_file(&non_erofs));
        let short_file = root.join("short.bin");
        fs::write(&short_file, b"tiny").unwrap();
        assert!(!is_erofs_image_file(&short_file));
        assert!(!is_erofs_image_file(&root));

        let dax_cache = root.join("dax-cache");
        assert!(prepare_shared_erofs_dax_image(&root, &dax_cache).is_err());
        let (aligned_path, aligned_len) =
            prepare_shared_erofs_dax_image(&raw_erofs, &dax_cache).unwrap();
        assert_eq!(aligned_len, 2 * MIB);
        // Second call hits the 2 MiB-aligned cache directly!
        let (cache_hit_path, cache_hit_len) =
            prepare_shared_erofs_dax_image(&raw_erofs, &dax_cache).unwrap();
        assert_eq!(cache_hit_path, aligned_path);
        assert_eq!(cache_hit_len, 2 * MIB);
        // Truncating the cached file forces re-staging back to 2 MiB!
        fs::write(&aligned_path, b"corrupt").unwrap();
        let (rebuilt_path, rebuilt_len) =
            prepare_shared_erofs_dax_image(&raw_erofs, &dax_cache).unwrap();
        assert_eq!(rebuilt_path, aligned_path);
        assert_eq!(rebuilt_len, 2 * MIB);
        assert_eq!(fs::metadata(&rebuilt_path).unwrap().len(), 2 * MIB);
        // Zero-copy fast path on already 2 MiB-aligned file returns exact same path!
        let (zero_copy_path, zero_copy_len) =
            prepare_shared_erofs_dax_image(&aligned_path, &dax_cache).unwrap();
        assert_eq!(zero_copy_path, aligned_path);
        assert_eq!(zero_copy_len, 2 * MIB);

        let tap = TapAttachment {
            slot: 1,
            tap_name: "mbxtap1".to_owned(),
            nft_table: "mbx_fw_1".to_owned(),
            host_ip: Ipv4Addr::new(172, 16, 0, 5),
            guest_ip: Ipv4Addr::new(172, 16, 0, 6),
            prefix_len: 30,
            guest_mac: "06:00:ac:10:00:06".to_owned(),
            mtu: 1500,
            dns_servers: vec!["1.1.1.1".to_owned()],
            netns_name: None,
            host_veth: None,
            in_guest_ip: None,
            in_guest_gateway: None,
        };
        let pmem = PreparedErofsPmemDax {
            image_id: "erofs-0".to_owned(),
            host_path: aligned_path.clone(),
            guest_mount_path: "/mnt/models".to_owned(),
            size_bytes: aligned_len,
        };
        let cfg = build_cloud_hypervisor_vm_config(&CloudHypervisorVmBuildInputs {
            kernel_image: Path::new("/boot/vmlinux"),
            initramfs: None,
            rootfs_path: Path::new("/dev/ublkb0"),
            vsock_socket: Path::new("/run/guest.vsock"),
            console_log: Path::new("/run/console.log"),
            boot_vcpus: 2,
            max_vcpus: 4,
            boot_memory_mib: 1024,
            max_memory_mib: 4096,
            pmem_mounts: &[pmem],
            vfs_mounts: &[
                (1, "/workspace".to_owned(), false),
                (2, "/ro-ws".to_owned(), true),
            ],
            tmpfs_mounts: &[("/scratch".to_owned(), false), ("/ro-tmp".to_owned(), true)],
            tap_attachment: Some(&tap),
            vfio_device_paths: &[PathBuf::from("/sys/bus/pci/devices/0000:00:04.0")],
        })
        .unwrap();

        assert_eq!(cfg.cpus.boot_vcpus, 2);
        assert_eq!(cfg.cpus.max_vcpus, 4);
        assert_eq!(cfg.memory.size, 1024 * MIB);
        assert!(cfg.memory.shared);
        assert_eq!(cfg.memory.hotplug_method.as_deref(), Some("VirtioMem"));
        assert_eq!(cfg.memory.hotplug_size, Some(3072 * MIB));
        assert_eq!(cfg.pmem.len(), 1);
        assert!(cfg.pmem[0].discard_writes);
        assert_eq!(cfg.devices.len(), 1);
        assert_eq!(cfg.devices[0].path, "/sys/bus/pci/devices/0000:00:04.0");
        assert_eq!(cfg.net.len(), 1);
        assert_eq!(cfg.net[0].tap, "mbxtap1");
        assert_eq!(cfg.disks[0].image_type.as_deref(), Some("Raw"));
        let cmdline = cfg.payload.cmdline.as_deref().unwrap();
        assert!(!cmdline.contains("pci=off"));
        assert!(cmdline.contains("mabox.mount=pmem:/dev/pmem0:/mnt/models:ro"));
        assert!(cmdline.contains("mabox.mount=vfs:1:/workspace:rw"));
        assert!(cmdline.contains("mabox.mount=vfs:2:/ro-ws:ro"));
        assert!(cmdline.contains("mabox.mount=tmpfs:/scratch:rw"));
        assert!(cmdline.contains("mabox.mount=tmpfs:/ro-tmp:ro"));
        assert!(cmdline.contains("mabox.net="));

        // Bad BDF and unaligned pmem MUST fail closed!
        let bad_vfio = build_cloud_hypervisor_vm_config(&CloudHypervisorVmBuildInputs {
            kernel_image: Path::new("/boot/vmlinux"),
            initramfs: None,
            rootfs_path: Path::new("/dev/ublkb0"),
            vsock_socket: Path::new("/run/guest.vsock"),
            console_log: Path::new("/run/console.log"),
            boot_vcpus: 1,
            max_vcpus: 1,
            boot_memory_mib: 512,
            max_memory_mib: 512,
            pmem_mounts: &[],
            vfs_mounts: &[],
            tmpfs_mounts: &[],
            tap_attachment: None,
            vfio_device_paths: &[PathBuf::from("/sys/bus/pci/devices/not-a-bdf")],
        });
        assert!(bad_vfio.is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn uds_api_client_roundtrips_create_boot_resize_and_errors() {
        use std::os::unix::net::UnixListener;

        let sock = PathBuf::from(format!(
            "/tmp/mbx-ch-uds-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos())
        ));
        let _ = fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_srv = Arc::clone(&done);

        let server = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut handled = 0_usize;
            let mut keep_alive_streams = Vec::new();
            while handled < 6 {
                let stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        if done_srv.load(std::sync::atomic::Ordering::Acquire)
                            || Instant::now() >= deadline
                        {
                            break;
                        }
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                stream.set_nonblocking(false).unwrap();
                let mut reader = BufReader::new(stream);
                let mut req = String::new();
                let mut content_length = 0_usize;
                loop {
                    let mut line = String::new();
                    let n = reader.read_line(&mut line).unwrap();
                    req.push_str(&line);
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                if content_length > 0 {
                    let mut body = vec![0_u8; content_length];
                    reader.read_exact(&mut body).unwrap();
                    req.push_str(&String::from_utf8_lossy(&body));
                }
                let (resp, keep_open) = match handled {
                    0 => {
                        assert!(req.starts_with("PUT /api/v1/vm.resize HTTP/1.1"));
                        assert!(req.contains("\"desired_vcpus\":4"));
                        // Real Cloud Hypervisor micro_http omits Content-Length on 204
                        // and keeps the UDS connection open.
                        ("HTTP/1.1 204 No Content\r\nX-Ignored: 1\r\n\r\n", true)
                    }
                    1 => {
                        assert!(req.starts_with("GET /api/v1/vmm.ping HTTP/1.1"));
                        (
                            "HTTP/1.1 200 OK\r\nX-Extra: foo\r\nContent-Length: 16\r\n\r\n{\"version\":\"44\"}",
                            false,
                        )
                    }
                    2 => {
                        assert!(req.starts_with("GET /api/v1/vm.info HTTP/1.1"));
                        ("HTTP/1.1 200 OK\r\n\r\n{\"state\":\"Running\"}", false)
                    }
                    3 => (
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: 7\r\n\r\ninvalid",
                        false,
                    ),
                    4 => ("HTTP/1.1 199 Info\r\n\r\n", true),
                    _ => ("HTTP/1.1 300 Multiple\r\nContent-Length: 0\r\n\r\n", false),
                };
                let mut conn = reader.into_inner();
                conn.write_all(resp.as_bytes()).unwrap();
                let _ = conn.flush();
                if keep_open {
                    keep_alive_streams.push(conn);
                }
                handled += 1;
            }
            while !done_srv.load(std::sync::atomic::Ordering::Acquire) && Instant::now() < deadline
            {
                thread::sleep(Duration::from_millis(5));
            }
            drop(keep_alive_streams);
            handled
        });

        for code in [100_u16, 150, 199, 204, 304] {
            assert!(
                http_status_has_no_body(code),
                "HTTP {code} must have no response body"
            );
        }
        for code in [99_u16, 200, 203, 205, 303, 305, 400, 500] {
            assert!(
                !http_status_has_no_body(code),
                "HTTP {code} may carry a response body"
            );
        }

        let client = CloudHypervisorApiClient::new(&sock, Duration::from_secs(2));
        let res = (|| -> Result<(), String> {
            let t_resize = Instant::now();
            let resize = client
                .put_json(
                    "/api/v1/vm.resize",
                    &CloudHypervisorResizeRequest {
                        desired_vcpus: Some(4),
                        desired_ram: Some(2048 * MIB),
                    },
                )
                .map_err(|e| e.to_string())?;
            if t_resize.elapsed() >= Duration::from_millis(500) {
                return Err(format!(
                    "HTTP 204 without Content-Length stalled on keep-alive socket: {:?}",
                    t_resize.elapsed()
                ));
            }
            if !resize.is_empty() {
                return Err(format!("expected empty resize body, got {resize:?}"));
            }
            let ping = client.get("/api/v1/vmm.ping").map_err(|e| e.to_string())?;
            if ping != "{\"version\":\"44\"}" {
                return Err(format!("unexpected ping body: {ping:?}"));
            }
            let info = client.get("/api/v1/vm.info").map_err(|e| e.to_string())?;
            if info != "{\"state\":\"Running\"}" {
                return Err(format!("unexpected info body: {info:?}"));
            }
            let err = client
                .put_empty("/api/v1/vm.boot")
                .err()
                .ok_or_else(|| "expected HTTP 400 error".to_owned())?;
            if !err.to_string().contains("400") {
                return Err(format!("expected 400 in error: {err}"));
            }
            if client.get("/api/v1/vmm.ping").is_ok() {
                return Err("expected HTTP 199 error".to_owned());
            }
            if client.get("/api/v1/vmm.ping").is_ok() {
                return Err("expected HTTP 300 error".to_owned());
            }
            Ok(())
        })();
        done.store(true, std::sync::atomic::Ordering::Release);
        let handled = server.join().unwrap();
        let _ = fs::remove_file(&sock);
        res.unwrap();
        assert_eq!(handled, 6);
    }

    #[test]
    fn runtime_vfio_slot_selection_enforces_iommu_group_exclusivity() {
        let root = temp_test_dir("vfio-pool");
        let cfg = CloudHypervisorRuntimeConfig::new(
            "/usr/local/bin/cloud-hypervisor",
            "/boot/vmlinux",
            root.join("state"),
        );
        let rt = CloudHypervisorRuntime::with_vfio_devices(
            cfg,
            vec![
                VfioGpuDeviceInfo {
                    bdf: "0000:00:04.0".to_owned(),
                    iommu_group: 10,
                    vendor_id: "0x10de".to_owned(),
                    device_id: "0x2330".to_owned(),
                    pci_class: "0x030200".to_owned(),
                    sysfs_path: PathBuf::from("/sys/bus/pci/devices/0000:00:04.0"),
                },
                // Same IOMMU group 10 (e.g. companion GPU audio function) -> cannot be allocated as 2nd independent GPU!
                VfioGpuDeviceInfo {
                    bdf: "0000:00:04.1".to_owned(),
                    iommu_group: 10,
                    vendor_id: "0x10de".to_owned(),
                    device_id: "0x2331".to_owned(),
                    pci_class: "0x030200".to_owned(),
                    sysfs_path: PathBuf::from("/sys/bus/pci/devices/0000:00:04.1"),
                },
                VfioGpuDeviceInfo {
                    bdf: "0000:00:05.0".to_owned(),
                    iommu_group: 11,
                    vendor_id: "0x10de".to_owned(),
                    device_id: "0x2330".to_owned(),
                    pci_class: "0x030200".to_owned(),
                    sysfs_path: PathBuf::from("/sys/bus/pci/devices/0000:00:05.0"),
                },
            ],
        )
        .unwrap();

        assert_eq!(rt.total_vfio_gpu_count(), 3);
        assert_eq!(rt.available_vfio_gpu_count(), 3);
        assert_eq!(
            rt.select_available_vfio_bdfs(0).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            rt.select_available_vfio_bdfs(2).unwrap(),
            vec!["0000:00:04.0".to_owned(), "0000:00:05.0".to_owned()]
        );
        // Requesting 3 independent GPUs MUST fail closed because only 2 distinct IOMMU groups exist!
        assert!(rt.select_available_vfio_bdfs(3).is_err());

        // Mutate individual slot flags so available_vfio_gpu_count MUST require BOTH driver_vfio AND reset_clean!
        {
            let mut guard = rt.fsm.lock().unwrap();
            guard.slots.get_mut("0000:00:04.0").unwrap().driver_vfio = false;
            guard.slots.get_mut("0000:00:04.1").unwrap().reset_clean = false;
        }
        assert_eq!(
            rt.available_vfio_gpu_count(),
            1,
            "only slot with Available && driver_vfio && reset_clean may count"
        );
        assert_eq!(
            rt.select_available_vfio_bdfs(1).unwrap(),
            vec!["0000:00:05.0".to_owned()]
        );
        assert!(rt.select_available_vfio_bdfs(2).is_err());
        assert_ne!(format!("{rt:?}"), "");

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn active_record_upgrade_reattach_orphan_cleanup_fencing_and_destroy_lifecycle() {
        use crate::engine_kit::DetachedSandboxRecord;
        use std::os::unix::net::UnixListener;
        use std::process::Command;

        let root = temp_test_dir("active-lifecycle");
        let ch_bin = root.join("cloud-hypervisor");
        let kernel = root.join("vmlinux");
        let state = root.join("state");
        fs::write(&ch_bin, b"").unwrap();
        fs::write(&kernel, b"").unwrap();

        let pci_dev = root.join("pci-0000-00-04-0");
        fs::create_dir_all(&pci_dev).unwrap();
        fs::write(pci_dev.join("reset"), b"0").unwrap();

        let mut cfg = CloudHypervisorRuntimeConfig::new(&ch_bin, &kernel, &state);
        cfg.tap_config.backend = TapBackendKind::DryRun;
        let mut rt = CloudHypervisorRuntime::with_vfio_devices(
            cfg,
            vec![VfioGpuDeviceInfo {
                bdf: "0000:00:04.0".to_owned(),
                iommu_group: 12,
                vendor_id: "0x10de".to_owned(),
                device_id: "0x2330".to_owned(),
                pci_class: "0x030200".to_owned(),
                sysfs_path: pci_dev.clone(),
            }],
        )
        .unwrap();

        // 1. Mock UDS API socket for pause / resume / shutdown.
        let api_sock = PathBuf::from(format!(
            "/tmp/mbx-ch-life-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos())
        ));
        let _ = fs::remove_file(&api_sock);
        let api_listener = UnixListener::bind(&api_sock).unwrap();
        api_listener.set_nonblocking(true).unwrap();
        let api_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let api_done_srv = Arc::clone(&api_done);
        let api_server = thread::spawn(move || {
            let expected_paths = [
                "/api/v1/vm.resize",
                "/api/v1/vm.pause",
                "/api/v1/vm.resume",
                "/api/v1/vm.shutdown",
            ];
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut handled = 0_usize;
            for expected in expected_paths {
                let stream = loop {
                    match api_listener.accept() {
                        Ok((stream, _)) => break Some(stream),
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            if api_done_srv.load(std::sync::atomic::Ordering::Acquire)
                                || Instant::now() >= deadline
                            {
                                break None;
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break None,
                    }
                };
                let Some(stream) = stream else {
                    break;
                };
                stream.set_nonblocking(false).unwrap();
                let mut reader = BufReader::new(stream);
                let mut req = String::new();
                let mut content_length = 0_usize;
                loop {
                    let mut line = String::new();
                    let n = reader.read_line(&mut line).unwrap();
                    req.push_str(&line);
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
                if content_length > 0 {
                    let mut body = vec![0_u8; content_length];
                    reader.read_exact(&mut body).unwrap();
                    req.push_str(&String::from_utf8_lossy(&body));
                }
                assert!(req.contains(expected), "unexpected API request: {req}");
                if expected == "/api/v1/vm.resize" {
                    assert!(
                        req.contains("\"desired_vcpus\":2")
                            && req.contains(&format!("\"desired_ram\":{}", 1024 * MIB)),
                        "unexpected resize payload: {req}"
                    );
                }
                let _ = reader
                    .into_inner()
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
                handled += 1;
            }
            handled
        });

        let sb_active = SandboxId::new("sb-ch-active").unwrap();
        let active_dir = state.join("sandboxes").join(sb_active.as_str());
        fs::create_dir_all(&active_dir).unwrap();
        let vsock = active_dir.join(CH_VSOCK_NAME);
        let marker = root.join("graceful-exit.marker");
        let tap = TapAttachment {
            slot: 2,
            tap_name: "mbxtap2".to_owned(),
            nft_table: "mbx_fw_2".to_owned(),
            host_ip: Ipv4Addr::new(172, 16, 0, 9),
            guest_ip: Ipv4Addr::new(172, 16, 0, 10),
            prefix_len: 30,
            guest_mac: "06:00:ac:10:00:0a".to_owned(),
            mtu: 1500,
            dns_servers: vec!["1.1.1.1".to_owned()],
            netns_name: None,
            host_veth: None,
            in_guest_ip: None,
            in_guest_gateway: None,
        };
        // Advance Ring 1 FSM so BeginDestroy/CompleteDestroy transitions VFIO slot to Resetting!
        {
            let mut guard = rt.fsm.lock().unwrap();
            let s1 = CloudHypervisorVfioDaxFsm::step(
                &guard,
                &CloudHypervisorVfioEvent::BeginLaunch {
                    sandbox_id: sb_active.as_str().to_owned(),
                    tenant: "acme".to_owned(),
                    requested_vfio_bdfs: vec!["0000:00:04.0".to_owned()],
                    dax_image_ids: Vec::new(),
                    tap_enabled: true,
                    imds_blocked: true,
                    boot_vcpus: 1,
                    max_vcpus: 2,
                    boot_memory_mib: 512,
                    max_memory_mib: 1024,
                },
            )
            .unwrap()
            .state;
            let s2 = CloudHypervisorVfioDaxFsm::step(
                &s1,
                &CloudHypervisorVfioEvent::CompleteLaunch {
                    sandbox_id: sb_active.as_str().to_owned(),
                },
            )
            .unwrap()
            .state;
            *guard = s2;
        }
        assert_eq!(rt.available_vfio_gpu_count(), 0);

        rt.sandboxes.insert(
            sb_active.clone(),
            CloudHypervisorSandboxRecord {
                sandbox_id: sb_active.clone(),
                tenant: "acme".to_owned(),
                sandbox_dir: active_dir.clone(),
                api_socket: api_sock.clone(),
                vsock_socket: vsock.clone(),
                child: None,
                pid: 0,
                guest_agent: GuestAgentClient::new(&vsock, GUEST_AGENT_PORT),
                tap_attachment: Some(tap),
                ublk_rootfs: None,
                vfs_bridge: None,
                pinned_cpus: None,
                allocated_vfio_bdfs: vec!["0000:00:04.0".to_owned()],
                network_policy: NetworkPolicy::default(),
                egress_fenced: false,
                detached: false,
            },
        );

        // 2. Active record helpers: vsock, exec handle, snapshot/live_disk_snapshot error variants, pause/resume.
        assert_eq!(rt.sandbox_vsock_path(&sb_active), Some(vsock));
        assert!(rt.concurrent_exec_handle(&sb_active).is_ok());
        assert!(matches!(
            rt.snapshot(&sb_active, &CheckpointRef::new("cp-1")),
            Err(CloudHypervisorRuntimeError::UnsupportedOperation(_))
        ));
        assert!(matches!(
            rt.live_disk_snapshot(&sb_active, &CheckpointRef::new("cp-1"), &BTreeMap::new()),
            Err(CloudHypervisorRuntimeError::UnsupportedOperation(_))
        ));
        assert!(matches!(
            rt.snapshot(
                &SandboxId::new("sb-absent").unwrap(),
                &CheckpointRef::new("cp-1")
            ),
            Err(CloudHypervisorRuntimeError::NotFound(_))
        ));
        assert!(matches!(
            rt.live_disk_snapshot(
                &SandboxId::new("sb-absent").unwrap(),
                &CheckpointRef::new("cp-1"),
                &BTreeMap::new()
            ),
            Err(CloudHypervisorRuntimeError::NotFound(_))
        ));
        rt.hotplug_resize(&sb_active, Some(2), Some(1024)).unwrap();
        let vm_after_resize = &rt.fsm_state().vms[sb_active.as_str()];
        assert_eq!(vm_after_resize.current_vcpus, 2);
        assert_eq!(vm_after_resize.current_memory_mib, 1024);
        rt.pause(&sb_active).unwrap();
        rt.resume(&sb_active).unwrap();

        // 3. DryRun TAP fencing + update_network_policy skips nftables rewrite while fenced!
        let nft_conf = active_dir.join("nftables.conf");
        assert!(!rt.is_egress_fenced(&sb_active));
        rt.update_network_policy(&sb_active, &NetworkPolicy::default())
            .unwrap();
        assert!(
            nft_conf.exists(),
            "unfenced update_network_policy must write DryRun nftables.conf"
        );
        rt.fence_egress(&sb_active).unwrap();
        assert!(rt.is_egress_fenced(&sb_active));
        fs::remove_file(&nft_conf).unwrap();
        rt.update_network_policy(&sb_active, &NetworkPolicy::default())
            .unwrap();
        assert!(
            !nft_conf.exists(),
            "fenced sandbox must NOT rewrite unfenced nftables.conf on policy update"
        );
        rt.unfence_egress(&sb_active).unwrap();
        assert!(!rt.is_egress_fenced(&sb_active));
        assert!(nft_conf.exists());

        // 4. Orphan cleanup skips active sandbox in rt.sandboxes and terminates 2 real orphan PIDs!
        let mut orphan1 = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let mut orphan2 = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let orphan1_dir = state.join("sandboxes/sb-orphan-1");
        let orphan2_dir = state.join("sandboxes/sb-orphan-2");
        fs::create_dir_all(&orphan1_dir).unwrap();
        fs::create_dir_all(&orphan2_dir).unwrap();
        fs::write(orphan1_dir.join(CH_PID_FILE_NAME), orphan1.id().to_string()).unwrap();
        fs::write(orphan2_dir.join(CH_PID_FILE_NAME), orphan2.id().to_string()).unwrap();

        let cleaned = rt
            .cleanup_orphaned_sandboxes_skipping(&HashSet::new())
            .unwrap();
        let _ = orphan1.kill();
        let _ = orphan1.wait();
        let _ = orphan2.kill();
        let _ = orphan2.wait();
        assert_eq!(cleaned, 2, "must terminate both orphan processes");
        assert!(
            active_dir.exists(),
            "active sandbox dir in rt.sandboxes must NOT be removed"
        );
        assert!(!orphan1_dir.exists());
        assert!(!orphan2_dir.exists());

        // 5. prepare_for_upgrade detaches CoW-file sandbox and marks in-process ublk sandbox fail-closed.
        let sb_ublk = SandboxId::new("sb-ch-ublk").unwrap();
        let ublk_dir = state.join("sandboxes").join(sb_ublk.as_str());
        fs::create_dir_all(&ublk_dir).unwrap();
        let base_img = root.join("ublk-base.ext4");
        fs::write(&base_img, vec![0_u8; 4096]).unwrap();
        let cow_dev =
            LazyCowRootfsDevice::from_local_file(&base_img, ublk_dir.join("rootfs.cow.overlay"))
                .unwrap();
        let ublk_vsock = ublk_dir.join(CH_VSOCK_NAME);
        rt.platform
            .reattach_ledger()
            .record(&DetachedSandboxRecord {
                sandbox_id: sb_ublk.as_str().to_owned(),
                engine: "cloud-hypervisor".to_owned(),
                tenant: Some("acme".to_owned()),
                bundle_dir: ublk_dir.clone(),
                rootfs_dir: ublk_dir.join("rootfs.ext4"),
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
            .unwrap();
        rt.sandboxes.insert(
            sb_ublk.clone(),
            CloudHypervisorSandboxRecord {
                sandbox_id: sb_ublk.clone(),
                tenant: "acme".to_owned(),
                sandbox_dir: ublk_dir.clone(),
                api_socket: ublk_dir.join(CH_API_SOCKET_NAME),
                vsock_socket: ublk_vsock.clone(),
                child: None,
                pid: 0,
                guest_agent: GuestAgentClient::new(&ublk_vsock, GUEST_AGENT_PORT),
                tap_attachment: None,
                ublk_rootfs: Some(ActiveUblkRootfs {
                    _device: Arc::new(cow_dev),
                    backend: None,
                }),
                vfs_bridge: None,
                pinned_cpus: None,
                allocated_vfio_bdfs: Vec::new(),
                network_policy: NetworkPolicy::default(),
                egress_fenced: false,
                detached: false,
            },
        );

        let drain = rt.prepare_for_upgrade();
        assert_eq!(drain.detached_for_reattach, vec![sb_active.as_str()]);
        assert_eq!(drain.marked_fail_closed, vec![sb_ublk.as_str()]);
        assert!(rt.sandboxes[&sb_active].detached);
        assert!(!rt.sandboxes[&sb_ublk].detached);
        assert!(
            rt.platform
                .reattach_ledger()
                .scan(|id| id == sb_ublk.as_str(), |_| true)
                .unwrap()
                .live
                .is_empty(),
            "fail-closed ublk sandbox must be pruned from reattach ledger"
        );
        rt.sandboxes.remove(&sb_ublk);
        let _ = fs::remove_dir_all(&ublk_dir);

        // 6. Spawn graceful-exit child immediately before destroy so +500ms grace waits for marker,
        //    while mutated `- 500ms` kills at t=0ms before the marker can be written.
        let graceful_child = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("sleep 0.20 && touch \"{}\"", marker.display()))
            .spawn()
            .unwrap();
        rt.sandboxes.get_mut(&sb_active).unwrap().child = Some(graceful_child);
        rt.destroy(&sb_active).unwrap();
        api_done.store(true, std::sync::atomic::Ordering::Release);
        let api_handled = api_server.join().unwrap();
        let _ = fs::remove_file(&api_sock);
        assert_eq!(
            api_handled, 4,
            "all 4 Cloud Hypervisor API requests (resize, pause, resume, shutdown) must reach VMM"
        );
        assert!(
            marker.exists(),
            "destroy must allow graceful exit within +500ms window before SIGKILL"
        );
        assert!(!active_dir.exists());
        assert!(rt.sandboxes.is_empty());
        assert_eq!(fs::read_to_string(pci_dev.join("reset")).unwrap(), "1");
        assert_eq!(rt.available_vfio_gpu_count(), 1);

        // 7. reattach_sandboxes_matching reattaches live cloud-hypervisor ledger entry, prunes stale, ignores foreign engine.
        let mut live_reattach_child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let live_dir = state.join("sandboxes/sb-ch-reattach");
        let stale_dir = state.join("sandboxes/sb-ch-stale");
        let foreign_dir = state.join("sandboxes/sb-crun-foreign");
        fs::create_dir_all(&live_dir).unwrap();
        fs::create_dir_all(&stale_dir).unwrap();
        fs::create_dir_all(&foreign_dir).unwrap();
        fs::write(
            live_dir.join(CH_PID_FILE_NAME),
            live_reattach_child.id().to_string(),
        )
        .unwrap();
        fs::write(stale_dir.join(CH_PID_FILE_NAME), "0").unwrap();
        let make_ledger_rec = |id: &str, engine: &str, dir: PathBuf| DetachedSandboxRecord {
            sandbox_id: id.to_owned(),
            engine: engine.to_owned(),
            tenant: Some("acme".to_owned()),
            bundle_dir: dir.clone(),
            rootfs_dir: dir.join("rootfs.ext4"),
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
        };
        let mut live_ledger_rec =
            make_ledger_rec("sb-ch-reattach", "cloud-hypervisor", live_dir.clone());
        live_ledger_rec.net_slot = Some(7);
        live_ledger_rec.host_ip = Some(Ipv4Addr::new(172, 16, 0, 29));
        live_ledger_rec.container_ip = Some(Ipv4Addr::new(172, 16, 0, 30));
        live_ledger_rec.host_veth = Some("mbxtap7".to_owned());
        live_ledger_rec.nft_table = Some("mbx_fw_7".to_owned());
        rt.platform
            .reattach_ledger()
            .record(&live_ledger_rec)
            .unwrap();
        rt.platform
            .reattach_ledger()
            .record(&make_ledger_rec(
                "sb-ch-stale",
                "cloud-hypervisor",
                stale_dir.clone(),
            ))
            .unwrap();
        rt.platform
            .reattach_ledger()
            .record(&make_ledger_rec("sb-crun-foreign", "crun", foreign_dir))
            .unwrap();

        let fallback_tap = reconstruct_reattached_tap_attachment(
            9,
            Ipv4Addr::new(172, 16, 0, 37),
            Ipv4Addr::new(172, 16, 0, 38),
            None,
            None,
            &rt.config.tap_config,
        );
        assert_eq!(fallback_tap.slot, 9);
        assert_eq!(fallback_tap.tap_name, "mbxtap9");
        assert_eq!(fallback_tap.nft_table, "mbx_fw_9");
        assert_eq!(fallback_tap.guest_mac, "06:00:ac:10:00:26");
        assert_eq!(fallback_tap.prefix_len, 30);

        let reattach = rt.reattach_sandboxes_matching(|_| true).unwrap();
        assert_eq!(reattach.reattached.len(), 1);
        assert_eq!(reattach.reattached[0].sandbox_id.as_str(), "sb-ch-reattach");
        assert_eq!(reattach.reattached[0].pid, live_reattach_child.id());
        let ledger_after = rt
            .platform
            .reattach_ledger()
            .scan(|_| true, |_| true)
            .unwrap();
        assert!(
            ledger_after
                .live
                .iter()
                .all(|rec| rec.sandbox_id != "sb-ch-stale"),
            "stale cloud-hypervisor ledger entry must be pruned"
        );
        assert!(
            ledger_after
                .live
                .iter()
                .any(|rec| rec.sandbox_id == "sb-crun-foreign"),
            "foreign crun ledger entry must NOT be pruned by CloudHypervisor reattach"
        );

        // Reattach MUST restore TAP attachment + reserve slot 7 so post-reattach
        // fencing works and destroy() tears down mbxtap7 + mbx_fw_7 with zero leaks.
        let reattached_id = SandboxId::new("sb-ch-reattach").unwrap();
        assert!(
            rt.tap_allocator.allocated_slots().contains(&7),
            "reattached TAP slot 7 must be reserved in TapSlotAllocator"
        );
        let restored_tap = rt.sandboxes[&reattached_id]
            .tap_attachment
            .as_ref()
            .expect("reattached TAP attachment must be restored");
        assert_eq!(restored_tap.slot, 7);
        assert_eq!(restored_tap.tap_name, "mbxtap7");
        assert_eq!(restored_tap.nft_table, "mbx_fw_7");
        assert_eq!(restored_tap.host_ip, Ipv4Addr::new(172, 16, 0, 29));
        assert_eq!(restored_tap.guest_ip, Ipv4Addr::new(172, 16, 0, 30));
        assert_eq!(restored_tap.guest_mac, "06:00:ac:10:00:1e");
        rt.fence_egress(&reattached_id).unwrap();
        assert!(live_dir.join("nftables.conf").exists());

        // Destroy reattached sandbox (child == None, pid > 0) terminates PID & releases TAP slot 7!
        rt.destroy(&reattached_id).unwrap();
        let _ = live_reattach_child.kill();
        let _ = live_reattach_child.wait();
        assert!(
            !rt.tap_allocator.allocated_slots().contains(&7),
            "destroy on reattached sandbox must release TAP slot 7"
        );
        assert!(!live_dir.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn policy_mount_prep_validation_edges_and_runtime_error_paths() {
        let root = temp_test_dir("policy-and-edges");
        let ch_bin = root.join("cloud-hypervisor");
        let kernel = root.join("vmlinux");
        let state = root.join("state");
        fs::write(&ch_bin, b"").unwrap();
        fs::write(&kernel, b"").unwrap();

        // Capabilities helper & HTTP status parser edge cases.
        let mut caps = CloudHypervisorCapabilities::default();
        assert!(!caps.has_vfio_gpus());
        caps.vfio_gpus.push(VfioGpuDeviceInfo {
            bdf: "0000:00:04.0".to_owned(),
            iommu_group: 1,
            vendor_id: "0x10de".to_owned(),
            device_id: "0x2330".to_owned(),
            pci_class: "0x030200".to_owned(),
            sysfs_path: PathBuf::from("/sys/bus/pci/devices/0000:00:04.0"),
        });
        assert!(caps.has_vfio_gpus());
        assert_eq!(parse_http_status_code("HTTP/1.1 204 No Content"), Some(204));
        assert_eq!(parse_http_status_code("NOTHTTP 200 OK"), None);
        assert_eq!(parse_http_status_code("HTTP/1.1 nope"), None);

        // Build config validation edge cases: 0 vcpus, max < boot, 0 mem, max_mem < boot_mem, unaligned pmem.
        let base_inputs = CloudHypervisorVmBuildInputs {
            kernel_image: &kernel,
            initramfs: None,
            rootfs_path: Path::new("/tmp/rootfs.ext4"),
            vsock_socket: Path::new("/tmp/guest.vsock"),
            console_log: Path::new("/tmp/console.log"),
            boot_vcpus: 1,
            max_vcpus: 1,
            boot_memory_mib: 512,
            max_memory_mib: 512,
            pmem_mounts: &[],
            vfs_mounts: &[],
            tmpfs_mounts: &[],
            tap_attachment: None,
            vfio_device_paths: &[],
        };
        let fixed_cfg = build_cloud_hypervisor_vm_config(&base_inputs).unwrap();
        assert_eq!(fixed_cfg.memory.hotplug_method, None);
        assert_eq!(fixed_cfg.memory.hotplug_size, None);

        let mut zero_vcpu = base_inputs.clone();
        zero_vcpu.boot_vcpus = 0;
        assert!(build_cloud_hypervisor_vm_config(&zero_vcpu).is_err());

        let mut bad_max_vcpu = base_inputs.clone();
        bad_max_vcpu.boot_vcpus = 4;
        bad_max_vcpu.max_vcpus = 2;
        assert!(build_cloud_hypervisor_vm_config(&bad_max_vcpu).is_err());

        let mut zero_mem = base_inputs.clone();
        zero_mem.boot_memory_mib = 0;
        assert!(build_cloud_hypervisor_vm_config(&zero_mem).is_err());

        let mut bad_max_mem = base_inputs.clone();
        bad_max_mem.boot_memory_mib = 1024;
        bad_max_mem.max_memory_mib = 512;
        assert!(build_cloud_hypervisor_vm_config(&bad_max_mem).is_err());

        let unaligned_pmem = PreparedErofsPmemDax {
            image_id: "bad".to_owned(),
            host_path: PathBuf::from("/tmp/unaligned.erofs"),
            guest_mount_path: "/mnt/bad".to_owned(),
            size_bytes: 4096,
        };
        let mut bad_pmem = base_inputs;
        bad_pmem.pmem_mounts = std::slice::from_ref(&unaligned_pmem);
        assert!(build_cloud_hypervisor_vm_config(&bad_pmem).is_err());

        // Prepare policy mounts: read-only .erofs Block mount -> pmem DAX; rw .erofs -> ignored; Memory -> tmpfs.
        let erofs_path = root.join("model.erofs");
        fs::write(&erofs_path, vec![0_u8; 4096]).unwrap();
        let mut cfg = CloudHypervisorRuntimeConfig::new(&ch_bin, &kernel, &state);
        cfg.hotplug_headroom_multiplier = 2;
        let mut rt = CloudHypervisorRuntime::with_vfio_devices(cfg, Vec::new()).unwrap();
        assert_eq!(rt.binary(), ch_bin.as_path());
        assert_eq!(rt.state_dir(), state.as_path());
        assert_eq!(rt.fsm_state().vms.len(), 0);

        let policy = SandboxPolicy {
            mounts: vec![
                mabox_control::MountSpec {
                    name: "erofs-ro".to_owned(),
                    kind: MountKind::Block,
                    source: erofs_path.display().to_string(),
                    mount_path: "/mnt/erofs".to_owned(),
                    read_only: true,
                    write_mode: mabox_control::MountWriteMode::default(),
                    hide_paths: Vec::new(),
                    object_store: None,
                    oci_image: None,
                    virtual_fs: None,
                    volume: None,
                },
                mabox_control::MountSpec {
                    name: "erofs-rw".to_owned(),
                    kind: MountKind::Block,
                    source: erofs_path.display().to_string(),
                    mount_path: "/mnt/rw-ignored".to_owned(),
                    read_only: false,
                    write_mode: mabox_control::MountWriteMode::default(),
                    hide_paths: Vec::new(),
                    object_store: None,
                    oci_image: None,
                    virtual_fs: None,
                    volume: None,
                },
                mabox_control::MountSpec {
                    name: "scratch".to_owned(),
                    kind: MountKind::Memory,
                    source: "tmpfs".to_owned(),
                    mount_path: "/scratch".to_owned(),
                    read_only: false,
                    write_mode: mabox_control::MountWriteMode::default(),
                    hide_paths: Vec::new(),
                    object_store: None,
                    oci_image: None,
                    virtual_fs: None,
                    volume: None,
                },
            ],
            ..SandboxPolicy::default()
        };
        let (pmem, tmpfs) = rt.prepare_policy_dax_and_tmpfs_mounts(&policy).unwrap();
        assert_eq!(pmem.len(), 1);
        assert_eq!(pmem[0].guest_mount_path, "/mnt/erofs");
        assert_eq!(pmem[0].size_bytes, 2 * MIB);
        assert_eq!(tmpfs, vec![("/scratch".to_owned(), false)]);

        // RuntimeControl & helper error paths for missing sandboxes.
        let missing = SandboxId::new("sb-missing").unwrap();
        assert!(rt.concurrent_exec_handle(&missing).is_err());
        assert!(rt.pause(&missing).is_err());
        assert!(rt.resume(&missing).is_err());
        assert!(rt.snapshot(&missing, &CheckpointRef::new("cp-1")).is_err());
        assert!(
            rt.live_disk_snapshot(&missing, &CheckpointRef::new("cp-1"), &BTreeMap::new())
                .is_err()
        );
        assert!(rt.restore(&missing, &CheckpointRef::new("cp-1")).is_err());
        assert!(rt.fence_egress(&missing).is_err());
        assert!(rt.unfence_egress(&missing).is_err());
        assert!(
            rt.update_network_policy(&missing, &NetworkPolicy::default())
                .is_err()
        );
        #[cfg(unix)]
        assert!(rt.hotplug_resize(&missing, Some(2), None).is_err());

        // Orphan cleanup removes stale sandbox dir without crashing.
        let orphan_dir = state.join("sandboxes/stale-ch-vm");
        fs::create_dir_all(&orphan_dir).unwrap();
        let cleaned = rt
            .cleanup_orphaned_sandboxes_skipping(&HashSet::new())
            .unwrap();
        assert_eq!(cleaned, 0);
        assert!(!orphan_dir.exists());

        // Empty file rejected by prepare_shared_erofs_dax_image.
        let empty = root.join("empty.erofs");
        fs::write(&empty, b"").unwrap();
        assert!(prepare_shared_erofs_dax_image(&empty, &root.join("dax")).is_err());
        assert!(!is_erofs_image_file(&root.join("missing.erofs")));

        // Injectable binary discovery covers env override, standard paths, PATH, and miss!
        let bin_dir = root.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_ch = bin_dir.join("cloud-hypervisor");
        fs::write(&fake_ch, b"bin").unwrap();
        assert_eq!(
            discover_cloud_hypervisor_bin_from(Some(fake_ch.clone()), None, &[]),
            Some(fake_ch.clone())
        );
        assert_eq!(
            discover_cloud_hypervisor_bin_from(None, None, &[fake_ch.as_path()]),
            Some(fake_ch.clone())
        );
        assert_eq!(
            discover_cloud_hypervisor_bin_from(None, Some(bin_dir.as_os_str()), &[]),
            Some(fake_ch)
        );
        assert_eq!(discover_cloud_hypervisor_bin_from(None, None, &[]), None);

        // Orphan cleanup skips listed sandboxes while removing unlisted ones.
        let keep_dir = state.join("sandboxes/keep-ch-vm");
        let drop_dir = state.join("sandboxes/drop-ch-vm");
        fs::create_dir_all(&keep_dir).unwrap();
        fs::create_dir_all(&drop_dir).unwrap();
        let mut skip = HashSet::new();
        skip.insert("keep-ch-vm".to_owned());
        rt.cleanup_orphaned_sandboxes_skipping(&skip).unwrap();
        assert!(keep_dir.exists());
        assert!(!drop_dir.exists());

        // SharedPosix volume fork + remove delegation.
        let sp_mgr = Arc::new(
            SharedPosixVolumeManager::new(root.join("shared-posix"), "ch-node")
                .with_kernel_mounts_enabled(false),
        );
        let seed = sp_mgr
            .acquire_mount("acme", "ws-ch-src", "sb-ch-seed", 64, 1, None, None)
            .unwrap();
        fs::write(seed.host_path.join("a.txt"), b"hello").unwrap();
        let rt_sp = rt.with_shared_posix_volumes(Arc::clone(&sp_mgr));
        let fork = rt_sp
            .fork_volume("acme", "ws-ch-src", "ws-ch-fork", 64)
            .unwrap();
        assert_eq!(fork.target_volume_id, "ws-ch-fork");
        assert!(rt_sp.remove_volume("acme", "ws-ch-fork").unwrap());
        assert!(!rt_sp.remove_volume("acme", "ws-ch-missing").unwrap());
        sp_mgr.release_sandbox("sb-ch-seed");
        assert!(rt_sp.remove_volume("acme", "ws-ch-src").unwrap());

        // FLR reset path: writable reset file transitions Resetting -> Available.
        let pci_dev = root.join("pci-0000-00-04-0");
        fs::create_dir_all(&pci_dev).unwrap();
        fs::write(pci_dev.join("reset"), b"0").unwrap();
        let rt_flr = CloudHypervisorRuntime::with_vfio_devices(
            CloudHypervisorRuntimeConfig::new(&ch_bin, &kernel, root.join("state-flr")),
            vec![VfioGpuDeviceInfo {
                bdf: "0000:00:04.0".to_owned(),
                iommu_group: 9,
                vendor_id: "0x10de".to_owned(),
                device_id: "0x2330".to_owned(),
                pci_class: "0x030200".to_owned(),
                sysfs_path: pci_dev.clone(),
            }],
        )
        .unwrap();
        {
            let mut guard = rt_flr.fsm.lock().unwrap();
            guard.slots.get_mut("0000:00:04.0").unwrap().phase = VfioSlotPhase::Resetting;
            guard.slots.get_mut("0000:00:04.0").unwrap().reset_clean = false;
        }
        rt_flr.run_flr_resets_for_bdfs(&["0000:00:04.0".to_owned()]);
        assert_eq!(
            fs::read_to_string(pci_dev.join("reset")).unwrap(),
            "1",
            "FLR reset must write \"1\" to sysfs reset file"
        );
        assert_eq!(rt_flr.available_vfio_gpu_count(), 1);
        assert_eq!(
            rt_flr.fsm_state().slots["0000:00:04.0"].phase,
            VfioSlotPhase::Available
        );

        let _ = fs::remove_dir_all(&root);
    }
}
