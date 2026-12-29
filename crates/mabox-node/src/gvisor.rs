//! Production gVisor (`runsc`) user-space kernel runtime (`IsolationClass::UserKernel`, ADR-014 & ADR-016).
//!
//! Enables strong multi-tenant isolation on regular Linux cloud VMs without
//! `/dev/kvm` and unlocks cloud CPU & NVIDIA GPU Serverless + CI/Sandbox
//! workloads via arbitrary OCI ingestion and gVisor `--nvproxy`:
//!
//! - **Arbitrary OCI image ingestion & caching**: pulls and unpacks remote OCI
//!   images (`python:3.12-slim`, `nvcr.io/nvidia/pytorch:...`, `ghcr.io/...`),
//!   local `oci-layout://` directories, and `cas://` tar templates via
//!   `mabox-oci` into a shared content-addressed cache, preserving OCI
//!   `ENTRYPOINT`, `CMD`, `ENV`, `WORKDIR`, and `USER` (while keeping legacy
//!   prebuilt OCI bundles with `config.json` intact).
//! - **Fast `overlayfs` writable layers (with `CoW` fallback)**: mounts an
//!   immutable cached OCI `lowerdir` beneath a per-sandbox `upperdir`/`workdir`
//!   so general OCI services and CI builds can write `/var`, `/etc`, and
//!   `$HOME/.cache` with minimal startup overhead.
//! - **Both CI/Sandbox and HTTP/GPU Serverless Services**:
//!   - Serverless Services (`mabox.service_id` / `run_oci_entrypoint`) execute
//!     the image's real `ENTRYPOINT`/`CMD` (or `mabox.service_cmd_json`) and
//!     expose [`SandboxIngressTarget::DirectTcp`] to `mabox-edge-proxy`.
//!   - Sandbox/CI workloads support `scratch`/`distroless`-safe PID 1 keepalive
//!     via an optional static pause helper (`/.mabox/pause`) and `policy.mounts`
//!     (`Memory` / `Shadow` / `ObjectStore` / local-dev `HostPath`).
//! - **Zero-trust networking & mandatory IMDS blocking**: `GVisorNetworkMode::Sandbox`
//!   allocates an isolated `/30` `veth` + Linux `netns` (`10.201.0.0/16`) that
//!   gVisor's user-space `netstack` consumes, paired with atomic host `nftables`
//!   rules unconditionally blocking cloud IMDS (`169.254.169.254` /
//!   `169.254.0.0/16`) and built-in `mabox-proxy` zero-trust secret injection.
//! - **NVIDIA GPU (`--nvproxy`)**: tracks exclusive physical GPU slot leases
//!   per node, injects `NVIDIA_VISIBLE_DEVICES`, and passes `--nvproxy` to
//!   `runsc` while failing closed when GPU slots are exhausted.
//! - **Lock-free concurrent data plane & Checkpoint/Restore**: [`GVisorExecHandle`]
//!   executes concurrent `runsc exec` streams plus symlink-safe, root-confined
//!   host-side `fs/*` and streaming `tar` archive RPCs, and supports
//!   `runsc checkpoint` / `runsc restore`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::{
    MountKind, MountWriteMode, NetworkAction, NetworkDirection, NetworkPolicy, ProfileCatalog,
    SandboxPolicy, TemplateOciMetadata, TemplateSpec, validate_network_rule,
};
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::node::{
    GpuCheckpointEffect, GpuCheckpointEvent, GpuCheckpointFsm, GpuCheckpointPhase,
    GpuCheckpointState, GpuNodeCompatCandidate, NvidiaDriverVersion,
    evaluate_gpu_checkpoint_compat, normalize_gpu_arch,
};
use mabox_core::{
    RuntimeCapability, SandboxId, SandboxSpec, SandboxState, effective_cpu_millicores,
};
use mabox_oci::{
    ErofsPackOptions, Ext4PackOptions, OciBuildRequest, OciPlatform, OciSource, RegistryAuth,
    build_rootfs_from_oci, is_erofs_image_file, pack_erofs_rootfs,
};
use mabox_proxy::ingress_tunnel::SandboxIngressTarget;
use mabox_proxy::{
    AuditCallback, EgressProxyServer, ProxyAuditEvent, ProxyDecision, ProxyError, ProxyServerHandle,
};
use mabox_storage::{
    BlobRef, Digest, LayerStore, RuntimeCompatFingerprint, StorageError, parse_cas_ref,
};
use mabox_vfs::{PreparedHostVfsBind, PreparedLisafsMount, SandboxVfsManager, VfsError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::crun::{
    discover_pause_bin, load_oci_metadata_from_rootfs, resolve_oci_user_uid_gid,
    sanitize_id_fragment,
};
use crate::engine_kit::{
    ChunkedTarWriter, CudaCheckpointError, CudaCheckpointRunner, DetachedSandboxRecord,
    EngineHostPresetConfig, EnginePlatform, EnginePlatformConfig, ErofsBackingSource,
    PinnedEngineCpus, VethPoolBackend, VethPoolConfig, VethSlotAttachment, VethSlotPoolStats,
    attach_lazy_oci_vfs_lowerdir, clone_tree_cow, copy_tree_cow_with_hides, extract_erofs_to_dir,
    materialize_overlay_or_cow, read_cgroup_v2_frozen, resolve_complete_cas_erofs_backing,
    set_cgroup_v2_frozen, trigger_cgroup_v2_memory_reclaim, unmount_overlay_if_mounted,
};
use crate::template_builder::{self, TemplateBuildOutcome};

use super::{
    ActiveExecProcess, CheckpointRef, ExecRequest, ExecSignal, GuestArchiveStats, GuestDirEntry,
    GuestExecResult, GuestExecSignalResult, GuestFileData, GuestOutputStream, GuestPathStat,
    HostPreset, ReattachReport, ReattachedSandboxInfo, RuntimeBackendKind, RuntimeControl,
    SandboxTelemetrySnapshot, UpgradeDrainReport,
};

const DEFAULT_PIDS_LIMIT: i64 = 512;
const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const CFS_PERIOD_US: u64 = 100_000;
const MAX_GVISOR_NET_SLOTS: u32 = 16_382;
const GVISOR_PROXY_CA_REL: &str = "etc/mabox/proxy-ca.pem";
const GVISOR_PROXY_CA_PATH: &str = "/etc/mabox/proxy-ca.pem";
const GVISOR_PAUSE_GUEST_PATH: &str = "/.mabox/pause";
const DEFAULT_DNS_SERVERS: &[&str] = &["1.1.1.1", "8.8.8.8"];
/// Filename prefix of gVisor Sentry's internal overlay/tmpfs backing filestore
/// created inside the bundle `upper/` directory (`lisafs:self` / `--overlay2=root:self`).
///
/// When `runsc checkpoint` writes `runsc-image/pages.img`, the Sentry filestore
/// is already captured losslessly inside the checkpoint image; archiving
/// `.gvisor.filestore.*` again into `rootfs.tar` causes 3×–4× local disk
/// amplification on non-reflink `ext4` volumes (Issue #279).
pub const GVISOR_FILESTORE_PREFIX: &str = ".gvisor.filestore.";

/// Returns `true` when `entry_name` is a gVisor internal Sentry filestore file
/// (`.gvisor.filestore.*`).
#[must_use]
pub fn is_gvisor_filestore_entry(entry_name: &std::ffi::OsStr) -> bool {
    entry_name
        .to_str()
        .is_some_and(|name| name.starts_with(GVISOR_FILESTORE_PREFIX))
}

/// OCI annotation instructing gVisor's Sentry to mount an immutable host `.erofs`
/// image directly as the rootfs lower layer (bypassing Gofer/LISAFS).
pub const GVISOR_EROFS_SOURCE_ANNOTATION: &str = "dev.gvisor.spec.rootfs.source";
/// OCI annotation declaring the rootfs filesystem type (`"erofs"`).
pub const GVISOR_EROFS_TYPE_ANNOTATION: &str = "dev.gvisor.spec.rootfs.type";
/// OCI annotation requesting an internal Sentry writable overlay (`"memory"`).
pub const GVISOR_EROFS_OVERLAY_ANNOTATION: &str = "dev.gvisor.spec.rootfs.overlay";
/// Minimum gVisor release date (`YYYYMMDD`) shipping native in-Sentry EROFS support.
pub const GVISOR_MIN_EROFS_RELEASE_DATE: u32 = 2023_0508;

/// Observational capability probe for native in-Sentry EROFS support in `runsc`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RunscErofsCapabilities {
    /// `true` when `runsc` supports native in-Sentry EROFS rootfs annotations
    /// (`dev.gvisor.spec.rootfs.source`, `dev.gvisor.spec.rootfs.type=erofs`).
    pub supported: bool,
    /// `true` when `runsc` supports `--overlay2=root:self` for internal writable overlays.
    pub overlay2_supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runsc_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Pure, cross-platform parser evaluating `runsc --version` and `runsc flags` /
/// `runsc --help` output for native in-Sentry EROFS & `--overlay2` readiness.
#[must_use]
pub fn parse_runsc_erofs_probe(version_out: &str, help_out: &str) -> RunscErofsCapabilities {
    let runsc_version = version_out
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(ToOwned::to_owned);
    let release_date = parse_runsc_release_date(version_out);
    let help_lower = help_out.to_ascii_lowercase();
    let explicitly_disabled = help_lower.contains("no-erofs");
    let explicit_erofs_hint = help_lower.contains("erofs")
        || help_lower.contains("dev.gvisor.spec.rootfs")
        || help_lower.contains("dev.gvisor.internal.rootfsoverlay");
    let overlay2_supported = help_lower.contains("overlay2")
        || release_date.is_some_and(|d| d >= GVISOR_MIN_EROFS_RELEASE_DATE);
    let supported = !explicitly_disabled
        && (explicit_erofs_hint
            || release_date.is_some_and(|d| d >= GVISOR_MIN_EROFS_RELEASE_DATE));

    let detail = if supported {
        Some(format!(
            "native in-Sentry EROFS ready (overlay2={overlay2_supported})"
        ))
    } else if explicitly_disabled {
        Some("runsc explicitly advertised no-erofs; falling back to host overlayfs/VFS".to_owned())
    } else {
        Some("runsc EROFS support not detected; falling back to host overlayfs/VFS".to_owned())
    };
    RunscErofsCapabilities {
        supported,
        overlay2_supported,
        runsc_version,
        detail,
    }
}

fn run_runsc_probe_command(runsc_bin: &Path, args: &[&str], require_success: bool) -> String {
    Command::new(runsc_bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()
        .filter(|o| !require_success || o.status.success())
        .map_or_default(|o| {
            format!(
                "{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        })
}

fn parse_runsc_release_date(version_out: &str) -> Option<u32> {
    let idx = version_out.find("release-")?;
    let rest = &version_out[idx + "release-".len()..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.len() >= 8 {
        digits[..8].parse::<u32>().ok()
    } else {
        None
    }
}

/// Probes `runsc_bin` for native in-Sentry EROFS & `--overlay2=root:self` support.
///
/// Queries `runsc --version` (falling back to `runsc version`) plus `runsc flags`
/// (where `runsc release-2026+` moved top-level flags including `--overlay2`) and
/// `runsc --help` for backward compatibility. Fails closed (`supported: false`)
/// when `runsc_bin` is missing, older than `release-20230508`, or disabled via
/// `MABOX_GVISOR_EROFS_DISABLE=1`.
#[must_use]
pub fn probe_runsc_erofs_support(runsc_bin: &Path) -> RunscErofsCapabilities {
    let disabled_by_env = env::var("MABOX_GVISOR_EROFS_DISABLE").is_ok_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    });

    let mut version_out = run_runsc_probe_command(runsc_bin, &["--version"], true);
    if version_out.trim().is_empty() {
        version_out = run_runsc_probe_command(runsc_bin, &["version"], true);
    }

    // `runsc release-2026+` moved global flags (`--overlay2`, etc.) from `runsc --help`
    // into `runsc flags`. Probe both and combine so both 2023–2025 and 2026+ releases
    // accurately report `--overlay2` readiness.
    let flags_out = run_runsc_probe_command(runsc_bin, &["flags"], false);
    let help_out = run_runsc_probe_command(runsc_bin, &["--help"], false);
    let combined_flags_and_help = if flags_out.trim().is_empty() {
        help_out
    } else {
        format!("{flags_out}\n{help_out}")
    };

    let mut caps = parse_runsc_erofs_probe(&version_out, &combined_flags_and_help);
    if disabled_by_env {
        caps.supported = false;
        caps.detail = Some("disabled via MABOX_GVISOR_EROFS_DISABLE".to_owned());
    }
    caps
}

/// Negotiated host-to-Sentry VFS transport mode for L2 `gVisor` sandboxes (Issue #101).
///
/// Ordered along the Pareto frontier:
/// 1. [`Self::DirectLisafsUds`] — direct host `lisafs` Unix domain sockets into Sentry
///    (zero host `/dev/fuse` and zero `runsc-gofer` hop).
/// 2. [`Self::DirectFsHostFuse`] — host `/dev/fuse` (with Linux 6.9+ `FUSE_PASSTHROUGH`)
///    bind-mounted with `dev.gvisor.spec.mount.<name>.share=shared` and `runsc --directfs`
///    (Sentry opens host FUSE mount directly, skipping `runsc-gofer` RPCs).
/// 3. [`Self::GoferHostFuse`] — standard host `/dev/fuse` bind-mount proxied through `runsc-gofer`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GVisorVfsTransportMode {
    DirectLisafsUds,
    DirectFsHostFuse,
    #[default]
    GoferHostFuse,
}

/// Pure parser deciding [`GVisorVfsTransportMode`] from `runsc --help` output.
#[must_use]
pub fn parse_runsc_vfs_transport_probe(help_out: &str) -> GVisorVfsTransportMode {
    resolve_runsc_vfs_transport_mode(help_out, false)
}

/// Pure resolver applying `MABOX_GVISOR_LISAFS_DISABLE` downgrade onto parsed
/// `runsc --help` VFS transport capabilities.
#[must_use]
pub fn resolve_runsc_vfs_transport_mode(
    help_out: &str,
    disable_lisafs: bool,
) -> GVisorVfsTransportMode {
    let has_external_lisafs = help_out
        .lines()
        .any(|line| line.contains("--lisafs-mounts") || line.contains("-lisafs-mounts"));
    if has_external_lisafs && !disable_lisafs {
        return GVisorVfsTransportMode::DirectLisafsUds;
    }
    let has_directfs = help_out
        .lines()
        .any(|line| line.contains("--directfs") || line.contains("-directfs"));
    if has_directfs {
        return GVisorVfsTransportMode::DirectFsHostFuse;
    }
    GVisorVfsTransportMode::GoferHostFuse
}

/// Probes `runsc_bin --help` to auto-negotiate the strictly best VFS transport mode
/// supported by the installed `runsc` binary.
///
/// Respects `MABOX_GVISOR_LISAFS_DISABLE=1` to force fallback from `DirectLisafsUds`
/// to host bind-mount mode (useful for controlled OFF vs ON ablations).
#[must_use]
pub fn probe_runsc_vfs_transport_mode(runsc_bin: &Path) -> GVisorVfsTransportMode {
    let help_out = Command::new(runsc_bin)
        .arg("--help")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()
        .map_or_default(|o| {
            format!(
                "{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        });
    let disable_lisafs = env::var("MABOX_GVISOR_LISAFS_DISABLE").is_ok_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    });
    resolve_runsc_vfs_transport_mode(&help_out, disable_lisafs)
}

/// Formats `--lisafs-mounts` argument value (`<guest_path>=<socket_path>[:ro|:rw],...`)
/// for `runsc` binaries supporting direct external `lisafs` Unix domain socket attachment.
#[must_use]
pub fn format_runsc_lisafs_mounts_arg(mounts: &[PreparedLisafsMount]) -> Option<String> {
    if mounts.is_empty() {
        return None;
    }
    let rendered: Vec<String> = mounts
        .iter()
        .map(|m| {
            let mode = if m.read_only { "ro" } else { "rw" };
            format!("{}={}({mode})", m.guest_mount_path, m.socket_path.display())
        })
        .collect();
    Some(rendered.join(","))
}

fn sanitize_gvisor_mount_hint_name(raw: &str, used: &mut HashSet<String>) -> String {
    let mut base: String = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if base.is_empty() {
        "vfs".clone_into(&mut base);
    }
    if used.insert(base.clone()) {
        return base;
    }
    let mut idx = 2_u32;
    loop {
        let candidate = format!("{base}_{idx}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        idx = idx.saturating_add(1);
    }
}

const ANTI_SSRF_IPV4_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

const ANTI_SSRF_IPV6_CIDRS: &[&str] = &[
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// gVisor execution platform passed to `runsc --platform=<platform>`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GVisorPlatform {
    /// Default zero-KVM user-space syscall interception (`systrap`).
    #[default]
    Systrap,
    /// KVM-accelerated gVisor platform (`kvm`).
    Kvm,
    /// Legacy ptrace fallback (`ptrace`).
    Ptrace,
}

impl GVisorPlatform {
    /// Returns the CLI argument value expected by `runsc --platform`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Systrap => "systrap",
            Self::Kvm => "kvm",
            Self::Ptrace => "ptrace",
        }
    }

    /// Parses a `MABOX_GVISOR_PLATFORM` value (`systrap`, `kvm`, `ptrace`).
    ///
    /// # Errors
    ///
    /// Returns an error when the value is unrecognized.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(Self::Systrap);
        };
        match value.to_ascii_lowercase().as_str() {
            "systrap" => Ok(Self::Systrap),
            "kvm" => Ok(Self::Kvm),
            "ptrace" => Ok(Self::Ptrace),
            other => Err(format!(
                "unsupported gVisor platform {other:?}; use systrap, kvm, or ptrace"
            )),
        }
    }
}

/// gVisor network stack mode passed to `runsc --network=<mode>`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GVisorNetworkMode {
    /// Fail-closed air-gapped network namespace (default).
    #[default]
    None,
    /// Isolated gVisor netstack inside the container network namespace.
    Sandbox,
    /// Shares the host network stack (restricted to trusted environments).
    Host,
}

impl GVisorNetworkMode {
    /// Returns the CLI argument value expected by `runsc --network`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Sandbox => "sandbox",
            Self::Host => "host",
        }
    }

    /// Parses a `MABOX_GVISOR_NETWORK` value (`none`, `sandbox`, `host`).
    ///
    /// # Errors
    ///
    /// Returns an error when the value is unrecognized.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(Self::None);
        };
        match value.to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "sandbox" => Ok(Self::Sandbox),
            "host" => Ok(Self::Host),
            other => Err(format!(
                "unsupported gVisor network mode {other:?}; use none, sandbox, or host"
            )),
        }
    }
}

/// Host execution backend for gVisor `veth` + `netns` + `nftables` networking.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GVisorNetworkBackend {
    /// Invokes native Linux `ip` and `nft` commands with rollback on failure.
    #[default]
    LinuxSystem,
    /// Deterministic dry-run backend allocating `/30` subnets (`10.201.0.0/16`)
    /// and rendering full `nftables` rulesets without privileged host syscalls.
    DryRun,
}

/// Live per-sandbox `veth` + `netns` + `nftables` attachment consumed by
/// `runsc --network=sandbox` user-space `netstack`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GVisorNetworkAttachment {
    pub slot: u32,
    pub netns_name: String,
    pub netns_path: PathBuf,
    pub host_veth: String,
    pub container_veth: String,
    pub host_ip: Ipv4Addr,
    pub container_ip: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transparent_egress: Option<crate::engine_kit::TransparentEgressPorts>,
    pub imds_blocked: bool,
    pub nft_table: String,
    pub ruleset_path: PathBuf,
}

impl From<&VethSlotAttachment> for GVisorNetworkAttachment {
    fn from(att: &VethSlotAttachment) -> Self {
        Self {
            slot: att.slot,
            netns_name: att.netns_name.clone(),
            netns_path: att.netns_path.clone(),
            host_veth: att.host_veth.clone(),
            container_veth: att.container_veth.clone(),
            host_ip: att.host_ip,
            container_ip: att.container_ip,
            proxy_port: att.proxy_port,
            transparent_egress: att.transparent_egress,
            imds_blocked: att.imds_blocked,
            nft_table: att.nft_table.clone(),
            ruleset_path: att.ruleset_path.clone(),
        }
    }
}

/// Computes the deterministic `/30` point-to-point IPv4 pair `(host_ip, container_ip)`
/// for a gVisor network slot (`1..=16_382`) inside `10.201.0.0/16` (disjoint from
/// Firecracker `172.16.0.0/16` and `crun` `10.200.0.0/16`).
///
/// # Errors
///
/// Returns an error if `slot` is zero or exceeds `MAX_GVISOR_NET_SLOTS`.
pub fn allocate_gvisor_slot_ips(slot: u32) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    if slot == 0 || slot > MAX_GVISOR_NET_SLOTS {
        return Err(format!(
            "gVisor network slot {slot} out of range 1..={MAX_GVISOR_NET_SLOTS}"
        ));
    }
    let base = slot * 4;
    let third = u8::try_from((base >> 8) & 0xff).unwrap_or(0);
    let fourth = u8::try_from(base & 0xff).unwrap_or(0);
    Ok((
        Ipv4Addr::new(10, 201, third, fourth.saturating_add(1)),
        Ipv4Addr::new(10, 201, third, fourth.saturating_add(2)),
    ))
}

/// Renders an atomic `nftables` `inet` firewall ruleset for one gVisor sandbox
/// attached to `att`, enforcing:
/// - anti-spoofing (`ip saddr != container_ip drop`),
/// - **unconditional cloud IMDS (`169.254.169.254`, `169.254.0.0/16`, `fe80::/10`)
///   blocking** even when `allow_private_ips` is enabled,
/// - optional L7 `mabox-proxy` host access on `<host_ip>:<proxy_port>` while
///   blocking all other container-to-host input,
/// - anti-SSRF private CIDR filtering when `!policy.allow_private_ips`,
/// - explicit L3 `NetworkRule` allow/deny rules, and
/// - host-to-container ingress for `MaboxMux` (`DirectTcp`).
///
/// # Errors
///
/// Returns an error if any [`mabox_control::NetworkRule`] fails validation.
#[allow(clippy::too_many_lines)]
pub fn render_gvisor_nftables_ruleset(
    att: &GVisorNetworkAttachment,
    policy: &NetworkPolicy,
) -> Result<String, String> {
    for rule in &policy.rules {
        validate_network_rule(rule).map_err(|err| err.to_string())?;
    }

    let mut out = String::with_capacity(2048);
    let table = &att.nft_table;
    let veth = &att.host_veth;
    let host_ip = att.host_ip;
    let container_ip = att.container_ip;

    let _ = writeln!(out, "table inet {table}");
    let _ = writeln!(out, "delete table inet {table}");
    let _ = writeln!(out, "table inet {table} {{");

    let _ = writeln!(out, "  chain input {{");
    let _ = writeln!(out, "    type filter hook input priority 0; policy accept;");
    let _ = writeln!(
        out,
        "    iifname \"{veth}\" ip saddr != {container_ip} drop"
    );
    let _ = writeln!(
        out,
        "    iifname \"{veth}\" ct state established,related accept"
    );
    if let Some(proxy_port) = att.proxy_port {
        let _ = writeln!(
            out,
            "    iifname \"{veth}\" ip saddr {container_ip} ip daddr {host_ip} tcp dport {proxy_port} accept"
        );
    }
    let _ = writeln!(out, "    iifname \"{veth}\" drop");
    let _ = writeln!(out, "  }}");

    let _ = writeln!(out, "  chain forward {{");
    let _ = writeln!(
        out,
        "    type filter hook forward priority 0; policy accept;"
    );
    let _ = writeln!(
        out,
        "    iifname \"{veth}\" ip saddr != {container_ip} drop"
    );
    // Unconditional cloud metadata protection (GCP/AWS/Azure IMDS) — NEVER bypassable.
    let _ = writeln!(out, "    iifname \"{veth}\" ip daddr 169.254.169.254 drop");
    let _ = writeln!(out, "    iifname \"{veth}\" ip daddr 169.254.0.0/16 drop");
    let _ = writeln!(out, "    iifname \"{veth}\" ip6 daddr fe80::/10 drop");

    let _ = writeln!(
        out,
        "    iifname \"{veth}\" ct state established,related accept"
    );
    let _ = writeln!(
        out,
        "    oifname \"{veth}\" ct state established,related accept"
    );
    // Allow host-originated / edge-mux ingress into the gVisor netstack container IP.
    let _ = writeln!(out, "    oifname \"{veth}\" ip daddr {container_ip} accept");

    if !policy.allow_private_ips {
        for cidr in ANTI_SSRF_IPV4_CIDRS {
            let _ = writeln!(out, "    iifname \"{veth}\" ip daddr {cidr} drop");
        }
        for cidr in ANTI_SSRF_IPV6_CIDRS {
            let _ = writeln!(out, "    iifname \"{veth}\" ip6 daddr {cidr} drop");
        }
    }

    for rule in &policy.rules {
        let verdict = match rule.action {
            NetworkAction::Allow => "accept",
            NetworkAction::Deny => "drop",
        };
        let is_v6 = rule.cidr.contains(':');
        let family = if is_v6 { "ip6" } else { "ip" };
        let proto = rule.protocol.trim().to_ascii_lowercase();
        let port_clause = if rule.port_start > 0 && matches!(proto.as_str(), "tcp" | "udp") {
            let end = rule.port_end.max(rule.port_start);
            if end == rule.port_start {
                format!(" {proto} dport {}", rule.port_start)
            } else {
                format!(" {proto} dport {}-{end}", rule.port_start)
            }
        } else {
            String::new()
        };
        match rule.direction {
            NetworkDirection::Egress => {
                let _ = writeln!(
                    out,
                    "    iifname \"{veth}\" {family} daddr {}{port_clause} {verdict}",
                    rule.cidr
                );
            }
            NetworkDirection::Ingress => {
                let _ = writeln!(
                    out,
                    "    oifname \"{veth}\" {family} saddr {}{port_clause} {verdict}",
                    rule.cidr
                );
            }
        }
    }

    let allow_direct_egress =
        policy.default_egress == NetworkAction::Allow && policy.allowed_hosts.is_empty();
    if allow_direct_egress {
        let _ = writeln!(out, "    iifname \"{veth}\" accept");
    } else {
        let _ = writeln!(out, "    iifname \"{veth}\" drop");
    }
    let _ = writeln!(out, "  }}");

    if allow_direct_egress {
        let _ = writeln!(out, "  chain postrouting {{");
        let _ = writeln!(
            out,
            "    type nat hook postrouting priority srcnat; policy accept;"
        );
        let _ = writeln!(
            out,
            "    ip saddr {container_ip} oifname != \"{veth}\" masquerade"
        );
        let _ = writeln!(out, "  }}");
    }

    let _ = writeln!(out, "}}");
    Ok(out)
}

/// Configuration for [`GVisorRuntime`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug)]
pub struct GVisorRuntimeConfig {
    /// Path to the `runsc` executable.
    pub runsc_bin: PathBuf,
    /// Directory containing prebuilt OCI bundles or rootfs directories.
    /// Relative `SandboxSpec::image_ref` paths are resolved below this directory.
    pub bundle_root: PathBuf,
    /// `runsc` state directory passed with `--root` (also hosts generated
    /// bundles, OCI cache, checkpoints, and local CAS storage).
    pub state_dir: PathBuf,
    /// Maximum aggregate whole vCPU units accepted by this runtime (`0` = unlimited).
    pub capacity_vcpus: u32,
    /// Maximum aggregate CPU millicores (`0` = derive from `capacity_vcpus * 1000`).
    pub capacity_cpu_millicores: u64,
    /// Maximum aggregate memory in MiB accepted by this runtime (`0` = unlimited).
    pub capacity_memory_mib: u64,
    /// Schedulable NVIDIA GPU slots on this host (`0` = CPU-only).
    pub capacity_gpus: u32,
    /// Explicit NVIDIA GPU device identifiers (`["0", "1"]` or GPU UUIDs).
    /// When empty and `capacity_gpus > 0`, auto-populates `"0"..capacity_gpus`.
    pub gpu_devices: Vec<String>,
    /// Enables gVisor `--nvproxy` GPU device passthrough.
    pub nvproxy: bool,
    /// Optional explicit `--nvproxy-driver-version=<ver>` passed to `runsc` when the host
    /// NVIDIA driver minor patch differs from gVisor's static allowlist (e.g. host `550.144.03`
    /// mapped onto `550.90.12`, Issue #266).
    pub nvproxy_driver_version: Option<String>,
    /// Passes `--nvproxy-allow-unsupported-driver=true` alongside [`Self::nvproxy_driver_version`]
    /// when a same-major-branch driver fallback is active (Issue #266).
    pub nvproxy_allow_unsupported_driver: bool,
    /// Optional path to the host NVIDIA `cuda-checkpoint` utility.
    ///
    /// **Real-hardware boundary (Issue #266)**: Verified on NVIDIA A10 + `gVisor release-20261207.4`
    /// that host `cuda-checkpoint` targets native host CUDA PIDs (L1 `crun`) and fails with
    /// `"initialization error"` on `runsc-sandbox` Go Sentry PIDs, while `runsc checkpoint` rejects
    /// active `*nvproxy.frontendFDMemmapFile` mappings. For L2 `gVisor --nvproxy` VRAM scale-to-zero,
    /// workloads should release CUDA contexts via a Cooperative Drain / Sleep HTTP hook before pause.
    pub cuda_checkpoint_bin: Option<PathBuf>,
    /// Canonical NVIDIA GPU compute architecture on this host (e.g. `"sm_89"`, `"sm_90"`).
    pub gpu_arch: Option<String>,
    /// Host NVIDIA driver version string (e.g. `"550.54.15"`).
    pub cuda_driver_version: Option<String>,
    /// Per-GPU VRAM capacity on this host in MiB (`0` = unreported).
    pub gpu_vram_mib: u32,
    /// Optional host CUDA MPS pipe directory (e.g. `/tmp/nvidia-mps`) bind-mounted
    /// into co-located fractional GPU sandboxes when `policy.gpu_mps` is enabled (Issue #273).
    pub cuda_mps_pipe_directory: Option<PathBuf>,
    /// Optional detected `runsc` version recorded in [`RuntimeCompatFingerprint`].
    pub runsc_version: Option<String>,
    /// gVisor platform (`systrap`, `kvm`, `ptrace`).
    pub platform: GVisorPlatform,
    /// gVisor network mode (`none`, `sandbox`, `host`).
    pub network_mode: GVisorNetworkMode,
    /// Execution backend for `GVisorNetworkMode::Sandbox` (`LinuxSystem` or `DryRun`).
    pub network_backend: GVisorNetworkBackend,
    /// Mount sandbox rootfs strictly read-only (default `false` so arbitrary OCI
    /// images and CI workloads can write to their `overlayfs` upperdir).
    pub read_only_rootfs: bool,
    /// Prefer Linux `overlayfs` (`lowerdir` cached OCI image + per-sandbox
    /// `upperdir`/`workdir`), falling back transparently to `CoW` tree clone.
    pub use_overlayfs: bool,
    /// Automatically pull and cache remote OCI registry images (`python:3.12-slim`,
    /// `nvcr.io/nvidia/pytorch:...`) via `mabox-oci`. Local `oci-layout://` and
    /// `cas://` tar artifacts are always unpacked regardless of this flag.
    pub pull_remote_oci_images: bool,
    /// When `true`, launches the OCI image's `ENTRYPOINT`/`CMD` as PID 1 by
    /// default even without `mabox.service_id`.
    pub run_oci_entrypoint: bool,
    /// Optional static Linux pause helper bind-mounted at `/.mabox/pause` for
    /// `scratch`/`distroless`-safe Sandbox/CI keepalive without `/bin/sh`.
    pub pause_bin: Option<PathBuf>,
    /// Local development mode permits `MountKind::HostPath` bind mounts.
    pub local_dev: bool,
    /// Optional fallback extracted rootfs directory used when `spec.image_ref`
    /// is not a local bundle, `cas://`, `oci-layout://`, or pulled OCI image.
    pub default_rootfs_dir: Option<PathBuf>,
    /// Per-sandbox `pids.limit` written into OCI `config.json`.
    pub pids_limit: i64,
    /// Timeout retained for bounded startup policies.
    pub startup_timeout: Duration,
    /// Runtime profile catalog for workload defaults.
    pub profiles: ProfileCatalog,
    /// Optional host-managed VFS manager for zero-credential `ObjectStore` mounts.
    pub vfs_manager: Option<Arc<SandboxVfsManager>>,
    /// Optional shared node-wide physical GPU allocation set so sharded
    /// [`GVisorRuntime`] instances never double-allocate the same physical GPU.
    pub shared_allocated_gpus: Option<Arc<Mutex<BTreeSet<String>>>>,
    /// Optional shared node-wide [`EnginePlatform`] (sharing one `VethSlotPool`
    /// and `EngineCpuPinPool` across `gVisor` worker shards, Issue #145).
    pub shared_platform: Option<Arc<EnginePlatform>>,
    /// Optional secret values keyed by `secret_ref` (used by built-in `mabox-proxy`).
    pub secret_overrides: BTreeMap<String, String>,
    /// Optional extra upstream CA PEM trusted by `mabox-proxy`.
    pub proxy_extra_upstream_ca_pem: Option<String>,
    /// Optional DNS overrides for `mabox-proxy` (deterministic loopback tests).
    pub proxy_dns_overrides: BTreeMap<String, IpAddr>,
    /// Semantic host preset controlling overcommit, `cgroup v2` `memory.high`,
    /// physical core pinning, and network slot pre-warming (`Balanced` by default).
    pub host_preset: HostPreset,
    /// Optional override for pre-warmed `(netns, veth)` slot pool size
    /// (`None` uses the semantic `host_preset` default on `LinuxSystem`).
    pub net_prewarm_slots: Option<usize>,
    /// Optional override for SMT/NUMA physical core pinning (`None` inherits `host_preset`).
    pub pin_physical_cores: Option<bool>,
    /// Optional override for `cgroup v2` soft `memory.high` percentage (`0` disables;
    /// `None` inherits `host_preset`).
    pub cgroup_memory_high_pct: Option<u8>,
    /// Optional override for `cgroup v2` bounded `memory.swap.max` percentage
    /// of sandbox memory limit when host `zram` is active (`0` forbids swap;
    /// `None` inherits `host_preset`).
    pub cgroup_memory_swap_max_pct: Option<u8>,
    /// Optional host `zram` pool capacity override in bytes (`None` auto-probes
    /// `/proc/swaps` + `/sys/block/zram*` on Linux).
    pub zram_pool_disksize_bytes: Option<u64>,
    /// When `true` and `vfs_manager` is attached, attempts lazy `mabox-vfs`
    /// `MountKind::OciImage` host-FUSE `lowerdir` before eager `mabox-oci` unpack.
    pub prefer_lazy_oci_vfs: bool,
    /// Optional shared CAS [`LayerStore`] (e.g., GCS/S3-backed in `mabox-node-agent`).
    pub storage: Option<LayerStore>,
    /// Optional single-host `R + S` resource partition isolating CPU-only surplus
    /// sandboxes onto disjoint `cpuset.cpus` and capped `cpu.weight`/`io.weight`
    /// (Issue #235, `INV-S43`).
    pub surplus_partition: Option<mabox_core::fsm::node::HostResourcePartition>,
}

impl GVisorRuntimeConfig {
    /// Creates a configuration with conservative, fail-closed defaults.
    #[must_use]
    pub fn new(
        runsc_bin: impl Into<PathBuf>,
        bundle_root: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            runsc_bin: runsc_bin.into(),
            bundle_root: bundle_root.into(),
            state_dir: state_dir.into(),
            capacity_vcpus: std::thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .try_into()
                .unwrap_or(u32::MAX),
            capacity_cpu_millicores: 0,
            capacity_memory_mib: 0,
            capacity_gpus: 0,
            gpu_devices: Vec::new(),
            nvproxy: false,
            nvproxy_driver_version: None,
            nvproxy_allow_unsupported_driver: false,
            cuda_checkpoint_bin: None,
            gpu_arch: None,
            cuda_driver_version: None,
            gpu_vram_mib: 0,
            cuda_mps_pipe_directory: None,
            runsc_version: None,
            platform: GVisorPlatform::Systrap,
            network_mode: GVisorNetworkMode::None,
            network_backend: GVisorNetworkBackend::LinuxSystem,
            read_only_rootfs: false,
            use_overlayfs: true,
            pull_remote_oci_images: false,
            run_oci_entrypoint: false,
            pause_bin: discover_pause_bin(),
            local_dev: false,
            default_rootfs_dir: None,
            pids_limit: DEFAULT_PIDS_LIMIT,
            startup_timeout: Duration::from_secs(10),
            profiles: ProfileCatalog::builtin(),
            vfs_manager: None,
            shared_allocated_gpus: None,
            shared_platform: None,
            secret_overrides: BTreeMap::new(),
            proxy_extra_upstream_ca_pem: None,
            proxy_dns_overrides: BTreeMap::new(),
            host_preset: HostPreset::Balanced,
            net_prewarm_slots: None,
            pin_physical_cores: None,
            cgroup_memory_high_pct: None,
            cgroup_memory_swap_max_pct: None,
            zram_pool_disksize_bytes: None,
            prefer_lazy_oci_vfs: false,
            storage: None,
            surplus_partition: None,
        }
    }

    /// Attaches a node-wide [`SandboxVfsManager`] for host-managed VFS mounts.
    #[must_use]
    pub fn with_vfs_manager(mut self, manager: Arc<SandboxVfsManager>) -> Self {
        self.vfs_manager = Some(manager);
        self
    }

    /// Attaches a node-wide shared physical GPU allocator across worker shards.
    #[must_use]
    pub fn with_shared_gpu_allocator(
        mut self,
        allocated_gpus: Arc<Mutex<BTreeSet<String>>>,
    ) -> Self {
        self.shared_allocated_gpus = Some(allocated_gpus);
        self
    }

    /// Attaches a node-wide shared [`EnginePlatform`] across `gVisor` shards so
    /// all shards share one `VethSlotPool` and `EngineCpuPinPool` (Issue #145).
    #[must_use]
    pub fn with_shared_platform(mut self, platform: Arc<EnginePlatform>) -> Self {
        self.shared_platform = Some(platform);
        self
    }

    /// Creates a production KVM-free multi-tenant OCI / HTTP Serverless / GPU
    /// configuration (`overlayfs` writable upperdir, remote OCI pull via
    /// `mabox-oci`, and `GVisorNetworkMode::Sandbox` with mandatory IMDS blocking).
    #[must_use]
    pub fn for_cloud_oci(
        runsc_bin: impl Into<PathBuf>,
        bundle_root: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
    ) -> Self {
        Self::new(runsc_bin, bundle_root, state_dir)
            .with_overlayfs(true)
            .with_pull_remote_oci_images(true)
            .with_network_mode(GVisorNetworkMode::Sandbox)
    }

    /// Sets the aggregate vCPU and memory budget used before starting a container.
    #[must_use]
    pub const fn with_capacity(mut self, vcpus: u32, memory_mib: u64) -> Self {
        self.capacity_vcpus = vcpus;
        self.capacity_memory_mib = memory_mib;
        self
    }

    /// Configures NVIDIA GPU slots and enables `--nvproxy` passthrough.
    #[must_use]
    pub fn with_gpus(mut self, gpu_count: u32, devices: Vec<String>) -> Self {
        self.capacity_gpus = gpu_count;
        self.gpu_devices = devices;
        self.nvproxy = gpu_count > 0;
        self
    }

    /// Configures the host CUDA MPS pipe directory for optional `CUDA_MPS`
    /// fractional GPU co-location (Issue #273).
    #[must_use]
    pub fn with_cuda_mps_pipe_directory(mut self, pipe_dir: impl Into<PathBuf>) -> Self {
        self.cuda_mps_pipe_directory = Some(pipe_dir.into());
        self
    }

    /// Applies an optional `MABOX_CUDA_MPS_PIPE_DIRECTORY` environment value,
    /// ignoring empty strings.
    #[must_use]
    pub fn with_cuda_mps_pipe_directory_env(mut self, raw: Option<&std::ffi::OsStr>) -> Self {
        if let Some(dir) = raw.filter(|v| !v.is_empty()) {
            self.cuda_mps_pipe_directory = Some(PathBuf::from(dir));
        }
        self
    }

    /// Configures explicit `runsc --nvproxy-driver-version` (and optional
    /// `--nvproxy-allow-unsupported-driver=true`) for same-major-branch driver drift
    /// (Issue #266).
    #[must_use]
    pub fn with_nvproxy_driver_override(
        mut self,
        driver_version: impl Into<String>,
        allow_unsupported: bool,
    ) -> Self {
        let trimmed = driver_version.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.nvproxy_driver_version = Some(trimmed);
            self.nvproxy_allow_unsupported_driver = allow_unsupported;
        }
        self
    }

    /// Configures host NVIDIA `cuda-checkpoint` GPU VRAM snapshotting metadata (#93).
    #[must_use]
    pub fn with_cuda_checkpoint(
        mut self,
        bin: impl Into<PathBuf>,
        gpu_arch: impl Into<String>,
        driver_version: impl Into<String>,
        gpu_vram_mib: u32,
    ) -> Self {
        let raw_arch = gpu_arch.into();
        self.cuda_checkpoint_bin = Some(bin.into());
        self.gpu_arch = normalize_gpu_arch(&raw_arch).or(Some(raw_arch));
        self.cuda_driver_version = Some(driver_version.into());
        self.gpu_vram_mib = gpu_vram_mib;
        self
    }

    /// Returns `true` when this node satisfies all requirements for NVIDIA
    /// `cuda-checkpoint` GPU VRAM snapshotting (`--nvproxy`, `>= 1` GPU slot,
    /// `cuda-checkpoint` binary configured, valid `gpu_arch`, and NVIDIA driver `>= 550`).
    #[must_use]
    pub fn cuda_checkpoint_available(&self) -> bool {
        self.nvproxy
            && self.capacity_gpus > 0
            && self.cuda_checkpoint_bin.is_some()
            && self
                .gpu_arch
                .as_deref()
                .and_then(normalize_gpu_arch)
                .is_some()
            && self
                .cuda_driver_version
                .as_deref()
                .and_then(NvidiaDriverVersion::parse)
                .is_some_and(NvidiaDriverVersion::supports_cuda_checkpoint)
    }

    /// Configures whether the container rootfs is mounted strictly read-only.
    #[must_use]
    pub const fn with_read_only_rootfs(mut self, read_only: bool) -> Self {
        self.read_only_rootfs = read_only;
        self
    }

    /// Configures whether Linux `overlayfs` is preferred over directory `CoW` clones.
    #[must_use]
    pub const fn with_overlayfs(mut self, enabled: bool) -> Self {
        self.use_overlayfs = enabled;
        self
    }

    /// Enables or disables automatic pulling of remote OCI registry images via `mabox-oci`.
    #[must_use]
    pub const fn with_pull_remote_oci_images(mut self, enabled: bool) -> Self {
        self.pull_remote_oci_images = enabled;
        self
    }

    /// Configures whether OCI `ENTRYPOINT`/`CMD` runs as PID 1 by default.
    #[must_use]
    pub const fn with_run_oci_entrypoint(mut self, enabled: bool) -> Self {
        self.run_oci_entrypoint = enabled;
        self
    }

    /// Sets the optional static pause helper binary for `scratch`/`distroless` keepalive.
    #[must_use]
    pub fn with_pause_bin(mut self, bin: impl Into<PathBuf>) -> Self {
        self.pause_bin = Some(bin.into());
        self
    }

    /// Selects the gVisor network mode (`None`, `Sandbox`, or `Host`).
    #[must_use]
    pub const fn with_network_mode(mut self, mode: GVisorNetworkMode) -> Self {
        self.network_mode = mode;
        self
    }

    /// Selects the host network provisioning backend (`LinuxSystem` or `DryRun`).
    #[must_use]
    pub const fn with_network_backend(mut self, backend: GVisorNetworkBackend) -> Self {
        self.network_backend = backend;
        self
    }

    /// Adds a secret value override used by built-in `mabox-proxy` substitution.
    #[must_use]
    pub fn with_secret_override(
        mut self,
        secret_ref: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.secret_overrides
            .insert(secret_ref.into(), value.into());
        self
    }

    /// Injects a shared CAS [`LayerStore`] (e.g., backed by GCS/S3 object storage).
    #[must_use]
    pub fn with_storage(mut self, storage: LayerStore) -> Self {
        self.storage = Some(storage);
        self
    }

    /// Sets the semantic [`HostPreset`] (`Balanced`, `AgentDensity`, `CiDedicated`).
    #[must_use]
    pub const fn with_host_preset(mut self, preset: HostPreset) -> Self {
        self.host_preset = preset;
        self
    }

    /// Overrides the pre-warmed `(netns, veth)` slot pool size.
    #[must_use]
    pub const fn with_net_prewarm_slots(mut self, slots: usize) -> Self {
        self.net_prewarm_slots = Some(slots);
        self
    }

    /// Enables or disables SMT/NUMA physical core pinning (`cpuset.cpus` / `cpuset.mems`).
    #[must_use]
    pub const fn with_pin_physical_cores(mut self, enabled: bool) -> Self {
        self.pin_physical_cores = Some(enabled);
        self
    }

    /// Overrides the `cgroup v2` soft `memory.high` watermark percentage (`0` disables).
    #[must_use]
    pub const fn with_cgroup_memory_high_pct(mut self, pct: u8) -> Self {
        self.cgroup_memory_high_pct = Some(pct);
        self
    }

    /// Overrides the `cgroup v2` `memory.swap.max` percentage when host `zram` is
    /// active (`0` explicitly forbids swap).
    #[must_use]
    pub const fn with_cgroup_memory_swap_max_pct(mut self, pct: u8) -> Self {
        self.cgroup_memory_swap_max_pct = Some(pct);
        self
    }

    /// Overrides the detected host `zram` pool disksize in bytes (primarily for
    /// deterministic cross-platform tests and explicit host budgeting).
    #[must_use]
    pub const fn with_zram_pool_disksize_bytes(mut self, bytes: u64) -> Self {
        self.zram_pool_disksize_bytes = Some(bytes);
        self
    }

    /// Enables lazy `mabox-vfs` `MountKind::OciImage` `lowerdir` mounting when
    /// `vfs_manager` is configured (falls back transparently to eager `mabox-oci`).
    #[must_use]
    pub const fn with_prefer_lazy_oci_vfs(mut self, enabled: bool) -> Self {
        self.prefer_lazy_oci_vfs = enabled;
        self
    }

    /// Returns the effective CPU capacity in millicores (`None` when unlimited).
    #[must_use]
    pub fn effective_capacity_cpu_millicores(&self) -> Option<u64> {
        if self.capacity_cpu_millicores > 0 {
            Some(self.capacity_cpu_millicores)
        } else if self.capacity_vcpus > 0 {
            Some(u64::from(self.capacity_vcpus).saturating_mul(1_000))
        } else {
            None
        }
    }

    /// Returns the ordered list of physical GPU device identifiers managed by this runtime.
    #[must_use]
    pub fn effective_gpu_devices(&self) -> Vec<String> {
        if !self.gpu_devices.is_empty() {
            return self.gpu_devices.clone();
        }
        (0..self.capacity_gpus).map(|idx| idx.to_string()).collect()
    }
}

#[derive(Clone, Debug)]
struct GVisorActiveExec {
    request_id: u64,
    exec_id: Option<String>,
    pid: u32,
    program: String,
    started_unix_ms: u64,
}

#[derive(Clone, Debug)]
struct GVisorErofsAttachment {
    image_path: PathBuf,
    digest: Option<String>,
    overlay2_self: bool,
}

#[derive(Debug)]
struct GVisorRecord {
    policy: SandboxPolicy,
    cpu_millicores: u64,
    memory_mib: u64,
    allocated_gpus: Vec<String>,
    bundle_dir: PathBuf,
    rootfs_dir: PathBuf,
    image_ref: String,
    owns_bundle: bool,
    overlay_mounted: bool,
    erofs_rootfs: Option<GVisorErofsAttachment>,
    vfs_transport_mode: GVisorVfsTransportMode,
    nvproxy_enabled: bool,
    effective_network_mode: GVisorNetworkMode,
    network: Option<VethSlotAttachment>,
    proxy_handle: Option<ProxyServerHandle>,
    pinned_cpus: Option<PinnedEngineCpus>,
    /// Authoritative pure Sans-I/O execution & egress-fencing phase
    /// (`mabox_core::fsm::node::RuntimeInstanceLifecycleFsm`).
    lifecycle: mabox_core::fsm::node::RuntimeInstancePhase,
    /// Authoritative pure Sans-I/O GPU VRAM checkpoint phase (`GpuCheckpointFsm`)
    /// when `cuda-checkpoint` scale-to-zero is active for this GPU sandbox.
    gpu_checkpoint: Option<GpuCheckpointState>,
    /// Host PID of the gVisor container sandbox process captured during CUDA lock.
    cuda_target_pid: Option<u32>,
    active_execs: Arc<Mutex<HashMap<String, GVisorActiveExec>>>,
}

#[derive(Clone, Debug)]
struct EvictedPausedGVisorRecord {
    checkpoint: CheckpointRef,
    policy: SandboxPolicy,
    gpu_checkpoint: GpuCheckpointState,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GVisorCheckpointKind {
    #[default]
    Standard,
    CudaVram,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GVisorCheckpointMeta {
    source_sandbox: String,
    checkpoint_id: String,
    cpu_millicores: u64,
    memory_mib: u64,
    gpu_count: u32,
    has_runsc_image: bool,
    has_rootfs_archive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runsc_image_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rootfs_archive_digest: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    is_overlay_delta: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lower_image_ref: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "mabox_core::CheckpointKind::is_full_memory_and_disk"
    )]
    snapshot_kind: mabox_core::CheckpointKind,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    metadata: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    erofs_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    erofs_rootfs_image: Option<String>,
    #[serde(default)]
    checkpoint_kind: GVisorCheckpointKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime_compat: Option<RuntimeCompatFingerprint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    source_gpu_devices: Vec<String>,
}

/// Errors returned by [`GVisorRuntime`].
#[derive(Debug)]
pub enum GVisorRuntimeError {
    /// A host process or filesystem operation failed.
    Io(io::Error),
    /// Backing `LayerStore` CAS operation failed.
    Storage(StorageError),
    /// Built-in zero-trust `mabox-proxy` setup failed.
    Proxy(ProxyError),
    /// `runsc` exited with a non-zero status.
    CommandFailed {
        operation: &'static str,
        status: Option<i32>,
        stderr: String,
    },
    /// The sandbox specification cannot be mapped to a valid OCI bundle.
    InvalidBundle(String),
    /// Path or filesystem RPC validation failed.
    Fs(String),
    /// The runtime has no capacity for the requested sandbox.
    Capacity {
        requested_vcpus: u32,
        requested_memory_mib: u64,
        available_vcpus: Option<u32>,
        available_memory_mib: Option<u64>,
    },
    /// GPU slots are exhausted or `--nvproxy` is not enabled on this host.
    GpuUnavailable {
        requested_gpus: u32,
        available_gpus: u32,
        reason: String,
    },
    /// NVIDIA `cuda-checkpoint` lock/checkpoint/restore/unlock failed.
    CudaCheckpoint(CudaCheckpointError),
    /// Fail-closed GPU checkpoint compatibility fencing rejected this target node (ADR-012 / #93).
    GpuCompatMismatch(String),
    /// The operation is not provided by this backend.
    Unsupported(&'static str),
    /// The lifecycle requested a sandbox that is not tracked by this runtime.
    NotFound(SandboxId),
    /// A second launch used an existing sandbox identifier.
    AlreadyExists(SandboxId),
}

impl fmt::Display for GVisorRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "gVisor I/O failed: {error}"),
            Self::Storage(error) => write!(formatter, "gVisor storage failed: {error}"),
            Self::Proxy(error) => write!(formatter, "gVisor proxy failed: {error}"),
            Self::CommandFailed {
                operation,
                status,
                stderr,
            } => write!(
                formatter,
                "gVisor {operation} failed status={status:?}: {stderr}"
            ),
            Self::InvalidBundle(message) => write!(formatter, "invalid gVisor bundle: {message}"),
            Self::Fs(message) => write!(formatter, "gVisor filesystem error: {message}"),
            Self::Capacity {
                requested_vcpus,
                requested_memory_mib,
                available_vcpus,
                available_memory_mib,
            } => write!(
                formatter,
                "gVisor capacity exceeded requested_vcpus={requested_vcpus} requested_memory_mib={requested_memory_mib} available_vcpus={available_vcpus:?} available_memory_mib={available_memory_mib:?}"
            ),
            Self::GpuUnavailable {
                requested_gpus,
                available_gpus,
                reason,
            } => write!(
                formatter,
                "gVisor GPU unavailable requested_gpus={requested_gpus} available_gpus={available_gpus}: {reason}"
            ),
            Self::CudaCheckpoint(error) => {
                write!(formatter, "gVisor cuda-checkpoint failed: {error}")
            }
            Self::GpuCompatMismatch(message) => {
                write!(formatter, "gVisor GPU checkpoint incompatible: {message}")
            }
            Self::Unsupported(operation) => {
                write!(formatter, "gVisor does not support {operation}")
            }
            Self::NotFound(id) => write!(formatter, "gVisor sandbox {id} was not found"),
            Self::AlreadyExists(id) => write!(formatter, "gVisor sandbox {id} already exists"),
        }
    }
}

impl std::error::Error for GVisorRuntimeError {}

impl From<io::Error> for GVisorRuntimeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<StorageError> for GVisorRuntimeError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<ProxyError> for GVisorRuntimeError {
    fn from(error: ProxyError) -> Self {
        Self::Proxy(error)
    }
}

impl From<CudaCheckpointError> for GVisorRuntimeError {
    fn from(error: CudaCheckpointError) -> Self {
        Self::CudaCheckpoint(error)
    }
}

/// Appends real-hardware remediation guidance when host `cuda-checkpoint` returns
/// `"initialization error"` against a `runsc-sandbox` Go Sentry process (Issue #266).
fn annotate_gvisor_cuda_checkpoint_error(error: CudaCheckpointError) -> GVisorRuntimeError {
    match error {
        CudaCheckpointError::CommandFailed {
            action,
            pid,
            status,
            mut stderr,
        } => {
            if stderr.to_ascii_lowercase().contains("initialization error") {
                stderr.push_str(
                    " (hint: host cuda-checkpoint cannot attach to gVisor runsc-sandbox Sentry PIDs because guest libcuda.so.1 executes inside Sentry guest memory; use Cooperative Drain/Sleep hooks on L2 gVisor or L1 crun + cuda-checkpoint for transparent VRAM checkpointing; see Issue #266)",
                );
            }
            GVisorRuntimeError::CudaCheckpoint(CudaCheckpointError::CommandFailed {
                action,
                pid,
                status,
                stderr,
            })
        }
        other => GVisorRuntimeError::CudaCheckpoint(other),
    }
}

/// OCI annotation enabling gVisor `nvproxy` for standalone (`--nvproxy-docker=false`) bundles.
pub const GVISOR_NVPROXY_ANNOTATION: &str = "dev.gvisor.internal.nvproxy";

/// Result of matching a host NVIDIA driver version against `runsc nvproxy list-supported-drivers`
/// (Issue #266 / `HW-GPU-2`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NvproxyDriverMatch {
    /// Host driver version is listed verbatim in `runsc nvproxy list-supported-drivers`.
    Exact(String),
    /// Host driver is a minor-patch sibling on a supported major branch (e.g. host `550.144.03`
    /// matched to `550.90.12`), requiring `--nvproxy-driver-version=<matched>` and
    /// `--nvproxy-allow-unsupported-driver=true`.
    SameBranchFallback {
        host_driver: String,
        matched_driver: String,
    },
    /// Host driver's major branch is completely absent from `runsc`'s supported allowlist.
    Unsupported { host_driver: String },
}

/// Resolves whether `host_driver` is supported by `runsc nvproxy` using the raw output of
/// `runsc nvproxy list-supported-drivers`.
#[must_use]
pub fn resolve_nvproxy_driver_match(
    host_driver: &str,
    supported_drivers_output: &str,
) -> NvproxyDriverMatch {
    let host = host_driver.trim();
    if host.is_empty() {
        return NvproxyDriverMatch::Unsupported {
            host_driver: String::new(),
        };
    }
    let host_major = host.split('.').next().unwrap_or_default();
    let mut same_branch_best: Option<&str> = None;

    for raw_line in supported_drivers_output.lines() {
        let candidate = raw_line.trim();
        if !candidate.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
            continue;
        }
        if candidate == host {
            return NvproxyDriverMatch::Exact(candidate.to_owned());
        }
        if candidate.split('.').next() == Some(host_major) {
            same_branch_best = Some(candidate);
        }
    }

    if let Some(matched) = same_branch_best {
        NvproxyDriverMatch::SameBranchFallback {
            host_driver: host.to_owned(),
            matched_driver: matched.to_owned(),
        }
    } else {
        NvproxyDriverMatch::Unsupported {
            host_driver: host.to_owned(),
        }
    }
}

/// Probes `runsc nvproxy list-supported-drivers` on the local host and resolves `host_driver`.
#[must_use]
pub fn probe_runsc_nvproxy_driver_match(
    runsc_bin: &Path,
    host_driver: &str,
) -> Option<NvproxyDriverMatch> {
    let output = Command::new(runsc_bin)
        .args(["nvproxy", "list-supported-drivers"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Some(resolve_nvproxy_driver_match(host_driver, &stdout))
}

/// Rewrites host `/proc/driver/nvidia/params` content so `ModifyDeviceFiles: 0` is set,
/// matching `libnvidia-container`'s container initialization contract so `libcuda.so.1`
/// opens `/dev/nvidiactl` directly instead of invoking `nvidia-modprobe` (Issue #266).
#[must_use]
pub fn patch_nvidia_driver_params_no_modify(raw_params: &str) -> String {
    let mut out = String::new();
    let mut replaced = false;
    for line in raw_params.lines() {
        if line.starts_with("ModifyDeviceFiles:") {
            out.push_str("ModifyDeviceFiles: 0\n");
            replaced = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        out.push_str("ModifyDeviceFiles: 0\n");
    }
    out
}

/// One read-only host NVIDIA user-space driver library or tool bind-mounted
/// into a GPU sandbox (`libcuda.so.1`, `libnvidia-ml.so.1`, `nvidia-smi`, etc.)
/// so plain OCI images (`ubuntu:24.04`, `python`, `pytorch`) work out of the
/// box under standalone `runsc --nvproxy --nvproxy-docker=false` (Issue #279).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostNvidiaUserspaceMount {
    /// Canonical host file path (resolved past symlinks).
    pub source: PathBuf,
    /// Guest container absolute path (e.g. `/usr/lib/x86_64-linux-gnu/libcuda.so.1`).
    pub destination: String,
}

/// Core NVIDIA compute/utility shared library soname prefixes auto-mounted
/// read-only from the host when `nvproxy` allocates GPUs (Issue #279).
const NVIDIA_USERSPACE_LIB_PREFIXES: &[&str] = &[
    "libcuda.so",
    "libnvidia-ml.so",
    "libnvidia-ptxjitcompiler.so",
    "libnvidia-nvvm.so",
    "libnvidia-cfg.so",
    "libnvidia-gpucomp.so",
    "libnvidia-fatbinaryloader.so",
    "libnvidia-opencl.so",
];

const DEFAULT_HOST_NVIDIA_LIB_DIRS: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
    "/usr/lib64",
    "/lib/x86_64-linux-gnu",
    "/lib64",
];

const DEFAULT_HOST_NVIDIA_BIN_DIRS: &[&str] = &["/usr/bin", "/usr/local/bin"];

/// Discovers host NVIDIA user-space driver libraries (`libcuda.so*`,
/// `libnvidia-ml.so*`, `libnvidia-ptxjitcompiler.so*`, `libnvidia-nvvm.so*`,
/// `libnvidia-gpucomp.so*`, etc.) and `nvidia-smi` for read-only bind-mounting
/// into standalone GPU sandboxes (Issue #279).
///
/// Pure filesystem scan with explicit `lib_dirs` / `bin_dirs` so tests can
/// exercise discovery deterministically on any OS.
#[must_use]
pub fn discover_host_nvidia_userspace_mounts_in(
    lib_dirs: &[&Path],
    bin_dirs: &[&Path],
) -> Vec<HostNvidiaUserspaceMount> {
    let mut mounts: Vec<HostNvidiaUserspaceMount> = Vec::new();
    let mut seen_dests: BTreeSet<String> = BTreeSet::new();

    for dir in lib_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        for name in names {
            let matches_prefix = NVIDIA_USERSPACE_LIB_PREFIXES
                .iter()
                .any(|prefix| name == *prefix || name.starts_with(&format!("{prefix}.")));
            if !matches_prefix {
                continue;
            }
            let entry_path = dir.join(&name);
            let Ok(canonical) = fs::canonicalize(&entry_path) else {
                continue;
            };
            if !canonical.is_file() {
                continue;
            }
            let dest = dir.join(&name).display().to_string();
            if seen_dests.insert(dest.clone()) {
                mounts.push(HostNvidiaUserspaceMount {
                    source: canonical,
                    destination: dest,
                });
            }
        }
    }

    for dir in bin_dirs {
        let candidate = dir.join("nvidia-smi");
        if let Ok(canonical) = fs::canonicalize(&candidate)
            && canonical.is_file()
        {
            let dest = "/usr/bin/nvidia-smi".to_owned();
            if seen_dests.insert(dest.clone()) {
                mounts.push(HostNvidiaUserspaceMount {
                    source: canonical,
                    destination: dest,
                });
            }
            break;
        }
    }

    mounts
}

/// Host-resolved NVIDIA files and character-device metadata required by standalone
/// `runsc --nvproxy --nvproxy-docker=false` sandboxes (Issue #266 / `HW-GPU-1`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GVisorNvproxyHostSpec {
    /// Linux char device major number of host `/dev/nvidia-uvm` (dynamically assigned, e.g. 508 or 236).
    /// Defaults to `236` when `0`.
    pub nvidia_uvm_major: u32,
    /// Host `/proc/driver/nvidia` directory bind-mounted read-only into the sandbox.
    pub host_proc_nvidia_dir: Option<PathBuf>,
    /// Bundle-local patched copy of `/proc/driver/nvidia/params` with `ModifyDeviceFiles: 0`.
    pub patched_params_path: Option<PathBuf>,
    /// Bundle-local directory containing `initstate` (`"live\n"`), bind-mounted read-only to
    /// `/sys/module/nvidia` and `/sys/module/nvidia_uvm` so `libcuda.so.1` recognizes loaded modules.
    pub module_initstate_dir: Option<PathBuf>,
    /// Read-only host NVIDIA user-space driver libraries (`libcuda.so*`, `libnvidia-ml.so*`,
    /// `libnvidia-ptxjitcompiler.so*`, etc.) and `nvidia-smi` auto-mounted into the sandbox (#279).
    pub userspace_mounts: Vec<HostNvidiaUserspaceMount>,
}

pub(crate) fn probe_char_device_major(device_path: &Path) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        nix::sys::stat::stat(device_path)
            .ok()
            .and_then(|st| u32::try_from(nix::sys::stat::major(st.st_rdev)).ok())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = device_path;
        None
    }
}

/// Prepares bundle-local host `nvproxy` helper files (`nv-params-nomod` and `nv-sys-initstate/initstate`)
/// and probes the host `/dev/nvidia-uvm` major number when `allocated_gpus` is non-empty (Issue #266).
#[must_use]
pub fn prepare_nvproxy_host_spec_for_gpus(
    allocated_gpus: &[String],
    proc_nvidia_dir: &Path,
    uvm_device_path: &Path,
    bundle_dir: &Path,
) -> Option<GVisorNvproxyHostSpec> {
    if allocated_gpus.is_empty() {
        return None;
    }
    let raw_params = fs::read_to_string(proc_nvidia_dir.join("params")).ok()?;
    let patched_params_path = bundle_dir.join("nv-params-nomod");
    fs::write(
        &patched_params_path,
        patch_nvidia_driver_params_no_modify(&raw_params),
    )
    .ok()?;

    let initstate_dir = bundle_dir.join("nv-sys-initstate");
    fs::create_dir_all(&initstate_dir).ok()?;
    fs::write(initstate_dir.join("initstate"), "live\n").ok()?;

    let nvidia_uvm_major = probe_char_device_major(uvm_device_path).unwrap_or(236);
    let lib_dirs: Vec<&Path> = DEFAULT_HOST_NVIDIA_LIB_DIRS.iter().map(Path::new).collect();
    let bin_dirs: Vec<&Path> = DEFAULT_HOST_NVIDIA_BIN_DIRS.iter().map(Path::new).collect();
    let userspace_mounts = discover_host_nvidia_userspace_mounts_in(&lib_dirs, &bin_dirs);

    Some(GVisorNvproxyHostSpec {
        nvidia_uvm_major,
        host_proc_nvidia_dir: Some(proc_nvidia_dir.to_path_buf()),
        patched_params_path: Some(patched_params_path),
        module_initstate_dir: Some(initstate_dir),
        userspace_mounts,
    })
}

/// Builds the global CLI flags passed to `runsc` before its subcommand.
#[must_use]
pub fn build_runsc_base_args(
    state_dir: &Path,
    platform: GVisorPlatform,
    network_mode: GVisorNetworkMode,
    nvproxy: bool,
) -> Vec<String> {
    build_runsc_base_args_with_erofs(state_dir, platform, network_mode, nvproxy, false)
}

/// Builds the global CLI flags passed to `runsc`, optionally enabling
/// `--overlay2=root:self` for Sentry-native writable overlay backing over a
/// read-only in-Sentry EROFS rootfs (zero Gofer/LISAFS round-trips).
#[must_use]
pub fn build_runsc_base_args_with_erofs(
    state_dir: &Path,
    platform: GVisorPlatform,
    network_mode: GVisorNetworkMode,
    nvproxy: bool,
    erofs_overlay2_self: bool,
) -> Vec<String> {
    build_runsc_base_args_with_nvproxy_options(
        state_dir,
        platform,
        network_mode,
        nvproxy,
        erofs_overlay2_self,
        None,
        false,
    )
}

/// Builds the global CLI flags passed to `runsc` with optional EROFS overlay and
/// explicit `nvproxy` driver-version override flags (Issue #266).
#[must_use]
pub fn build_runsc_base_args_with_nvproxy_options(
    state_dir: &Path,
    platform: GVisorPlatform,
    network_mode: GVisorNetworkMode,
    nvproxy: bool,
    erofs_overlay2_self: bool,
    nvproxy_driver_version: Option<&str>,
    nvproxy_allow_unsupported_driver: bool,
) -> Vec<String> {
    let mut args = vec![
        "--root".to_owned(),
        state_dir.display().to_string(),
        format!("--platform={}", platform.as_str()),
        format!("--network={}", network_mode.as_str()),
    ];
    if erofs_overlay2_self {
        args.push("--overlay2=root:self".to_owned());
    }
    if nvproxy {
        args.push("--nvproxy".to_owned());
        args.push("--nvproxy-docker=false".to_owned());
        if let Some(driver_ver) = nvproxy_driver_version
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            args.push(format!("--nvproxy-driver-version={driver_ver}"));
        }
        if nvproxy_allow_unsupported_driver {
            args.push("--nvproxy-allow-unsupported-driver=true".to_owned());
        }
    }
    args
}

/// Extra runtime-resolved OCI overrides fed into [`build_gvisor_oci_spec_json_with_options`].
fn resolve_surplus_spec_overrides(
    surplus_partition: Option<&mabox_core::fsm::node::HostResourcePartition>,
    allocated_gpus_empty: bool,
    pinned_cpuset: Option<String>,
) -> (Option<String>, Option<u32>, Option<u32>) {
    let surplus_fence = if allocated_gpus_empty {
        surplus_partition
    } else {
        None
    };
    let cpuset_cpus = surplus_fence
        .map(|p| p.surplus_cpuset.clone())
        .or(pinned_cpuset);
    let cpu_weight = surplus_fence.map(|p| p.surplus_cpu_weight);
    let io_weight = surplus_fence.map(|p| p.surplus_io_weight);
    (cpuset_cpus, cpu_weight, io_weight)
}

#[derive(Clone, Debug, Default)]
pub struct GVisorSpecOverrides {
    /// OCI image metadata (`ENTRYPOINT`, `CMD`, `ENV`, `WORKDIR`, `USER`).
    pub oci_metadata: TemplateOciMetadata,
    /// Optional host rootfs directory (used to detect `/bin/sh` and resolve `/etc/passwd` users).
    pub rootfs_dir: Option<PathBuf>,
    /// Additional OCI mount entries (`Volume`, `Memory`, `Shadow`, etc.).
    pub extra_mounts: Vec<Value>,
    /// Additional environment variables (e.g. `mabox-proxy` `HTTP_PROXY`/`SSL_CERT_FILE`).
    pub extra_env: BTreeMap<String, String>,
    /// Optional pre-created Linux network namespace path (for `GVisorNetworkMode::Sandbox`).
    pub netns_path: Option<PathBuf>,
    /// Whether OCI `ENTRYPOINT`/`CMD` runs as PID 1 by default.
    pub run_oci_entrypoint: bool,
    /// Optional static Linux pause helper bind-mounted at `/.mabox/pause`.
    pub pause_bin: Option<PathBuf>,
    /// Mount rootfs strictly read-only when `true`.
    pub read_only_rootfs: bool,
    /// Host-managed VFS bind mounts served via `directfs` / `gofer` (ADR-015 §5).
    pub extra_vfs_binds: Vec<PreparedHostVfsBind>,
    /// Direct `lisafs` Unix domain socket mounts promoted when `runsc` supports
    /// external `lisafs` socket attachment (Issue #101).
    pub extra_lisafs_mounts: Vec<PreparedLisafsMount>,
    /// Optional SMT/NUMA pinned logical CPU list (`linux.resources.cpu.cpus`).
    pub cpuset_cpus: Option<String>,
    /// Optional NUMA memory node list (`linux.resources.cpu.mems`).
    pub cpuset_mems: Option<String>,
    /// Optional Linux `cgroup v2` `cpu.weight` (`1..=10000`) written via `linux.resources.unified`.
    pub cpu_weight: Option<u32>,
    /// Optional Linux `cgroup v2` `io.weight` (`1..=10000`, `"default <W>"`) via `linux.resources.unified`.
    pub io_weight: Option<u32>,
    /// Optional `cgroup v2` soft memory high watermark (`linux.resources.unified["memory.high"]`).
    pub memory_high_bytes: Option<u64>,
    /// Optional read-only `.erofs` image mounted natively inside the gVisor Sentry
    /// (`dev.gvisor.spec.rootfs.source`, `dev.gvisor.spec.rootfs.type=erofs`),
    /// bypassing Gofer/LISAFS completely for rootfs reads (Issue #91).
    pub erofs_rootfs_image: Option<PathBuf>,
    /// Optional Sentry EROFS overlay annotation value (e.g. `"memory"`),
    /// always injected when a writable EROFS rootfs is desired because modern
    /// `runsc` ignores `--overlay2=root:self` for EROFS rootfs annotations (`#292`).
    pub erofs_overlay_mode: Option<String>,
    /// Optional bounded `cgroup v2` `memory.swap.max` limit (`linux.resources.memory.swap`
    /// and `linux.resources.unified["memory.swap.max"]`) when host `zram` is active.
    pub memory_swap_max_bytes: Option<u64>,
    /// Optional host-resolved NVIDIA `nvproxy` device major and `/proc` + `/sys` bind mounts
    /// for standalone (`--nvproxy-docker=false`) GPU sandboxes (Issue #266).
    pub nvproxy_host_spec: Option<GVisorNvproxyHostSpec>,
    /// Optional host CUDA MPS pipe directory injected when `policy.gpu_mps` is set (Issue #273).
    pub cuda_mps_pipe_directory: Option<PathBuf>,
    /// Per-GPU host VRAM capacity in MiB used to compute proportional
    /// `CUDA_MPS_ACTIVE_THREAD_PERCENTAGE` (Issue #273).
    pub host_gpu_vram_mib: u32,
}

/// Generates a hardened OCI Runtime Spec v1.0.2 `config.json` document enforcing
/// ADR-014 sub-core CPU millicores, memory & PID limits, minimal capabilities,
/// and optional NVIDIA `--nvproxy` GPU exposure.
#[must_use]
pub fn build_oci_runtime_spec_json(
    sandbox_id: &str,
    spec: &SandboxSpec,
    policy: &SandboxPolicy,
    allocated_gpus: &[String],
    network_mode: GVisorNetworkMode,
    pids_limit: i64,
) -> Value {
    build_gvisor_oci_spec_json_with_options(
        sandbox_id,
        spec,
        policy,
        allocated_gpus,
        network_mode,
        pids_limit,
        &GVisorSpecOverrides::default(),
    )
}

/// Generates a hardened OCI Runtime Spec v1.0.2 `config.json` for gVisor with
/// host-managed VFS bind mounts (served via `gofer`) and optional Sentry
/// `/dev/fuse` device exposure for `RuntimeCapability::GuestFuse` (ADR-015 §5).
#[must_use]
pub fn build_oci_runtime_spec_json_with_mounts(
    sandbox_id: &str,
    spec: &SandboxSpec,
    policy: &SandboxPolicy,
    allocated_gpus: &[String],
    network_mode: GVisorNetworkMode,
    pids_limit: i64,
    extra_vfs_binds: &[PreparedHostVfsBind],
) -> Value {
    let overrides = GVisorSpecOverrides {
        extra_vfs_binds: extra_vfs_binds.to_vec(),
        ..GVisorSpecOverrides::default()
    };
    build_gvisor_oci_spec_json_with_options(
        sandbox_id,
        spec,
        policy,
        allocated_gpus,
        network_mode,
        pids_limit,
        &overrides,
    )
}

/// Generates a full OCI Runtime Spec v1.0.2 `config.json` for gVisor incorporating
/// parsed OCI image metadata (`ENTRYPOINT`/`CMD`/`ENV`/`WORKDIR`/`USER`),
/// `scratch`/`distroless`-safe PID 1 keepalive, `policy.mounts`, host-managed
/// VFS binds (ADR-015), `mabox-proxy` environment variables, NVIDIA `--nvproxy`
/// env, and optional `veth` `netns` attachment for `runsc --network=sandbox`.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build_gvisor_oci_spec_json_with_options(
    sandbox_id: &str,
    spec: &SandboxSpec,
    policy: &SandboxPolicy,
    allocated_gpus: &[String],
    network_mode: GVisorNetworkMode,
    pids_limit: i64,
    overrides: &GVisorSpecOverrides,
) -> Value {
    let cpu_millicores = effective_cpu_millicores(spec.vcpu_count, policy.cpu_millicores);
    // Exact Linux CFS quota: 1000m -> 100_000 / 100_000 (1.0 core),
    // 250m -> 25_000 / 100_000 (0.25 core).
    let cpu_quota_us = i64::from(cpu_millicores).saturating_mul(100);
    let memory_limit_bytes = u64::from(spec.memory_mib).saturating_mul(1024 * 1024);

    let cwd = policy
        .template_workdir
        .as_deref()
        .or(overrides.oci_metadata.working_dir.as_deref())
        .filter(|dir| dir.starts_with('/'))
        .unwrap_or("/");

    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    env_map.insert(
        "PATH".to_owned(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
    );
    env_map.insert("TERM".to_owned(), "xterm-256color".to_owned());
    // 1) Base OCI image ENV
    for (k, v) in &overrides.oci_metadata.env {
        env_map.insert(k.clone(), v.clone());
    }
    env_map.insert("MABOX_SANDBOX_ID".to_owned(), sandbox_id.to_owned());
    env_map.insert("MABOX_ISOLATION_CLASS".to_owned(), "user_kernel".to_owned());
    if let Some(service_port) = policy.labels.get("mabox.service_port") {
        env_map
            .entry("PORT".to_owned())
            .or_insert_with(|| service_port.clone());
    }
    // 2) Policy / template ENV overrides (plus explicit package cache defaults)
    for (k, v) in &policy.template_env {
        env_map.insert(k.clone(), v.clone());
    }
    for cache in &policy.resolved_package_caches {
        for (k, v) in &cache.env_defaults {
            env_map.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    // 3) Built-in mabox-proxy ENV (HTTP_PROXY/HTTPS_PROXY/SSL_CERT_FILE/...)
    for (k, v) in &overrides.extra_env {
        env_map.insert(k.clone(), v.clone());
    }
    // 4) Zero-trust: inject ONLY secret placeholders (real secret values remain in mabox-proxy).
    for secret in &policy.secrets {
        if !secret.env_name.is_empty() && !secret.placeholder.is_empty() {
            env_map.insert(secret.env_name.clone(), secret.placeholder.clone());
        }
    }
    if !allocated_gpus.is_empty() {
        env_map.insert(
            "NVIDIA_VISIBLE_DEVICES".to_owned(),
            allocated_gpus.join(","),
        );
        env_map
            .entry("NVIDIA_DRIVER_CAPABILITIES".to_owned())
            .or_insert_with(|| "compute,utility".to_owned());
        if policy.gpu_mps || overrides.cuda_mps_pipe_directory.is_some() {
            let mps_dir = overrides
                .cuda_mps_pipe_directory
                .as_deref()
                .unwrap_or_else(|| Path::new("/tmp/nvidia-mps"));
            env_map.insert(
                "CUDA_MPS_PIPE_DIRECTORY".to_owned(),
                mps_dir.display().to_string(),
            );
            let thread_pct = mabox_core::fsm::node::compute_mps_active_thread_percentage(
                policy.gpu_vram_mib,
                overrides.host_gpu_vram_mib,
            );
            env_map.insert(
                "CUDA_MPS_ACTIVE_THREAD_PERCENTAGE".to_owned(),
                thread_pct.to_string(),
            );
        }
        if let Some(nv_host) = &overrides.nvproxy_host_spec
            && !nv_host.userspace_mounts.is_empty()
        {
            let mut lib_dirs: Vec<String> = Vec::new();
            for m in &nv_host.userspace_mounts {
                if m.destination.contains(".so")
                    && let Some(parent) = Path::new(&m.destination).parent()
                {
                    let dir_str = parent.display().to_string();
                    if !dir_str.is_empty() {
                        lib_dirs.push(dir_str);
                    }
                }
            }
            if !lib_dirs.is_empty() {
                let entry = env_map.entry("LD_LIBRARY_PATH".to_owned()).or_default();
                for dir in lib_dirs {
                    if !entry.split(':').any(|existing| existing == dir) {
                        if !entry.is_empty() {
                            entry.push(':');
                        }
                        entry.push_str(&dir);
                    }
                }
            }
        }
    }
    let env_list: Vec<String> = env_map
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();

    let safe_caps = json!([
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_KILL",
        "CAP_SETGID",
        "CAP_SETUID",
        "CAP_SETPCAP",
        "CAP_NET_BIND_SERVICE",
        "CAP_AUDIT_WRITE"
    ]);

    let mut namespaces = vec![
        json!({ "type": "pid" }),
        json!({ "type": "ipc" }),
        json!({ "type": "uts" }),
        json!({ "type": "mount" }),
    ];
    if network_mode != GVisorNetworkMode::Host {
        if let Some(netns_path) = &overrides.netns_path {
            namespaces.push(json!({
                "type": "network",
                "path": netns_path.display().to_string()
            }));
        } else {
            namespaces.push(json!({ "type": "network" }));
        }
    }

    let mut mounts = vec![
        json!({ "destination": "/proc", "type": "proc", "source": "proc" }),
        json!({
            "destination": "/dev",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]
        }),
        json!({
            "destination": "/dev/pts",
            "type": "devpts",
            "source": "devpts",
            "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"]
        }),
        json!({
            "destination": "/dev/shm",
            "type": "tmpfs",
            "source": "shm",
            "options": [
                "nosuid",
                "noexec",
                "nodev",
                "mode=1777",
                policy.shm_size_bytes.map_or_else(
                    || "size=65536k".to_owned(),
                    |bytes| format!("size={bytes}")
                )
            ]
        }),
        json!({
            "destination": "/sys",
            "type": "sysfs",
            "source": "sysfs",
            "options": ["nosuid", "noexec", "nodev", "ro"]
        }),
    ];
    for vfs_bind in &overrides.extra_vfs_binds {
        let rw_flag = if vfs_bind.read_only { "ro" } else { "rw" };
        mounts.push(json!({
            "destination": vfs_bind.guest_mount_path,
            "type": "bind",
            "source": vfs_bind.host_dir.display().to_string(),
            "options": ["rbind", rw_flag, "nosuid", "nodev"]
        }));
    }

    let mut cpu_resources = json!({
        "quota": cpu_quota_us,
        "period": CFS_PERIOD_US
    });
    if let Some(cpus) = &overrides.cpuset_cpus {
        cpu_resources["cpus"] = json!(cpus);
    }
    if let Some(mems) = &overrides.cpuset_mems {
        cpu_resources["mems"] = json!(mems);
    }
    let mut memory_resources = json!({
        "limit": memory_limit_bytes
    });
    if let Some(swap_max_bytes) = overrides.memory_swap_max_bytes {
        memory_resources["swap"] = json!(memory_limit_bytes.saturating_add(swap_max_bytes));
    }
    let effective_pids_limit = policy
        .pids_limit
        .and_then(|v| i64::try_from(v).ok())
        .unwrap_or(pids_limit)
        .max(16);
    let mut resources = json!({
        "cpu": cpu_resources,
        "memory": memory_resources,
        "pids": {
            "limit": effective_pids_limit
        }
    });
    let mut unified = serde_json::Map::new();
    if let Some(high_bytes) = overrides.memory_high_bytes {
        unified.insert("memory.high".to_owned(), json!(high_bytes.to_string()));
    }
    if let Some(swap_max_bytes) = overrides.memory_swap_max_bytes {
        unified.insert(
            "memory.swap.max".to_owned(),
            json!(swap_max_bytes.to_string()),
        );
    }
    if let Some(cpu_weight) = overrides.cpu_weight {
        unified.insert(
            "cpu.weight".to_owned(),
            json!(cpu_weight.clamp(1, 10_000).to_string()),
        );
    }
    if let Some(io_weight) = overrides.io_weight {
        unified.insert(
            "io.weight".to_owned(),
            json!(format!("default {}", io_weight.clamp(1, 10_000))),
        );
    }
    if !unified.is_empty() {
        resources["unified"] = Value::Object(unified);
    }

    let mut masked_paths = vec![
        "/proc/acpi".to_owned(),
        "/proc/kcore".to_owned(),
        "/proc/keys".to_owned(),
        "/proc/latency_stats".to_owned(),
        "/proc/timer_list".to_owned(),
        "/proc/timer_stats".to_owned(),
        "/proc/sched_debug".to_owned(),
        "/proc/scsi".to_owned(),
        "/sys/firmware".to_owned(),
    ];
    let mut oci_devices: Vec<Value> = Vec::new();
    let mut resource_devices: Vec<Value> = Vec::new();

    if policy
        .isolation
        .required_capabilities
        .contains(&RuntimeCapability::GuestFuse)
    {
        oci_devices.push(json!({
            "path": "/dev/fuse",
            "type": "c",
            "major": 10,
            "minor": 229,
            "fileMode": 0o666,
            "uid": 0,
            "gid": 0
        }));
    }

    if !allocated_gpus.is_empty() {
        // Standalone `runsc --nvproxy --nvproxy-docker=false` contract verified on real
        // NVIDIA A10 + `gVisor release-20261207.4` (Issue #266 / HW-GPU-1):
        // 1. Mask `/usr/bin/nvidia-modprobe` so `libcuda.so.1` never attempts host modprobe.
        masked_paths.push("/usr/bin/nvidia-modprobe".to_owned());

        // 2. Expose `/dev/nvidiactl`, `/dev/nvidia<N>`, and `/dev/nvidia-uvm` in both
        //    `linux.devices` and `linux.resources.devices`.
        let uvm_major = overrides
            .nvproxy_host_spec
            .as_ref()
            .map(|s| s.nvidia_uvm_major)
            .filter(|&m| m > 0)
            .unwrap_or(236);
        let mut gpu_minors: Vec<u32> = allocated_gpus
            .iter()
            .enumerate()
            .map(|(idx, raw)| {
                raw.trim()
                    .trim_start_matches("gpu-")
                    .trim_start_matches("gpu")
                    .parse::<u32>()
                    .unwrap_or_else(|_| u32::try_from(idx).unwrap_or(0))
            })
            .collect();
        gpu_minors.sort_unstable();
        gpu_minors.dedup();

        resource_devices.push(json!({ "allow": false, "access": "rwm" }));
        resource_devices.push(json!({
            "allow": true, "type": "c", "major": 195, "minor": 255, "access": "rwm"
        }));
        oci_devices.push(json!({
            "path": "/dev/nvidiactl",
            "type": "c",
            "major": 195,
            "minor": 255,
            "fileMode": 0o666,
            "uid": 0,
            "gid": 0
        }));
        for minor in gpu_minors {
            resource_devices.push(json!({
                "allow": true, "type": "c", "major": 195, "minor": minor, "access": "rwm"
            }));
            oci_devices.push(json!({
                "path": format!("/dev/nvidia{minor}"),
                "type": "c",
                "major": 195,
                "minor": minor,
                "fileMode": 0o666,
                "uid": 0,
                "gid": 0
            }));
        }
        resource_devices.push(json!({
            "allow": true, "type": "c", "major": uvm_major, "minor": 0, "access": "rwm"
        }));
        oci_devices.push(json!({
            "path": "/dev/nvidia-uvm",
            "type": "c",
            "major": uvm_major,
            "minor": 0,
            "fileMode": 0o666,
            "uid": 0,
            "gid": 0
        }));

        // 3. Bind-mount host `/proc/driver/nvidia`, patched `ModifyDeviceFiles: 0` params,
        //    and `/sys/module/{nvidia,nvidia_uvm}/initstate` when prepared on the host.
        if let Some(nv_host) = &overrides.nvproxy_host_spec {
            if let Some(proc_dir) = &nv_host.host_proc_nvidia_dir {
                mounts.push(json!({
                    "destination": "/proc/driver/nvidia",
                    "type": "bind",
                    "source": proc_dir.display().to_string(),
                    "options": ["rbind", "ro"]
                }));
            }
            if let Some(params_path) = &nv_host.patched_params_path {
                mounts.push(json!({
                    "destination": "/proc/driver/nvidia/params",
                    "type": "bind",
                    "source": params_path.display().to_string(),
                    "options": ["rbind", "ro"]
                }));
            }
            if let Some(initstate_dir) = &nv_host.module_initstate_dir {
                let src = initstate_dir.display().to_string();
                mounts.push(json!({
                    "destination": "/sys/module/nvidia",
                    "type": "bind",
                    "source": src.clone(),
                    "options": ["rbind", "ro"]
                }));
                mounts.push(json!({
                    "destination": "/sys/module/nvidia_uvm",
                    "type": "bind",
                    "source": src,
                    "options": ["rbind", "ro"]
                }));
            }
            // 4. Bind-mount host NVIDIA user-space driver libraries (`libcuda.so*`,
            //    `libnvidia-ml.so*`, `libnvidia-ptxjitcompiler.so*`, `nvidia-smi`, etc.)
            //    read-only so plain OCI images find matching CUDA driver libraries (#279).
            for nv_mount in &nv_host.userspace_mounts {
                mounts.push(json!({
                    "destination": nv_mount.destination,
                    "type": "bind",
                    "source": nv_mount.source.display().to_string(),
                    "options": ["bind", "ro", "nosuid", "nodev"]
                }));
            }
        }
        if policy.gpu_mps || overrides.cuda_mps_pipe_directory.is_some() {
            let mps_dir = overrides
                .cuda_mps_pipe_directory
                .as_deref()
                .unwrap_or_else(|| Path::new("/tmp/nvidia-mps"));
            let mps_str = mps_dir.display().to_string();
            mounts.push(json!({
                "destination": mps_str,
                "type": "bind",
                "source": mps_dir.display().to_string(),
                "options": ["rbind", "rw", "nosuid", "nodev"]
            }));
        }
    }

    if !resource_devices.is_empty() {
        resources["devices"] = Value::Array(resource_devices);
    }

    let mut linux = json!({
        "resources": resources,
        "namespaces": namespaces,
        "maskedPaths": masked_paths,
        "readonlyPaths": [
            "/proc/asound",
            "/proc/bus",
            "/proc/fs",
            "/proc/irq",
            "/proc/sys",
            "/proc/sysrq-trigger"
        ]
    });
    if !oci_devices.is_empty() {
        linux["devices"] = Value::Array(oci_devices);
    }

    let (process_args, pause_mount) = resolve_gvisor_process_args(policy, overrides);
    if let Some(pm) = pause_mount {
        mounts.push(pm);
    }
    mounts.extend(overrides.extra_mounts.iter().cloned());

    let (uid, gid) = resolve_oci_user_uid_gid(
        overrides.oci_metadata.user.as_deref(),
        overrides.rootfs_dir.as_deref(),
    );

    let mut spec_doc = json!({
        "ociVersion": "1.0.2",
        "hostname": sandbox_id,
        "process": {
            "terminal": false,
            "user": { "uid": uid, "gid": gid },
            "args": process_args,
            "env": env_list,
            "cwd": cwd,
            "capabilities": {
                "bounding": safe_caps,
                "effective": safe_caps,
                "inheritable": safe_caps,
                "permitted": safe_caps
            },
            "noNewPrivileges": true
        },
        "root": {
            "path": "rootfs",
            "readonly": overrides.read_only_rootfs
        },
        "mounts": mounts,
        "linux": linux
    });
    if let Some(nofile) = policy.rlimit_nofile {
        spec_doc["process"]["rlimits"] = json!([
            {
                "type": "RLIMIT_NOFILE",
                "hard": nofile,
                "soft": nofile
            }
        ]);
    }
    let mut annotations = serde_json::Map::new();
    if !allocated_gpus.is_empty() {
        annotations.insert(GVISOR_NVPROXY_ANNOTATION.to_owned(), json!("true"));
    }
    let mut used_mount_hint_names = HashSet::new();
    for vfs_bind in &overrides.extra_vfs_binds {
        let hint_name =
            sanitize_gvisor_mount_hint_name(&vfs_bind.mount_name, &mut used_mount_hint_names);
        let rw_opt = if vfs_bind.read_only { "ro" } else { "rw" };
        // Upstream `runsc` `PodMountHints` (`runsc/boot/sentryapi/mount_hints.go`):
        // - `type=bind` + `share=shared` keeps `directfs` active while preventing
        //   sandbox-local `SelfOverlay`/`tmpfs` wrapping and ensuring remote OSS
        //   invalidations remain visible inside Sentry.
        annotations.insert(
            format!("dev.gvisor.spec.mount.{hint_name}.source"),
            json!(vfs_bind.host_dir.display().to_string()),
        );
        annotations.insert(
            format!("dev.gvisor.spec.mount.{hint_name}.type"),
            json!("bind"),
        );
        annotations.insert(
            format!("dev.gvisor.spec.mount.{hint_name}.share"),
            json!("shared"),
        );
        annotations.insert(
            format!("dev.gvisor.spec.mount.{hint_name}.options"),
            json!(format!("{rw_opt},nosuid,nodev")),
        );
    }
    for lisafs_mount in &overrides.extra_lisafs_mounts {
        let hint_name =
            sanitize_gvisor_mount_hint_name(&lisafs_mount.mount_name, &mut used_mount_hint_names);
        let rw_opt = if lisafs_mount.read_only { "ro" } else { "rw" };
        annotations.insert(
            format!("dev.mabox.vfs.lisafs.{hint_name}.socket"),
            json!(lisafs_mount.socket_path.display().to_string()),
        );
        annotations.insert(
            format!("dev.mabox.vfs.lisafs.{hint_name}.destination"),
            json!(lisafs_mount.guest_mount_path),
        );
        annotations.insert(
            format!("dev.mabox.vfs.lisafs.{hint_name}.mode"),
            json!(rw_opt),
        );
    }
    if let Some(erofs_image) = &overrides.erofs_rootfs_image {
        annotations.insert(
            GVISOR_EROFS_SOURCE_ANNOTATION.to_owned(),
            json!(erofs_image.display().to_string()),
        );
        annotations.insert(GVISOR_EROFS_TYPE_ANNOTATION.to_owned(), json!("erofs"));
        if !overrides.read_only_rootfs
            && let Some(overlay_mode) = &overrides.erofs_overlay_mode
        {
            annotations.insert(
                GVISOR_EROFS_OVERLAY_ANNOTATION.to_owned(),
                json!(overlay_mode),
            );
        }
    }
    if !annotations.is_empty() {
        spec_doc["annotations"] = Value::Object(annotations);
    }
    spec_doc
}

fn resolve_gvisor_process_args(
    policy: &SandboxPolicy,
    overrides: &GVisorSpecOverrides,
) -> (Vec<String>, Option<Value>) {
    // 1. Explicit service command override label (JSON array of strings).
    if let Some(raw_cmd) = policy.labels.get("mabox.service_cmd_json")
        && let Ok(parsed) = serde_json::from_str::<Vec<String>>(raw_cmd)
        && !parsed.is_empty()
    {
        return (parsed, None);
    }

    let mut oci_argv = Vec::new();
    oci_argv.extend(overrides.oci_metadata.entrypoint.iter().cloned());
    oci_argv.extend(overrides.oci_metadata.cmd.iter().cloned());

    let wants_service_entrypoint = overrides.run_oci_entrypoint
        || policy.labels.contains_key("mabox.service_id")
        || policy
            .labels
            .get("mabox.run_oci_entrypoint")
            .is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            });

    // 2. HTTP/GPU Serverless Service or explicit OCI entrypoint execution.
    if wants_service_entrypoint && !oci_argv.is_empty() {
        return (oci_argv, None);
    }

    // 3. Sandbox / CI keepalive: prefer a static pause binary when configured so
    //    `scratch` / `distroless` / `alpine` images without `/bin/sh` launch cleanly.
    //    Skip dynamically-linked host Linux ELF binaries (`PT_INTERP` present)
    //    that would fail with `ENOENT` inside musl/scratch containers.
    if let Some(pause_bin) = overrides.pause_bin.as_deref()
        && pause_bin.is_file()
        && !crate::crun::is_dynamically_linked_linux_elf(pause_bin)
    {
        let mount = json!({
            "destination": GVISOR_PAUSE_GUEST_PATH,
            "type": "bind",
            "source": pause_bin.display().to_string(),
            "options": ["bind", "ro", "nosuid", "nodev"]
        });
        return (vec![GVISOR_PAUSE_GUEST_PATH.to_owned()], Some(mount));
    }

    // 4. If rootfs lacks `/bin/sh` (e.g. distroless/scratch) and OCI specifies an
    //    ENTRYPOINT/CMD, run the OCI argv instead of failing on missing `/bin/sh`.
    let has_shell = overrides
        .rootfs_dir
        .as_deref()
        .is_none_or(|dir| dir.join("bin/sh").exists());
    if !has_shell && !oci_argv.is_empty() {
        return (oci_argv, None);
    }

    (
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "trap 'exit 0' TERM INT; while :; do sleep 3600; done".to_owned(),
        ],
        None,
    )
}

/// Resolves `guest_path` strictly inside `rootfs_dir`, rejecting NUL bytes,
/// relative paths, and any symlink or `..` traversal escaping `rootfs_dir`.
///
/// # Errors
///
/// Returns [`GVisorRuntimeError::Fs`] when the path is malformed or escapes
/// `rootfs_dir`.
pub fn resolve_confined_rootfs_path(
    rootfs_dir: &Path,
    guest_path: &str,
    allow_missing_tail: bool,
) -> Result<PathBuf, GVisorRuntimeError> {
    if guest_path.is_empty() || !guest_path.starts_with('/') || guest_path.as_bytes().contains(&0) {
        return Err(GVisorRuntimeError::Fs(format!(
            "sandbox path must be a clean absolute path: {guest_path:?}"
        )));
    }
    let canonical_root = fs::canonicalize(rootfs_dir).map_err(|err| {
        GVisorRuntimeError::Fs(format!(
            "cannot canonicalize rootfs {}: {err}",
            rootfs_dir.display()
        ))
    })?;

    let mut clean_segments: Vec<String> = Vec::new();
    for comp in Path::new(guest_path).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                clean_segments.pop();
            }
            Component::Normal(seg) => {
                clean_segments.push(seg.to_string_lossy().into_owned());
            }
            Component::Prefix(_) => {
                return Err(GVisorRuntimeError::Fs(format!(
                    "unsupported path prefix in {guest_path:?}"
                )));
            }
        }
    }

    let mut current = canonical_root.clone();
    for (idx, seg) in clean_segments.iter().enumerate() {
        let next = current.join(seg);
        if next.exists() || fs::symlink_metadata(&next).is_ok() {
            let resolved = fs::canonicalize(&next).map_err(|err| {
                GVisorRuntimeError::Fs(format!(
                    "cannot resolve {guest_path:?} component {seg:?}: {err}"
                ))
            })?;
            if !resolved.starts_with(&canonical_root) {
                return Err(GVisorRuntimeError::Fs(format!(
                    "path {guest_path:?} escapes sandbox rootfs via symlink"
                )));
            }
            current = resolved;
        } else if allow_missing_tail {
            // Append remaining clean lexical segments under the verified canonical parent.
            for tail in &clean_segments[idx..] {
                current.push(tail);
            }
            if !current.starts_with(&canonical_root) {
                return Err(GVisorRuntimeError::Fs(format!(
                    "path {guest_path:?} escapes sandbox rootfs"
                )));
            }
            return Ok(current);
        } else {
            return Err(GVisorRuntimeError::Fs(format!(
                "No such file or directory: {guest_path}"
            )));
        }
    }

    Ok(current)
}

/// Lock-free concurrent handle for executing commands and root-confined host FS
/// RPCs against a live [`GVisorRuntime`] sandbox without holding the shard lock.
#[derive(Clone, Debug)]
pub struct GVisorExecHandle {
    sandbox_id: String,
    runsc_bin: PathBuf,
    state_dir: PathBuf,
    platform: GVisorPlatform,
    network_mode: GVisorNetworkMode,
    nvproxy: bool,
    rootfs_dir: PathBuf,
    active_execs: Arc<Mutex<HashMap<String, GVisorActiveExec>>>,
    vfs_manager: Option<Arc<SandboxVfsManager>>,
}

struct GVisorExecGuard {
    active_execs: Arc<Mutex<HashMap<String, GVisorActiveExec>>>,
    key: String,
}

impl Drop for GVisorExecGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active_execs.lock() {
            guard.remove(&self.key);
        }
    }
}

impl GVisorExecHandle {
    /// Executes one command inside the gVisor container via `runsc exec`.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError`] when `runsc exec` fails to spawn or complete.
    pub fn exec(&self, request: &ExecRequest) -> Result<GuestExecResult, GVisorRuntimeError> {
        let mut noop = |_: GuestOutputStream, _: &[u8]| {};
        self.exec_streaming(request, None, &mut noop)
    }

    /// Executes one command inside the gVisor container with live stdout/stderr
    /// chunk callbacks and active-process tracking.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError`] when spawning or waiting fails.
    pub fn exec_streaming(
        &self,
        request: &ExecRequest,
        exec_id: Option<&str>,
        on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
    ) -> Result<GuestExecResult, GVisorRuntimeError> {
        let mut cmd = Command::new(&self.runsc_bin);
        for arg in build_runsc_base_args(
            &self.state_dir,
            self.platform,
            self.network_mode,
            self.nvproxy,
        ) {
            cmd.arg(arg);
        }
        cmd.arg("exec");
        if let Some(cwd) = &request.cwd {
            cmd.arg("--cwd").arg(cwd);
        }
        for (k, v) in &request.env {
            cmd.arg("--env").arg(format!("{k}={v}"));
        }
        cmd.arg(&self.sandbox_id)
            .arg(&request.program)
            .args(&request.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = cmd.spawn()?;
        let pid = child.id();
        let key = exec_id.map_or_else(|| format!("req:{}", request.request_id), ToOwned::to_owned);
        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        {
            let mut guard = self
                .active_execs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.insert(
                key.clone(),
                GVisorActiveExec {
                    request_id: request.request_id,
                    exec_id: exec_id.map(ToOwned::to_owned),
                    pid,
                    program: request.program.clone(),
                    started_unix_ms,
                },
            );
        }
        let _guard = GVisorExecGuard {
            active_execs: Arc::clone(&self.active_execs),
            key,
        };

        let result = stream_child_output(child, on_chunk)?;
        Ok(result)
    }

    /// Sends a POSIX signal to an active `runsc exec` process.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError`] on signal dispatch failure.
    pub fn signal_exec(
        &self,
        target_request_id: Option<u64>,
        exec_id: Option<&str>,
        signal: ExecSignal,
    ) -> Result<GuestExecSignalResult, GVisorRuntimeError> {
        let target_pid = {
            let guard = self
                .active_execs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(eid) = exec_id {
                guard.get(eid).map(|e| e.pid)
            } else {
                target_request_id
                    .and_then(|rid| guard.values().find(|e| e.request_id == rid).map(|e| e.pid))
            }
        };
        let Some(pid) = target_pid else {
            return Ok(GuestExecSignalResult {
                delivered: false,
                pid: None,
            });
        };
        #[cfg(unix)]
        {
            let sig = match signal {
                ExecSignal::Interrupt => nix::sys::signal::Signal::SIGINT,
                ExecSignal::Terminate => nix::sys::signal::Signal::SIGTERM,
                ExecSignal::Kill => nix::sys::signal::Signal::SIGKILL,
                ExecSignal::Hangup => nix::sys::signal::Signal::SIGHUP,
                ExecSignal::Quit => nix::sys::signal::Signal::SIGQUIT,
                ExecSignal::Usr1 => nix::sys::signal::Signal::SIGUSR1,
                ExecSignal::Usr2 => nix::sys::signal::Signal::SIGUSR2,
            };
            let raw_pid = i32::try_from(pid).unwrap_or(i32::MAX);
            let delivered =
                nix::sys::signal::kill(nix::unistd::Pid::from_raw(raw_pid), sig).is_ok();
            Ok(GuestExecSignalResult {
                delivered,
                pid: delivered.then_some(pid),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = (pid, signal);
            Ok(GuestExecSignalResult {
                delivered: false,
                pid: None,
            })
        }
    }

    /// Lists active `runsc exec` processes currently running in this sandbox.
    ///
    /// # Errors
    ///
    /// Never fails; returns an ordered list of tracked active processes.
    pub fn list_processes(&self) -> Result<Vec<ActiveExecProcess>, GVisorRuntimeError> {
        let guard = self
            .active_execs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<ActiveExecProcess> = guard
            .values()
            .map(|entry| ActiveExecProcess {
                request_id: entry.request_id,
                exec_id: entry.exec_id.clone(),
                pid: entry.pid,
                program: entry.program.clone(),
                started_unix_ms: entry.started_unix_ms,
            })
            .collect();
        out.sort_by_key(|p| p.started_unix_ms);
        Ok(out)
    }

    /// Reads binary bytes from a file inside the sandbox `rootfs/` without spawning a shell.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::Fs`] on invalid, escaping, or missing paths.
    pub fn read_file(
        &self,
        path: &str,
        max_bytes: Option<u64>,
    ) -> Result<GuestFileData, GVisorRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) = mgr.resolve_mount_for_path(&self.sandbox_id, path)
        {
            let (data, truncated) = engine
                .direct_read_file(&rel_path, max_bytes)
                .map_err(|err| GVisorRuntimeError::Fs(err.to_string()))?;
            return Ok(GuestFileData { data, truncated });
        }
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, path, false)?;
        let mut file = fs::File::open(&host_path)
            .map_err(|err| GVisorRuntimeError::Fs(format!("failed to open {path:?}: {err}")))?;
        let meta = file.metadata()?;
        let limit = max_bytes.unwrap_or(u64::MAX);
        let truncated = meta.len() > limit;
        let to_read = usize::try_from(meta.len().min(limit)).unwrap_or(usize::MAX);
        let mut data = Vec::with_capacity(to_read.min(1024 * 1024));
        file.by_ref().take(limit).read_to_end(&mut data)?;
        Ok(GuestFileData { data, truncated })
    }

    /// Writes binary bytes directly into the sandbox `rootfs/`.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::Fs`] on invalid/escaping paths or missing parents.
    pub fn write_file(
        &self,
        path: &str,
        data: Vec<u8>,
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, GVisorRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) = mgr.resolve_mount_for_path(&self.sandbox_id, path)
        {
            return engine
                .direct_write_file(&rel_path, &data, create_parents)
                .map_err(|err| GVisorRuntimeError::Fs(err.to_string()));
        }
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, path, true)?;
        let canonical_root = fs::canonicalize(&self.rootfs_dir)?;
        if host_path == canonical_root {
            return Err(GVisorRuntimeError::Fs("cannot write to /".to_owned()));
        }
        if let Some(parent) = host_path.parent() {
            if !parent.exists() {
                if create_parents {
                    fs::create_dir_all(parent)?;
                } else {
                    return Err(GVisorRuntimeError::Fs(format!(
                        "parent directory does not exist for {path:?}"
                    )));
                }
            }
            let canonical_parent = fs::canonicalize(parent)?;
            if !canonical_parent.starts_with(&canonical_root) {
                return Err(GVisorRuntimeError::Fs(format!(
                    "parent directory for {path:?} escapes sandbox rootfs"
                )));
            }
        }
        let written = u64::try_from(data.len()).unwrap_or(u64::MAX);
        fs::write(&host_path, data)?;
        #[cfg(unix)]
        if let Some(raw_mode) = mode {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&host_path, fs::Permissions::from_mode(raw_mode & 0o7777))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        Ok(written)
    }

    /// Queries metadata for a path inside the sandbox `rootfs/`.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::Fs`] when the path is malformed or escapes rootfs.
    pub fn stat_path(&self, path: &str) -> Result<GuestPathStat, GVisorRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) = mgr.resolve_mount_for_path(&self.sandbox_id, path)
        {
            return match engine.getattr_by_path(&rel_path) {
                Ok(attr) => Ok(GuestPathStat {
                    exists: true,
                    is_dir: attr.is_dir,
                    is_file: !attr.is_dir,
                    size_bytes: attr.size,
                    mode: attr.mode,
                }),
                Err(VfsError::NotFound(_)) => Ok(GuestPathStat::default()),
                Err(err) => Err(GVisorRuntimeError::Fs(err.to_string())),
            };
        }
        let host_path = match resolve_confined_rootfs_path(&self.rootfs_dir, path, false) {
            Ok(p) => p,
            Err(GVisorRuntimeError::Fs(msg)) if msg.starts_with("No such file") => {
                return Ok(GuestPathStat {
                    exists: false,
                    is_dir: false,
                    is_file: false,
                    size_bytes: 0,
                    mode: 0,
                });
            }
            Err(err) => return Err(err),
        };
        let meta = fs::metadata(&host_path)?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt as _;
            meta.permissions().mode()
        };
        #[cfg(not(unix))]
        let mode = if meta.is_dir() { 0o040_755 } else { 0o100_644 };
        Ok(GuestPathStat {
            exists: true,
            is_dir: meta.is_dir(),
            is_file: meta.is_file(),
            size_bytes: if meta.is_file() { meta.len() } else { 0 },
            mode,
        })
    }

    /// Lists entries inside a directory in the sandbox `rootfs/`.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::Fs`] if the directory does not exist or escapes rootfs.
    pub fn list_dir(&self, path: &str) -> Result<Vec<GuestDirEntry>, GVisorRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) = mgr.resolve_mount_for_path(&self.sandbox_id, path)
        {
            let entries = engine
                .readdir_by_path(&rel_path)
                .map_err(|err| GVisorRuntimeError::Fs(err.to_string()))?;
            return Ok(entries
                .into_iter()
                .map(|e| GuestDirEntry {
                    name: e.name,
                    is_dir: e.is_dir,
                    is_file: !e.is_dir,
                    size_bytes: e.size_bytes,
                    mode: e.mode,
                })
                .collect());
        }
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, path, false)?;
        if !host_path.is_dir() {
            return Err(GVisorRuntimeError::Fs(format!(
                "path is not a directory: {path:?}"
            )));
        }
        let mut entries = Vec::new();
        for item in fs::read_dir(&host_path)? {
            let item = item?;
            let meta = fs::symlink_metadata(item.path())?;
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt as _;
                meta.permissions().mode()
            };
            #[cfg(not(unix))]
            let mode = if meta.is_dir() { 0o040_755 } else { 0o100_644 };
            entries.push(GuestDirEntry {
                name: item.file_name().to_string_lossy().into_owned(),
                is_dir: meta.is_dir(),
                is_file: meta.is_file(),
                size_bytes: if meta.is_file() { meta.len() } else { 0 },
                mode,
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    /// Streams a `tar` archive of a sandbox file or directory to `on_chunk`.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError`] when archiving or streaming fails.
    pub fn archive_download(
        &self,
        path: &str,
        max_bytes: Option<u64>,
        on_chunk: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<GuestArchiveStats, GVisorRuntimeError> {
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, path, false)?;
        let limit = max_bytes
            .unwrap_or(DEFAULT_MAX_ARCHIVE_BYTES)
            .min(DEFAULT_MAX_ARCHIVE_BYTES);
        let mut entries = 0_u64;
        let writer = ChunkedTarWriter::new(limit, on_chunk);
        let mut builder = tar::Builder::new(writer);
        let build_res: Result<(), GVisorRuntimeError> = (|| {
            if host_path.is_file() {
                let name = host_path
                    .file_name()
                    .map_or_else(|| "file".to_owned(), |n| n.to_string_lossy().into_owned());
                builder.append_path_with_name(&host_path, name)?;
                entries = 1;
            } else if host_path.is_dir() {
                entries = append_dir_to_tar(&mut builder, &host_path, Path::new(""))?;
            }
            builder.finish()?;
            Ok(())
        })();
        match build_res {
            Ok(()) => {
                let writer = builder.into_inner()?;
                let total_bytes = writer.finish()?;
                Ok(GuestArchiveStats {
                    total_bytes,
                    entries,
                })
            }
            Err(err) => {
                if builder.get_ref().exceeded_limit() {
                    let observed = builder.get_ref().total_bytes();
                    return Err(GVisorRuntimeError::Fs(format!(
                        "archive exceeds max_bytes limit ({observed} > {limit})"
                    )));
                }
                Err(err)
            }
        }
    }

    /// Streams a `tar` archive upload into `dest_dir` inside the sandbox `rootfs/`.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError`] on zip-slip path traversal or extraction failure.
    pub fn archive_upload(
        &self,
        dest_dir: &str,
        create_parents: bool,
        max_bytes: Option<u64>,
        reader: &mut dyn io::Read,
    ) -> Result<GuestArchiveStats, GVisorRuntimeError> {
        let host_dest = resolve_confined_rootfs_path(&self.rootfs_dir, dest_dir, create_parents)?;
        if !host_dest.exists() {
            if create_parents {
                fs::create_dir_all(&host_dest)?;
            } else {
                return Err(GVisorRuntimeError::Fs(format!(
                    "destination directory does not exist: {dest_dir:?}"
                )));
            }
        }
        let limit = max_bytes
            .unwrap_or(DEFAULT_MAX_ARCHIVE_BYTES)
            .min(DEFAULT_MAX_ARCHIVE_BYTES);
        let mut raw = Vec::new();
        reader.take(limit.saturating_add(1)).read_to_end(&mut raw)?;
        let total_bytes = u64::try_from(raw.len()).unwrap_or(u64::MAX);
        if total_bytes > limit {
            return Err(GVisorRuntimeError::Fs(format!(
                "uploaded archive exceeds max_bytes limit ({total_bytes} > {limit})"
            )));
        }
        let canonical_dest = fs::canonicalize(&host_dest)?;
        let mut archive = tar::Archive::new(raw.as_slice());
        let mut entries = 0_u64;
        for entry_res in archive.entries()? {
            let mut entry = entry_res?;
            let rel = entry.path()?.into_owned();
            let mut rel_parts: Vec<String> = Vec::new();
            for comp in rel.components() {
                match comp {
                    Component::CurDir => {}
                    Component::Normal(seg) => rel_parts.push(seg.to_string_lossy().into_owned()),
                    Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                        return Err(GVisorRuntimeError::Fs(format!(
                            "archive entry escapes destination: {}",
                            rel.display()
                        )));
                    }
                }
            }
            if rel_parts.is_empty() {
                continue;
            }
            let rel_abs = format!("/{}", rel_parts.join("/"));
            // Enforce full symlink confinement under `canonical_dest` on EVERY tar
            // entry so tenant-created symlinks inside the sandbox rootfs can never
            // redirect `archive_upload` writes onto the host filesystem.
            let target = resolve_confined_rootfs_path(&canonical_dest, &rel_abs, true)?;
            if entry.header().entry_type().is_dir() {
                if fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(GVisorRuntimeError::Fs(format!(
                        "archive entry collides with symlink: {}",
                        rel.display()
                    )));
                }
                fs::create_dir_all(&target)?;
            } else if entry.header().entry_type().is_file() {
                if fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(GVisorRuntimeError::Fs(format!(
                        "archive entry collides with symlink: {}",
                        rel.display()
                    )));
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut data = Vec::new();
                entry.read_to_end(&mut data)?;
                fs::write(&target, &data)?;
            }
            entries = entries.saturating_add(1);
        }
        Ok(GuestArchiveStats {
            total_bytes,
            entries,
        })
    }
}

#[cfg(unix)]
fn set_pipe_nonblocking<F: std::os::fd::AsFd>(fd: &F) -> io::Result<()> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    let flags = fcntl(fd, FcntlArg::F_GETFL).map_err(io::Error::from)?;
    let updated = OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK;
    fcntl(fd, FcntlArg::F_SETFL(updated)).map_err(io::Error::from)?;
    Ok(())
}

#[cfg(unix)]
fn poll_pipes_retry(fds: &mut [nix::poll::PollFd<'_>]) -> io::Result<()> {
    loop {
        match nix::poll::poll(fds, nix::poll::PollTimeout::NONE) {
            Ok(_) => return Ok(()),
            Err(nix::errno::Errno::EINTR) => {}
            Err(err) => return Err(io::Error::from(err)),
        }
    }
}

#[cfg(unix)]
fn drain_nonblocking_pipe<R: io::Read>(
    pipe: &mut Option<R>,
    stream: GuestOutputStream,
    scratch: &mut [u8],
    dst_buf: &mut Vec<u8>,
    on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
) {
    while let Some(reader) = pipe.as_mut() {
        match reader.read(scratch) {
            Ok(0) => {
                *pipe = None;
                break;
            }
            Ok(n) => {
                on_chunk(stream, &scratch[..n]);
                dst_buf.extend_from_slice(&scratch[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                *pipe = None;
                break;
            }
        }
    }
}

#[cfg(unix)]
fn drain_child_pipes(
    mut stdout_pipe: Option<std::process::ChildStdout>,
    mut stderr_pipe: Option<std::process::ChildStderr>,
    stdout_buf: &mut Vec<u8>,
    stderr_buf: &mut Vec<u8>,
    on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
) -> io::Result<()> {
    use std::os::fd::AsFd;

    use nix::poll::{PollFd, PollFlags};

    if let Some(ref out) = stdout_pipe {
        set_pipe_nonblocking(out)?;
    }
    if let Some(ref err) = stderr_pipe {
        set_pipe_nonblocking(err)?;
    }
    let mut scratch = [0_u8; 8192];
    loop {
        let (out_ready, err_ready) = match (stdout_pipe.as_ref(), stderr_pipe.as_ref()) {
            (Some(out), Some(err)) => {
                let mut fds = [
                    PollFd::new(out.as_fd(), PollFlags::POLLIN),
                    PollFd::new(err.as_fd(), PollFlags::POLLIN),
                ];
                poll_pipes_retry(&mut fds)?;
                (
                    fds[0].revents().is_some_and(|r| !r.is_empty()),
                    fds[1].revents().is_some_and(|r| !r.is_empty()),
                )
            }
            (Some(out), None) => {
                let mut fds = [PollFd::new(out.as_fd(), PollFlags::POLLIN)];
                poll_pipes_retry(&mut fds)?;
                (fds[0].revents().is_some_and(|r| !r.is_empty()), false)
            }
            (None, Some(err)) => {
                let mut fds = [PollFd::new(err.as_fd(), PollFlags::POLLIN)];
                poll_pipes_retry(&mut fds)?;
                (false, fds[0].revents().is_some_and(|r| !r.is_empty()))
            }
            (None, None) => break,
        };
        if out_ready {
            drain_nonblocking_pipe(
                &mut stdout_pipe,
                GuestOutputStream::Stdout,
                &mut scratch,
                stdout_buf,
                on_chunk,
            );
        }
        if err_ready {
            drain_nonblocking_pipe(
                &mut stderr_pipe,
                GuestOutputStream::Stderr,
                &mut scratch,
                stderr_buf,
                on_chunk,
            );
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn drain_child_pipes(
    mut stdout_pipe: Option<std::process::ChildStdout>,
    mut stderr_pipe: Option<std::process::ChildStderr>,
    stdout_buf: &mut Vec<u8>,
    stderr_buf: &mut Vec<u8>,
    on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
) -> io::Result<()> {
    let (tx, rx) = std::sync::mpsc::channel::<(GuestOutputStream, Vec<u8>)>();
    std::thread::scope(|scope| {
        if let Some(mut reader) = stdout_pipe.take() {
            let tx_out = tx.clone();
            scope.spawn(move || {
                let mut chunk = [0_u8; 8192];
                while let Ok(n) = reader.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    if tx_out
                        .send((GuestOutputStream::Stdout, chunk[..n].to_vec()))
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
        if let Some(mut reader) = stderr_pipe.take() {
            let tx_err = tx.clone();
            scope.spawn(move || {
                let mut chunk = [0_u8; 8192];
                while let Ok(n) = reader.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    if tx_err
                        .send((GuestOutputStream::Stderr, chunk[..n].to_vec()))
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
        drop(tx);
        for (stream, data) in rx {
            on_chunk(stream, &data);
            match stream {
                GuestOutputStream::Stdout => stdout_buf.extend_from_slice(&data),
                GuestOutputStream::Stderr => stderr_buf.extend_from_slice(&data),
            }
        }
    });
    Ok(())
}

pub(crate) fn stream_child_output(
    mut child: std::process::Child,
    on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
) -> io::Result<GuestExecResult> {
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();

    drain_child_pipes(
        stdout_pipe,
        stderr_pipe,
        &mut stdout_buf,
        &mut stderr_buf,
        on_chunk,
    )?;

    let status = child.wait()?;
    Ok(GuestExecResult {
        stdout: stdout_buf,
        stderr: stderr_buf,
        exit_code: status.code().unwrap_or(-1),
    })
}

fn strip_gvisor_filestore_artifacts(rootfs_dir: &Path) {
    let Ok(entries) = fs::read_dir(rootfs_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with(".gvisor.filestore") {
            let path = entry.path();
            if path.is_dir() {
                let _ = fs::remove_dir_all(&path);
            } else {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

fn append_dir_to_tar<W: io::Write>(
    builder: &mut tar::Builder<W>,
    dir: &Path,
    prefix: &Path,
) -> Result<u64, GVisorRuntimeError> {
    append_dir_to_tar_filtered(builder, dir, prefix, &is_gvisor_filestore_entry)
}

fn append_dir_to_tar_filtered<W: io::Write, F: Fn(&std::ffi::OsStr) -> bool>(
    builder: &mut tar::Builder<W>,
    dir: &Path,
    prefix: &Path,
    skip_entry: &F,
) -> Result<u64, GVisorRuntimeError> {
    let mut count = 0_u64;
    let mut items: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    items.sort();
    for path in items {
        let Some(name) = path.file_name() else {
            continue;
        };
        if skip_entry(name) {
            continue;
        }
        let rel = prefix.join(name);
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            builder.append_dir(&rel, &path)?;
            count = count.saturating_add(1);
            count = count.saturating_add(append_dir_to_tar_filtered(
                builder, &path, &rel, skip_entry,
            )?);
        } else if meta.file_type().is_file() {
            builder.append_path_with_name(&path, &rel)?;
            count = count.saturating_add(1);
        } else if meta.file_type().is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&path)?;
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                builder.append_link(&mut header, &rel, &target)?;
                count = count.saturating_add(1);
            }
        }
    }
    Ok(count)
}

/// Estimates actual physical disk bytes allocated by regular files under `dir`
/// (using `st_blocks * 512` on Unix so sparse holes are not over-counted),
/// returning `(non_filestore_bytes, filestore_bytes)`.
fn estimate_gvisor_dir_allocated_bytes(dir: &Path) -> (u64, u64) {
    fn walk(path: &Path, normal: &mut u64, filestore: &mut u64) {
        let Ok(entries) = fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_dir() {
                walk(&entry_path, normal, filestore);
            } else if ft.is_file() {
                #[cfg(unix)]
                let phys = {
                    use std::os::unix::fs::MetadataExt;
                    meta.blocks().saturating_mul(512).min(meta.len())
                };
                #[cfg(not(unix))]
                let phys = meta.len();
                if is_gvisor_filestore_entry(&entry.file_name()) {
                    *filestore = filestore.saturating_add(phys);
                } else {
                    *normal = normal.saturating_add(phys);
                }
            }
        }
    }
    let mut normal = 0_u64;
    let mut filestore = 0_u64;
    walk(dir, &mut normal, &mut filestore);
    (normal, filestore)
}

struct ResolvedGVisorImage {
    rootfs_dir: PathBuf,
    oci_metadata: TemplateOciMetadata,
}

#[derive(Default)]
struct StartedGVisorProxy {
    handle: Option<ProxyServerHandle>,
    env: BTreeMap<String, String>,
    port: Option<u16>,
    transparent_ports: Option<crate::engine_kit::TransparentEgressPorts>,
}

#[derive(Default)]
struct PreparedGVisorNetwork {
    network: Option<VethSlotAttachment>,
    proxy_handle: Option<ProxyServerHandle>,
    proxy_env: BTreeMap<String, String>,
}

struct PreparedGVisorBundle {
    bundle_dir: PathBuf,
    rootfs_dir: PathBuf,
    image_ref: String,
    owns_bundle: bool,
    overlay_mounted: bool,
    erofs_rootfs: Option<GVisorErofsAttachment>,
    vfs_transport_mode: GVisorVfsTransportMode,
    lisafs_mounts: Vec<PreparedLisafsMount>,
    effective_network_mode: GVisorNetworkMode,
    network: Option<VethSlotAttachment>,
    proxy_handle: Option<ProxyServerHandle>,
    pinned_cpus: Option<PinnedEngineCpus>,
}

/// Production [`RuntimeControl`] implementation backed by gVisor `runsc`
/// (`IsolationClass::UserKernel`, supporting arbitrary OCI images, native
/// in-Sentry EROFS read-only rootfs, `overlayfs`, pooled `veth`+single-table
/// `nftables` IMDS-blocked networking, built-in `mabox-proxy`, HTTP/GPU
/// Serverless `DirectTcp` ingress, sub-core millicores, SMT/NUMA CPU pinning,
/// Track A reattach, async CAS checkpoints, and `--nvproxy` GPU).
#[derive(Debug)]
pub struct GVisorRuntime {
    config: GVisorRuntimeConfig,
    storage: LayerStore,
    platform: Arc<EnginePlatform>,
    erofs_caps: OnceLock<RunscErofsCapabilities>,
    vfs_transport_mode: OnceLock<GVisorVfsTransportMode>,
    sandboxes: HashMap<SandboxId, GVisorRecord>,
    /// Cached per-sandbox `cgroup v2` directories so periodic reclaim never
    /// spawns `runsc state` subprocesses every 2s while holding shard locks (Issue #145).
    cgroup_dir_cache: Mutex<HashMap<String, PathBuf>>,
    /// GPU-checkpointed sandboxes that were evicted after `cuda-checkpoint` +
    /// `runsc checkpoint` so their physical GPU slots are held at zero while
    /// `Paused` (scale-to-zero, #93).
    evicted_paused: HashMap<SandboxId, EvictedPausedGVisorRecord>,
    used_cpu_millicores: u64,
    used_memory_mib: u64,
    allocated_gpu_devices: Arc<Mutex<BTreeSet<String>>>,
    allocated_gpu_vram_mib: Arc<Mutex<BTreeMap<String, u32>>>,
    last_telemetry: HashMap<SandboxId, SandboxTelemetrySnapshot>,
    last_checkpoint_upload_pending: HashMap<SandboxId, bool>,
    secret_resolver: crate::secret_resolver::SecretResolver,
    shared_posix_volumes: Arc<crate::shared_posix::SharedPosixVolumeManager>,
}

impl GVisorRuntime {
    /// Returns the `runsc` binary path configured for this runtime.
    #[must_use]
    pub fn runsc_bin(&self) -> &Path {
        &self.config.runsc_bin
    }

    /// Returns `true` when `id` is tracked by this runtime.
    #[must_use]
    pub fn contains_sandbox(&self, id: &SandboxId) -> bool {
        self.sandboxes.contains_key(id)
    }

    /// Creates an empty gVisor runtime initialized with its shared [`EnginePlatform`].
    #[must_use]
    pub fn new(mut config: GVisorRuntimeConfig) -> Self {
        let storage = config
            .storage
            .take()
            .unwrap_or_else(|| LayerStore::open_local_fs(config.state_dir.join("storage")));

        let mut platform_cfg = EnginePlatformConfig::new(
            "gvisor",
            RuntimeBackendKind::GVisor,
            &config.state_dir,
            storage.clone(),
        );
        platform_cfg.host_preset = config.host_preset;
        platform_cfg.pin_physical_cores = config.pin_physical_cores;
        platform_cfg.cgroup_memory_high_pct = config.cgroup_memory_high_pct;
        platform_cfg.cgroup_memory_swap_max_pct = config.cgroup_memory_swap_max_pct;
        platform_cfg.zram_pool_disksize_bytes = config.zram_pool_disksize_bytes;
        let pool_backend = match config.network_backend {
            GVisorNetworkBackend::LinuxSystem => VethPoolBackend::LinuxSystem,
            GVisorNetworkBackend::DryRun => VethPoolBackend::DryRun,
        };
        let preset_resolved =
            EngineHostPresetConfig::resolve(RuntimeBackendKind::GVisor, config.host_preset);
        let prewarm_target = config.net_prewarm_slots.unwrap_or_else(|| {
            if config.network_mode == GVisorNetworkMode::Sandbox
                && config.network_backend == GVisorNetworkBackend::LinuxSystem
            {
                preset_resolved.net_prewarm_slots
            } else {
                0
            }
        });
        platform_cfg.net_pool = Some(VethPoolConfig::for_gvisor(pool_backend, prewarm_target));
        let platform = config
            .shared_platform
            .clone()
            .unwrap_or_else(|| Arc::new(EnginePlatform::new(platform_cfg)));

        let allocated_gpu_devices = config
            .shared_allocated_gpus
            .clone()
            .unwrap_or_else(|| Arc::new(Mutex::new(BTreeSet::new())));
        let shared_posix_volumes = crate::shared_posix::SharedPosixVolumeManager::shared_for_root(
            config.state_dir.join("shared-posix"),
            "gvisor-node",
        );
        Self {
            config,
            storage,
            platform,
            erofs_caps: OnceLock::new(),
            vfs_transport_mode: OnceLock::new(),
            sandboxes: HashMap::new(),
            cgroup_dir_cache: Mutex::new(HashMap::new()),
            evicted_paused: HashMap::new(),
            used_cpu_millicores: 0,
            used_memory_mib: 0,
            allocated_gpu_devices,
            allocated_gpu_vram_mib: Arc::new(Mutex::new(BTreeMap::new())),
            last_telemetry: HashMap::new(),
            last_checkpoint_upload_pending: HashMap::new(),
            secret_resolver: crate::secret_resolver::SecretResolver::from_env(),
            shared_posix_volumes,
        }
    }

    /// Overrides the node-wide [`crate::shared_posix::SharedPosixVolumeManager`]
    /// so mixed-tier runtimes (`crun`, `gVisor`, `Firecracker`) share one
    /// authoritative host-mounted `mabox-ublk` workspace manager (#144).
    #[must_use]
    pub fn with_shared_posix_volumes(
        mut self,
        manager: Arc<crate::shared_posix::SharedPosixVolumeManager>,
    ) -> Self {
        self.shared_posix_volumes = manager;
        self
    }

    /// Returns a reference to the node-wide [`crate::shared_posix::SharedPosixVolumeManager`].
    #[must_use]
    pub fn shared_posix_volumes(&self) -> &Arc<crate::shared_posix::SharedPosixVolumeManager> {
        &self.shared_posix_volumes
    }

    /// Removes a deleted co-located `SharedPosix` volume on this host.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::InvalidBundle`] if active sandboxes remain attached.
    pub fn remove_volume(&self, tenant: &str, volume_id: &str) -> Result<bool, GVisorRuntimeError> {
        self.shared_posix_volumes
            .delete_volume(tenant, volume_id)
            .map_err(GVisorRuntimeError::InvalidBundle)
    }

    /// Executes a live `#88` `CoW` fork of an active co-located `SharedPosix` workspace.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::InvalidBundle`] on validation or fork failure.
    pub fn fork_volume(
        &self,
        tenant: &str,
        source_volume_id: &str,
        target_volume_id: &str,
        size_mib: u64,
    ) -> Result<crate::shared_posix::SharedPosixForkReport, GVisorRuntimeError> {
        self.shared_posix_volumes
            .fork_volume_live(tenant, source_volume_id, target_volume_id, size_mib)
            .map_err(GVisorRuntimeError::InvalidBundle)
    }

    /// Overrides the host-side [`crate::SecretResolver`] used for `mabox-proxy`
    /// secret resolution (`vault://`, `gcp://`, `aws-sm://`, `env://`, `file://`).
    #[must_use]
    pub fn with_secret_resolver(
        mut self,
        resolver: crate::secret_resolver::SecretResolver,
    ) -> Self {
        self.secret_resolver = resolver;
        self
    }

    /// Probes and caches native in-Sentry EROFS capabilities for `config.runsc_bin`.
    #[must_use]
    pub fn erofs_capabilities(&self) -> &RunscErofsCapabilities {
        self.erofs_caps
            .get_or_init(|| probe_runsc_erofs_support(&self.config.runsc_bin))
    }

    /// Probes and caches the strictly best VFS transport mode supported by
    /// `config.runsc_bin` (`DirectLisafsUds` > `DirectFsHostFuse` > `GoferHostFuse`).
    #[must_use]
    pub fn vfs_transport_mode(&self) -> GVisorVfsTransportMode {
        *self
            .vfs_transport_mode
            .get_or_init(|| probe_runsc_vfs_transport_mode(&self.config.runsc_bin))
    }

    /// Returns the active VFS transport mode negotiated for running sandbox `id`.
    #[must_use]
    pub fn sandbox_vfs_transport(&self, id: &SandboxId) -> Option<GVisorVfsTransportMode> {
        self.sandboxes.get(id).map(|rec| rec.vfs_transport_mode)
    }

    /// Returns `true` when running sandbox `id` was launched with native
    /// in-Sentry EROFS rootfs (bypassing Gofer/LISAFS).
    #[must_use]
    pub fn sandbox_uses_erofs(&self, id: &SandboxId) -> bool {
        self.sandboxes
            .get(id)
            .is_some_and(|rec| rec.erofs_rootfs.is_some())
    }

    /// Returns this gVisor host's canonical [`RuntimeCompatFingerprint`] (`ADR-012`),
    /// including normalized NVIDIA GPU architecture, driver version, and VRAM
    /// when `cuda-checkpoint` GPU VRAM snapshotting is enabled on this node (#93).
    #[must_use]
    pub fn host_runtime_compat(&self) -> Option<RuntimeCompatFingerprint> {
        let gpu_slots = if self.config.cuda_checkpoint_available() {
            u8::try_from(self.config.capacity_gpus).unwrap_or(1).max(1)
        } else {
            0
        };
        Some(self.checkpoint_runtime_compat(gpu_slots, None, None))
    }

    /// Constructs the deterministic [`RuntimeCompatFingerprint`] recorded on
    /// checkpoints and GPU golden snapshots produced by this gVisor node.
    #[must_use]
    pub fn checkpoint_runtime_compat(
        &self,
        gpu_count: u8,
        vcpu_count: Option<u8>,
        memory_mib: Option<u32>,
    ) -> RuntimeCompatFingerprint {
        let mut fp = RuntimeCompatFingerprint::new(
            std::env::consts::ARCH,
            "gvisor",
            self.config
                .runsc_version
                .clone()
                .unwrap_or_else(|| "runsc".to_owned()),
            format!("gvisor-{}", self.config.platform.as_str()),
            "host",
            "",
            1,
        );
        fp.vcpu_count = vcpu_count;
        fp.memory_mib = memory_mib;
        fp.tap_enabled = Some(false);
        if gpu_count > 0
            && let (Some(arch), Some(driver)) = (
                self.config.gpu_arch.as_deref().and_then(normalize_gpu_arch),
                self.config
                    .cuda_driver_version
                    .as_deref()
                    .and_then(NvidiaDriverVersion::parse)
                    .filter(|v| v.supports_cuda_checkpoint()),
            )
        {
            fp = fp.with_gpu_compat(
                arch,
                driver.major,
                driver.minor,
                self.config.gpu_vram_mib,
                gpu_count,
            );
        }
        fp
    }

    /// Builds this host's [`GpuNodeCompatCandidate`] for fail-closed GPU
    /// checkpoint restore validation (`ADR-012` / `INV-S15`).
    #[must_use]
    pub fn host_gpu_compat_candidate(&self) -> GpuNodeCompatCandidate {
        let cuda_ok = self.config.cuda_checkpoint_available();
        GpuNodeCompatCandidate {
            has_gpu_memory_checkpoint_cap: cuda_ok,
            cuda_checkpoint_available: cuda_ok,
            driver_version: self.config.cuda_driver_version.clone(),
            gpu_arch: self.config.gpu_arch.clone(),
            gpu_vram_mib: self.config.gpu_vram_mib,
            available_gpus: self.available_gpus(),
        }
    }

    /// Returns the physical GPU device IDs currently leased to `id` (empty when
    /// `id` is paused with scale-to-zero GPU release or not tracked).
    #[must_use]
    pub fn sandbox_allocated_gpus(&self, id: &SandboxId) -> Vec<String> {
        self.sandboxes
            .get(id)
            .map_or_default(|rec| rec.allocated_gpus.clone())
    }

    /// Returns `true` when `id` is paused in GPU scale-to-zero state holding
    /// zero physical GPU slots (`GpuCheckpointPhase::PausedGpuReleased`).
    #[must_use]
    pub fn is_paused_gpu_released(&self, id: &SandboxId) -> bool {
        self.evicted_paused
            .get(id)
            .is_some_and(|rec| rec.gpu_checkpoint.is_gpu_released())
    }

    fn cuda_checkpoint_runner(&self) -> Option<CudaCheckpointRunner> {
        self.config
            .cuda_checkpoint_bin
            .as_ref()
            .map(CudaCheckpointRunner::new)
    }

    fn record_uses_cuda_checkpoint(&self, record: &GVisorRecord) -> bool {
        !record.allocated_gpus.is_empty()
            && record.gpu_checkpoint.is_some()
            && self.config.cuda_checkpoint_available()
    }

    fn resolve_cuda_target_pid(&self, id: &SandboxId) -> Result<u32, GVisorRuntimeError> {
        let Some((_state, pid)) = self.query_runsc_state(id.as_str()) else {
            return Err(GVisorRuntimeError::InvalidBundle(format!(
                "runsc state did not report a live container PID for GPU sandbox {id}"
            )));
        };
        if pid == 0 {
            return Err(GVisorRuntimeError::InvalidBundle(format!(
                "runsc state reported pid=0 for GPU sandbox {id}"
            )));
        }
        Ok(pid)
    }

    fn apply_record_egress_fence(&self, id: &SandboxId) -> Result<(), GVisorRuntimeError> {
        let (proxy_fenced, net_to_fence) = {
            let Some(record) = self.sandboxes.get(id) else {
                return Err(GVisorRuntimeError::NotFound(id.clone()));
            };
            if let Some(handle) = record.proxy_handle.as_ref() {
                handle.fence();
            }
            (
                record.proxy_handle.is_some(),
                record
                    .network
                    .clone()
                    .map(|att| (att, record.bundle_dir.clone())),
            )
        };
        if let Some((att, bundle_dir)) = &net_to_fence
            && let Err(err) = self.platform.fence_network(att, bundle_dir)
        {
            if proxy_fenced
                && let Some(record) = self.sandboxes.get(id)
                && let Some(handle) = record.proxy_handle.as_ref()
            {
                handle.unfence();
            }
            return Err(GVisorRuntimeError::InvalidBundle(err));
        }
        Ok(())
    }

    fn apply_record_egress_unfence(&self, id: &SandboxId) -> Result<(), GVisorRuntimeError> {
        let net_to_unfence = self.sandboxes.get(id).and_then(|record| {
            record
                .network
                .clone()
                .map(|att| (att, record.bundle_dir.clone()))
        });
        if let Some((att, bundle_dir)) = &net_to_unfence {
            self.platform
                .unfence_network(att, bundle_dir)
                .map_err(GVisorRuntimeError::InvalidBundle)?;
        }
        if let Some(record) = self.sandboxes.get(id)
            && let Some(handle) = record.proxy_handle.as_ref()
        {
            handle.unfence();
        }
        Ok(())
    }

    fn execute_gpu_pause_rollback(
        &mut self,
        id: &SandboxId,
        runner: &CudaCheckpointRunner,
        pid: Option<u32>,
        container_was_paused: bool,
        rolled_back: GpuCheckpointState,
        effects: &[GpuCheckpointEffect],
    ) {
        if container_was_paused
            && let Some((net_mode, nvproxy)) = self
                .sandboxes
                .get(id)
                .map(|r| (r.effective_network_mode, r.nvproxy_enabled))
        {
            let mut cmd = self.command_for(net_mode, nvproxy);
            cmd.arg("resume").arg(id.as_str());
            let _ = Self::run_command("resume-rollback", cmd);
        }

        let mut unfence_ok = false;
        for effect in effects {
            match effect {
                GpuCheckpointEffect::RestoreCuda => {
                    if let Some(target_pid) = pid {
                        let _ = runner.restore(target_pid, None);
                    }
                }
                GpuCheckpointEffect::UnlockCuda => {
                    if let Some(target_pid) = pid {
                        let _ = runner.unlock(target_pid);
                    }
                }
                GpuCheckpointEffect::UnfenceEgress => {
                    unfence_ok = self.apply_record_egress_unfence(id).is_ok();
                }
                _ => {}
            }
        }
        if let Some(record) = self.sandboxes.get_mut(id) {
            record.gpu_checkpoint = Some(rolled_back);
            record.cuda_target_pid = None;
            if container_was_paused {
                let _ = record.lifecycle.commit_resumed(unfence_ok);
            }
        }
    }

    fn evict_checkpointed_gpu_sandbox(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        container_checkpointed_state: GpuCheckpointState,
    ) -> Result<(), GVisorRuntimeError> {
        let Some(mut record) = self.sandboxes.remove(id) else {
            return Err(GVisorRuntimeError::NotFound(id.clone()));
        };
        let mut kill = self.command_for(record.effective_network_mode, record.nvproxy_enabled);
        kill.arg("kill").arg(id.as_str()).arg("KILL");
        let _ = kill.output();
        let mut delete = self.command_for(record.effective_network_mode, record.nvproxy_enabled);
        delete.arg("delete").arg("--force").arg(id.as_str());
        let _ = delete.output();

        if let Some(vfs_mgr) = &self.config.vfs_manager {
            vfs_mgr.teardown_sandbox(id.as_str(), None);
        }
        self.shared_posix_volumes.release_sandbox(id.as_str());
        if let Some(mut handle) = record.proxy_handle.take() {
            handle.shutdown();
        }
        if let Some(att) = record.network.take() {
            self.platform.release_network(&att);
        }
        self.platform.remove_detached(id.as_str());
        drop(record.pinned_cpus.take());
        self.release_resources(
            record.cpu_millicores,
            record.memory_mib,
            &record.allocated_gpus,
        );
        if record.overlay_mounted {
            unmount_overlay_if_mounted(&record.rootfs_dir);
        }
        crate::package_cache::cleanup_sandbox_package_cache_overlays(&record.bundle_dir);
        if record.owns_bundle {
            let _ = fs::remove_dir_all(&record.bundle_dir);
        }

        let released = GpuCheckpointFsm::step(
            &container_checkpointed_state,
            &GpuCheckpointEvent::GpuSlotsReleased,
        )
        .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;

        self.evicted_paused.insert(
            id.clone(),
            EvictedPausedGVisorRecord {
                checkpoint: checkpoint.clone(),
                policy: record.policy,
                gpu_checkpoint: released.state,
            },
        );
        Ok(())
    }

    fn load_checkpoint_meta_and_manifest(
        &self,
        source_sandbox: &str,
        checkpoint_id: &str,
        cp_dir: &Path,
        spec_override: Option<&SandboxSpec>,
        fallback_gpu_count: u32,
    ) -> Result<
        (
            GVisorCheckpointMeta,
            Option<mabox_storage::CheckpointManifest>,
        ),
        GVisorRuntimeError,
    > {
        let manifest = self
            .storage
            .load_checkpoint(source_sandbox, checkpoint_id)
            .ok();
        let local_meta_path = cp_dir.join("metadata.json");
        let mut meta: GVisorCheckpointMeta = if local_meta_path.is_file() {
            let meta_raw = fs::read(&local_meta_path).map_err(|err| {
                GVisorRuntimeError::InvalidBundle(format!(
                    "failed to read checkpoint metadata in {}: {err}",
                    cp_dir.display()
                ))
            })?;
            serde_json::from_slice(&meta_raw).map_err(|err| {
                GVisorRuntimeError::InvalidBundle(format!("invalid checkpoint metadata: {err}"))
            })?
        } else if let Some(ref mf) = manifest {
            if mf.is_disk_only() {
                GVisorCheckpointMeta {
                    source_sandbox: source_sandbox.to_owned(),
                    checkpoint_id: checkpoint_id.to_owned(),
                    cpu_millicores: spec_override
                        .map_or(1_000, |s| u64::from(s.vcpu_count.max(1)) * 1_000),
                    memory_mib: spec_override.map_or(256, |s| u64::from(s.memory_mib.max(128))),
                    gpu_count: fallback_gpu_count,
                    has_runsc_image: false,
                    has_rootfs_archive: true,
                    runsc_image_digest: None,
                    rootfs_archive_digest: Some(mf.writable_layer.digest.as_str().to_owned()),
                    is_overlay_delta: mf
                        .metadata
                        .get("mabox.overlay_delta")
                        .is_some_and(|v| v == "true"),
                    lower_image_ref: mf.metadata.get("mabox.lower_image_ref").cloned(),
                    snapshot_kind: mabox_core::CheckpointKind::DiskOnly,
                    metadata: mf.metadata.clone(),
                    erofs_digest: None,
                    erofs_rootfs_image: None,
                    checkpoint_kind: GVisorCheckpointKind::Standard,
                    runtime_compat: None,
                    source_gpu_devices: Vec::new(),
                }
            } else if let Some(ref vm_state) = mf.vm_state {
                let (_blob_ref, blob_path) = self.storage.ensure_blob_local(&vm_state.digest)?;
                let meta_raw = fs::read(&blob_path)?;
                serde_json::from_slice(&meta_raw).map_err(|err| {
                    GVisorRuntimeError::InvalidBundle(format!(
                        "invalid CAS checkpoint metadata for {source_sandbox}/{checkpoint_id}: {err}"
                    ))
                })?
            } else {
                return Err(GVisorRuntimeError::InvalidBundle(format!(
                    "missing checkpoint metadata in {} and CAS manifest lacks vm_state for {source_sandbox}/{checkpoint_id}",
                    cp_dir.display()
                )));
            }
        } else {
            return Err(GVisorRuntimeError::InvalidBundle(format!(
                "missing checkpoint metadata in {} and no CAS manifest found for {source_sandbox}/{checkpoint_id}",
                cp_dir.display()
            )));
        };

        if meta.runtime_compat.is_none()
            && let Some(ref mf) = manifest
        {
            meta.runtime_compat.clone_from(&mf.runtime_compat);
        }
        if meta.runsc_image_digest.is_none()
            && meta.has_runsc_image
            && let Some(ref mf) = manifest
            && let Some(ref mem) = mf.memory
            && mem.bytes > 0
        {
            meta.runsc_image_digest = Some(mem.digest.as_str().to_owned());
        }
        if meta.rootfs_archive_digest.is_none()
            && meta.has_rootfs_archive
            && let Some(ref mf) = manifest
            && mf.writable_layer.bytes > 0
        {
            meta.rootfs_archive_digest = Some(mf.writable_layer.digest.as_str().to_owned());
        }
        Ok((meta, manifest))
    }

    /// Returns the shared [`EnginePlatform`] powering this runtime.
    #[must_use]
    pub fn platform(&self) -> &EnginePlatform {
        &self.platform
    }

    /// Returns a cloned handle to the shared [`EnginePlatform`] so sibling
    /// worker shards share one `VethSlotPool` and `EngineCpuPinPool` (Issue #145).
    #[must_use]
    pub fn shared_platform(&self) -> Arc<EnginePlatform> {
        Arc::clone(&self.platform)
    }

    /// Returns live [`VethSlotPoolStats`] for this runtime's pre-warmed network pool.
    #[must_use]
    pub fn net_pool_stats(&self) -> Option<VethSlotPoolStats> {
        self.platform.net_pool().map(|p| p.stats())
    }

    /// Waits for all queued background async CAS uploads (`runsc`
    /// checkpoints) to finish replicating to remote object storage.
    pub fn flush_async_uploads(&self, timeout: Duration) -> bool {
        self.platform.flush_async_uploads(timeout)
    }

    /// Takes and clears whether the most recent snapshot for `id` queued an
    /// asynchronous remote CAS upload.
    pub fn take_last_checkpoint_upload_pending(&mut self, id: &SandboxId) -> bool {
        self.last_checkpoint_upload_pending
            .remove(id)
            .unwrap_or(false)
    }

    fn get_cached_cgroup_dir(&self, id: &str) -> Option<PathBuf> {
        let mut map = self.cgroup_dir_cache.lock().ok()?;
        match map.get(id) {
            Some(path) if path.is_dir() => Some(path.clone()),
            Some(_) => {
                map.remove(id);
                None
            }
            None => None,
        }
    }

    fn cache_cgroup_dir(&self, id: &str, dir: PathBuf) {
        if let Ok(mut map) = self.cgroup_dir_cache.lock() {
            map.insert(id.to_owned(), dir);
        }
    }

    fn parse_cgroup_v2_rel_path(cgroup_raw: &str) -> Option<&str> {
        cgroup_raw
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .map(|p| p.trim().trim_start_matches('/'))
            .filter(|p| !p.is_empty())
    }

    fn resolve_container_cgroup_dir(&self, id: &SandboxId) -> Option<PathBuf> {
        if let Some(path) = self.get_cached_cgroup_dir(id.as_str()) {
            return Some(path);
        }
        let (_, pid) = self.query_runsc_state(id.as_str())?;
        if pid == 0 {
            return None;
        }
        let cgroup_raw = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        let rel = Self::parse_cgroup_v2_rel_path(&cgroup_raw)?;
        let resolved = Path::new("/sys/fs/cgroup").join(rel);
        self.cache_cgroup_dir(id.as_str(), resolved.clone());
        Some(resolved)
    }

    /// Triggers proactive Linux 6.1+ `cgroup v2` `memory.reclaim` for `id` if
    /// its container cgroup path is resolvable.
    pub fn reclaim_memory(&self, id: &SandboxId, reclaim_bytes: u64) -> bool {
        let Some(cgroup_dir) = self.resolve_container_cgroup_dir(id) else {
            return false;
        };
        trigger_cgroup_v2_memory_reclaim(&cgroup_dir, reclaim_bytes)
    }

    /// Returns the configured memory limit in bytes for an active gVisor sandbox.
    #[must_use]
    pub fn sandbox_memory_limit_bytes(&self, id: &SandboxId) -> Option<u64> {
        self.sandboxes
            .get(id)
            .filter(|rec| rec.memory_mib > 0)
            .map(|rec| rec.memory_mib.saturating_mul(1024 * 1024))
    }

    /// Proactively triggers bounded `cgroup v2` `memory.reclaim` (25% step)
    /// across running gVisor sandboxes when host physical RAM crosses the soft
    /// pressure watermark. Returns the number of sandboxes reclaimed.
    pub fn reclaim_memory_under_pressure(&mut self) -> usize {
        let targets: Vec<(SandboxId, u64)> = self
            .sandboxes
            .iter()
            .filter(|(_, rec)| !rec.lifecycle.is_paused())
            .map(|(id, rec)| {
                let mem_bytes = rec.memory_mib.max(64).saturating_mul(1024 * 1024);
                (id.clone(), mem_bytes / 4)
            })
            .collect();
        let mut reclaimed = 0_usize;
        for (id, step_bytes) in targets {
            if self.reclaim_memory(&id, step_bytes) {
                reclaimed += 1;
            }
        }
        reclaimed
    }

    /// Freezes all processes inside gVisor sandbox `id` via Linux `cgroup v2`
    /// `cgroup.freeze = 1` (ADR-020 sub-ms idle pause).
    pub fn freeze_sandbox(&self, id: &SandboxId) -> bool {
        let Some(cgroup_dir) = self.resolve_container_cgroup_dir(id) else {
            return false;
        };
        set_cgroup_v2_frozen(&cgroup_dir, true)
    }

    /// Thaws a frozen gVisor sandbox `id` via Linux `cgroup v2` `cgroup.freeze = 0`.
    pub fn thaw_sandbox(&self, id: &SandboxId) -> bool {
        let Some(cgroup_dir) = self.resolve_container_cgroup_dir(id) else {
            return false;
        };
        set_cgroup_v2_frozen(&cgroup_dir, false)
    }

    /// Returns whether gVisor sandbox `id` is currently frozen via `cgroup v2`.
    #[must_use]
    pub fn is_sandbox_frozen(&self, id: &SandboxId) -> Option<bool> {
        let cgroup_dir = self.resolve_container_cgroup_dir(id)?;
        read_cgroup_v2_frozen(&cgroup_dir)
    }

    /// Returns the configured `runsc` state root.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.config.state_dir
    }

    /// Returns the backing `CAS` [`LayerStore`].
    #[must_use]
    pub const fn storage(&self) -> &LayerStore {
        &self.storage
    }

    /// Returns the live [`SandboxIngressTarget`] (`DirectTcp`) for `id` so
    /// `mabox-edge-proxy` / `MaboxMux` can route HTTP/WebSocket Serverless
    /// traffic directly to the gVisor container's IP.
    #[must_use]
    pub fn ingress_target(&self, id: &SandboxId) -> Option<SandboxIngressTarget> {
        let record = self.sandboxes.get(id)?;
        if let Some(net) = &record.network {
            return Some(SandboxIngressTarget::DirectTcp {
                host_ip: IpAddr::V4(net.container_ip),
            });
        }
        if record.effective_network_mode == GVisorNetworkMode::Host {
            return Some(SandboxIngressTarget::DirectTcp {
                host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            });
        }
        None
    }

    /// Returns the active [`GVisorNetworkAttachment`] for `id`, if `Sandbox`
    /// `veth` + `netns` networking was provisioned.
    #[must_use]
    pub fn network_attachment(&self, id: &SandboxId) -> Option<GVisorNetworkAttachment> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.network.as_ref().map(GVisorNetworkAttachment::from))
    }

    /// Builds a reusable OCI template directly on a KVM-free gVisor node:
    /// pulls/unpacks `spec.base_image` via `mabox-oci` (zero Docker/BuildKit),
    /// executes any declarative `spec.steps` inside an isolated gVisor build
    /// container, archives the finalized rootfs tar into `LayerStore` CAS, and
    /// returns a [`TemplateBuildOutcome`] ready for `cas://` launches.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError`] on OCI pull/unpack, build step, or CAS error.
    #[allow(clippy::too_many_lines)]
    pub fn build_template(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
    ) -> Result<TemplateBuildOutcome, GVisorRuntimeError> {
        self.build_template_with_parent(tenant, template_id, version, spec, None)
    }

    /// Builds a dynamic `gVisor` template from an OCI image, CAS archive, local
    /// rootfs directory, or by CoW-forking a `Ready` parent template (`parent`,
    /// Issue #123).
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError`] on OCI pull/unpack, parent CoW-fork,
    /// build step, or CAS error.
    #[allow(clippy::too_many_lines)]
    pub fn build_template_with_parent(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
        parent: Option<&mabox_control::ResolvedParentTemplate>,
    ) -> Result<TemplateBuildOutcome, GVisorRuntimeError> {
        let mut logs = Vec::new();
        let tmpl_dir = self
            .config
            .state_dir
            .join("templates")
            .join(format!("{template_id}-v{version}"));
        let _ = fs::remove_dir_all(&tmpl_dir);
        fs::create_dir_all(&tmpl_dir)?;

        let mut resolved_oci_digest = None;
        let mut oci_metadata = TemplateOciMetadata::default();
        let rootfs_dir = if let Some(parent) = parent {
            let protected =
                template_builder::protect_parent_template_artifacts(&self.storage, parent, None);
            resolved_oci_digest.clone_from(&parent.resolved_oci_digest);
            oci_metadata = parent.oci_metadata.clone();
            let dst = tmpl_dir.join("rootfs");
            if let Some(digest_hex) = parent.rootfs_digest.as_deref() {
                let cas_ref = format!("cas://{digest_hex}");
                let resolved =
                    self.resolve_and_materialize_oci_source(&cas_ref, &SandboxPolicy::default())?;
                clone_tree_cow(&resolved.rootfs_dir, &dst)?;
                logs.push(format!(
                    "gVisor incremental CoW fork from parent template {} v{} ({cas_ref}, protected {} CAS digests)",
                    parent.template_id,
                    parent.version,
                    protected.len()
                ));
            } else if Path::new(&spec.base_image).is_dir() {
                clone_tree_cow(Path::new(&spec.base_image), &dst)?;
                logs.push(format!(
                    "gVisor incremental CoW fork from parent template {} local dir {}",
                    parent.template_id, spec.base_image
                ));
            } else {
                return Err(GVisorRuntimeError::InvalidBundle(format!(
                    "parent template {} has no resolvable CAS rootfs_digest for gVisor incremental build",
                    parent.template_id
                )));
            }
            dst
        } else if template_builder::is_oci_base_image(&spec.base_image) {
            let blob_cache = self.config.state_dir.join("oci-blobs");
            let built = template_builder::prepare_oci_rootfs_blocking(
                spec,
                &tmpl_dir,
                Some(blob_cache),
                false,
            )
            .map_err(GVisorRuntimeError::InvalidBundle)?;
            resolved_oci_digest = Some(built.resolved_manifest_digest.clone());
            oci_metadata = template_builder::oci_config_to_metadata(&built.config);
            logs.push(format!(
                "pulled OCI base {} ({}, {} files)",
                spec.base_image,
                built.resolved_manifest_digest,
                built.unpack_report.files_extracted
            ));
            built.rootfs_dir
        } else if parse_cas_ref(&spec.base_image).is_some() {
            let resolved = self
                .resolve_and_materialize_oci_source(&spec.base_image, &SandboxPolicy::default())?;
            let dst = tmpl_dir.join("rootfs");
            clone_tree_cow(&resolved.rootfs_dir, &dst)?;
            oci_metadata = resolved.oci_metadata;
            dst
        } else {
            let src = PathBuf::from(&spec.base_image);
            let dst = tmpl_dir.join("rootfs");
            if src.is_dir() {
                clone_tree_cow(&src, &dst)?;
                if let Some(meta) = load_oci_metadata_from_rootfs(&dst) {
                    oci_metadata = meta;
                }
            } else {
                fs::create_dir_all(&dst)?;
            }
            dst
        };

        if spec.bake_snapshot && spec.gpu_count > 0 && !self.config.cuda_checkpoint_available() {
            return Err(GVisorRuntimeError::GpuUnavailable {
                requested_gpus: u32::from(spec.gpu_count),
                available_gpus: self.available_gpus(),
                reason: "GPU golden snapshot baking requires gVisor --nvproxy and host cuda-checkpoint support (NVIDIA driver >= 550)".to_owned(),
            });
        }

        let mut final_rootfs = rootfs_dir.clone();
        let mut golden_snapshot = None;
        let mut compat_class_id = None;
        let mut golden_vcpu_count = None;
        let mut golden_memory_mib = None;
        let mut golden_tap_enabled = None;
        let mut golden_gpu_compat = None;

        if !spec.steps.is_empty() || spec.bake_snapshot {
            let bake_name = format!(
                "tmpl-gv-{}-v{version}-{}",
                sanitize_id_fragment(template_id),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis() % 1_000_000)
            );
            let bake_id = SandboxId::new(bake_name)
                .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;
            let effective_vcpu = spec.vcpu_count.max(1);
            let effective_mem = spec.memory_mib.max(128);
            let build_spec = SandboxSpec {
                image_ref: rootfs_dir.display().to_string(),
                vcpu_count: effective_vcpu,
                memory_mib: effective_mem,
                hard_ttl: Some(Duration::from_secs(3600)),
                lease_ttl: Some(Duration::from_secs(600)),
                renewal_window: Duration::from_secs(30),
            };
            let mut build_policy = template_builder::build_isolated_build_policy(spec, None);
            if !tenant.trim().is_empty() {
                build_policy
                    .labels
                    .insert("mabox.tenant".to_owned(), tenant.to_owned());
            }

            let prev_ro = self.config.read_only_rootfs;
            let prev_entry = self.config.run_oci_entrypoint;
            self.config.read_only_rootfs = false;
            self.config.run_oci_entrypoint = false;
            let launch_res = self.launch_with_policy(&bake_id, &build_spec, &build_policy);
            self.config.read_only_rootfs = prev_ro;
            self.config.run_oci_entrypoint = prev_entry;
            launch_res?;

            let mut req_id = 1_u64;
            let step_res = if spec.steps.is_empty() {
                Ok(())
            } else {
                template_builder::run_build_steps_on_runtime(
                    self,
                    &bake_id,
                    &spec.steps,
                    &mut oci_metadata,
                    &mut req_id,
                    &mut logs,
                )
            };
            let baked_rootfs_copy = tmpl_dir.join("baked-rootfs");
            if step_res.is_ok()
                && let Ok(handle) = self.exec_handle(&bake_id)
            {
                clone_tree_cow(&handle.rootfs_dir, &baked_rootfs_copy)?;
                final_rootfs = baked_rootfs_copy;
            }
            let bake_res = if step_res.is_ok() && spec.bake_snapshot {
                let golden_id = format!("golden-v{version}");
                template_builder::bake_golden_snapshot_on_runtime(
                    self, &bake_id, &golden_id, &mut logs,
                )
                .map(Some)
            } else {
                Ok(None)
            };
            let _ = self.destroy(&bake_id);
            step_res.map_err(GVisorRuntimeError::InvalidBundle)?;
            if let Some(baked_ref) = bake_res.map_err(GVisorRuntimeError::InvalidBundle)? {
                let compat_fp = self.checkpoint_runtime_compat(
                    spec.gpu_count,
                    Some(effective_vcpu),
                    Some(effective_mem),
                );
                golden_snapshot = Some(baked_ref);
                compat_class_id = Some(compat_fp.compat_class_id.clone());
                golden_vcpu_count = Some(effective_vcpu);
                golden_memory_mib = Some(effective_mem);
                golden_tap_enabled = Some(false);
                golden_gpu_compat = compat_fp.gpu_compat_spec();
            }
        }

        // Strip any temporary gVisor self-overlay filestore files left behind by
        // the temporary build container so they are never baked into tar/EROFS (#292).
        strip_gvisor_filestore_artifacts(&final_rootfs);

        // Persist updated OCI metadata inside the rootfs so downstream `cas://`
        // launches preserve ENTRYPOINT/CMD/ENV/WORKDIR/USER.
        write_gvisor_oci_metadata_to_rootfs(&final_rootfs, &oci_metadata)?;

        // Pack finalized rootfs directory into a deterministic tar archive in CAS.
        let tar_path = tmpl_dir.join("rootfs.tar");
        {
            let tar_file = fs::File::create(&tar_path)?;
            let mut builder = tar::Builder::new(tar_file);
            let _ = append_dir_to_tar(&mut builder, &final_rootfs, Path::new(""))?;
            builder.finish()?;
        }
        let blob_ref = self.storage.put_file(&tar_path)?;
        let rootfs_digest = blob_ref.digest.as_str().to_owned();
        let mut protected_digests = vec![blob_ref.digest.clone()];

        // Also pack deterministic read-only `.erofs` into the exact same CAS +
        // 256 KiB seekable zstd `RootfsChunkIndex` for zero-Gofer Sentry boots (Issue #91).
        let erofs_path = tmpl_dir.join("rootfs.erofs");
        let (erofs_digest, erofs_chunk_index_digest) =
            match pack_erofs_rootfs(&final_rootfs, &erofs_path, &ErofsPackOptions::default()) {
                Ok(erofs_packed) => {
                    let erofs_blob = self.storage.put_file(&erofs_packed.path)?;
                    protected_digests.push(erofs_blob.digest.clone());
                    let chunk_digest = self
                        .storage
                        .build_and_publish_rootfs_chunk_index(&erofs_blob.digest)
                        .ok()
                        .flatten()
                        .map(|idx| idx.chunk_index.chunked_blob.digest.as_str().to_owned());
                    logs.push(format!(
                    "packed deterministic gVisor EROFS rootfs into CAS ({}, {} bytes, {} blocks)",
                    erofs_blob.digest.as_str(),
                    erofs_packed.size_bytes,
                    erofs_packed.blocks
                ));
                    (Some(erofs_blob.digest.as_str().to_owned()), chunk_digest)
                }
                Err(err) => {
                    logs.push(format!(
                        "warning: skipped gVisor EROFS template pack (falling back to tar): {err}"
                    ));
                    (None, None)
                }
            };
        self.storage.mark_template_protected(&protected_digests);

        let cache_key = if let Some(parent) = parent {
            template_builder::compute_incremental_template_cache_key(parent, &spec.steps)
        } else {
            let base_key = resolved_oci_digest.as_deref().unwrap_or(&spec.base_image);
            template_builder::compute_template_cache_key(base_key, &spec.steps)
        };
        logs.push(format!(
            "packed gVisor OCI template rootfs tar into CAS ({rootfs_digest}, {} bytes)",
            blob_ref.bytes
        ));
        template_builder::cleanup_staging_dir(&tmpl_dir);

        Ok(TemplateBuildOutcome {
            resolved_oci_digest,
            rootfs_digest: Some(rootfs_digest),
            erofs_digest,
            erofs_chunk_index_digest,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot,
            compat_class_id,
            golden_vcpu_count,
            golden_memory_mib,
            golden_tap_enabled,
            golden_gpu_compat,
            init_path: None,
            oci_metadata,
            cache_key: Some(cache_key),
            logs,
        })
    }

    /// Returns the number of unallocated NVIDIA GPU slots on this host.
    #[must_use]
    pub fn available_gpus(&self) -> u32 {
        let total = u32::try_from(self.config.effective_gpu_devices().len()).unwrap_or(u32::MAX);
        let used = u32::try_from(
            self.allocated_gpu_devices
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
        )
        .unwrap_or(u32::MAX);
        total.saturating_sub(used)
    }

    /// Takes and clears the most recent lifecycle metering telemetry for `id`.
    pub fn take_last_telemetry(&mut self, id: &SandboxId) -> Option<SandboxTelemetrySnapshot> {
        self.last_telemetry.remove(id)
    }

    /// Returns the host-side `rootfs/` directory for a running sandbox, if tracked.
    #[must_use]
    pub fn sandbox_rootfs_dir(&self, id: &SandboxId) -> Option<PathBuf> {
        self.sandboxes.get(id).map(|rec| rec.rootfs_dir.clone())
    }

    /// Returns a lock-free [`GVisorExecHandle`] for concurrent `exec` and
    /// host-side confined `fs/*` RPCs against a running sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::NotFound`] when `id` is not tracked.
    pub fn exec_handle(&self, id: &SandboxId) -> Result<GVisorExecHandle, GVisorRuntimeError> {
        let record = self
            .sandboxes
            .get(id)
            .ok_or_else(|| GVisorRuntimeError::NotFound(id.clone()))?;
        Ok(GVisorExecHandle {
            sandbox_id: id.as_str().to_owned(),
            runsc_bin: self.config.runsc_bin.clone(),
            state_dir: self.config.state_dir.clone(),
            platform: self.config.platform,
            network_mode: record.effective_network_mode,
            nvproxy: record.nvproxy_enabled,
            rootfs_dir: record.rootfs_dir.clone(),
            active_execs: Arc::clone(&record.active_execs),
            vfs_manager: self.config.vfs_manager.clone(),
        })
    }

    /// Cleans up orphaned generated bundle directories under `<state_dir>/bundles/`
    /// left behind by a prior crashed worker process (including `veth`/`netns`/`nft`
    /// and Linux `overlayfs` mounts).
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::Io`] on directory scan failure.
    pub fn cleanup_orphaned_sandboxes(&self) -> Result<usize, GVisorRuntimeError> {
        self.cleanup_orphaned_sandboxes_skipping(&HashSet::new())
    }

    /// Cleans up orphaned bundle directories while sparing active sandboxes and
    /// any IDs listed in `skip_sandboxes` (e.g., Track A reattached sandboxes).
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::Io`] on directory scan failure.
    pub fn cleanup_orphaned_sandboxes_skipping(
        &self,
        skip_sandboxes: &HashSet<String>,
    ) -> Result<usize, GVisorRuntimeError> {
        let bundles_root = self.config.state_dir.join("bundles");
        if !bundles_root.is_dir() {
            return Ok(0);
        }
        let active: HashSet<&str> = self.sandboxes.keys().map(SandboxId::as_str).collect();
        let mut cleaned = 0_usize;
        for entry in fs::read_dir(&bundles_root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if active.contains(name.as_str()) || skip_sandboxes.contains(&name) {
                continue;
            }
            let mut del = self.command_for(self.config.network_mode, self.config.nvproxy);
            del.arg("delete").arg("--force").arg(&name);
            let _ = del.output();
            let bundle_path = entry.path();
            if let Ok(raw) = fs::read(bundle_path.join("gvisor-network.json"))
                && let Ok(att) = serde_json::from_slice::<VethSlotAttachment>(&raw)
            {
                self.platform.release_network(&att);
            }
            self.platform.remove_detached(&name);
            crate::package_cache::cleanup_sandbox_package_cache_overlays(&bundle_path);
            unmount_overlay_if_mounted(&bundle_path.join("rootfs"));
            let _ = fs::remove_dir_all(&bundle_path);
            cleaned += 1;
        }
        Ok(cleaned)
    }

    /// Scans the Track A detached ledger and reattaches live `runsc` containers
    /// whose IDs satisfy `predicate` with **0 ms container interruption**.
    ///
    /// Probes `runsc state <id>` for `"running"` / `"paused"`, restores CPU /
    /// memory / GPU device reservations, reserves any active `VethSlotPool`
    /// slot, and cleans up stale ledger entries for exited containers.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::Io`] if scanning the reattach ledger fails.
    #[allow(clippy::too_many_lines)]
    pub fn reattach_sandboxes_matching<F>(
        &mut self,
        predicate: F,
    ) -> Result<ReattachReport, GVisorRuntimeError>
    where
        F: FnMut(&str) -> bool,
    {
        let mut report = ReattachReport::default();
        let scan = self.platform.reattach_ledger().scan(predicate, |rec| {
            rec.engine == "gvisor"
                && rec.proxy_port.is_none()
                && self.query_runsc_state(&rec.sandbox_id).is_some()
        })?;

        for stale in scan.stale {
            self.platform.remove_detached(&stale.sandbox_id);
        }

        for rec in scan.live {
            let Ok(sb_id) = SandboxId::new(rec.sandbox_id.clone()) else {
                report.failed.push((
                    rec.sandbox_id.clone(),
                    "invalid sandbox_id in reattach record".to_owned(),
                ));
                continue;
            };
            let Some((state, pid)) = self.query_runsc_state(&rec.sandbox_id) else {
                self.platform.remove_detached(&rec.sandbox_id);
                continue;
            };

            let network = if let (
                Some(slot),
                Some(host_ip),
                Some(container_ip),
                Some(netns_name),
                Some(host_veth),
                Some(container_veth),
                Some(nft_table),
            ) = (
                rec.net_slot,
                rec.host_ip,
                rec.container_ip,
                rec.netns_name.clone(),
                rec.host_veth.clone(),
                rec.container_veth.clone(),
                rec.nft_table.clone(),
            ) {
                self.platform.reserve_reattached_slot(slot);
                Some(VethSlotAttachment {
                    slot,
                    netns_name: netns_name.clone(),
                    netns_path: PathBuf::from(format!("/var/run/netns/{netns_name}")),
                    host_veth,
                    container_veth,
                    host_ip,
                    container_ip,
                    proxy_port: rec.proxy_port,
                    transparent_egress: None,
                    imds_blocked: true,
                    nft_table,
                    ruleset_path: rec.bundle_dir.join("nftables.conf"),
                    from_prewarm_pool: false,
                })
            } else {
                None
            };

            let effective_network_mode = if network.is_some() {
                GVisorNetworkMode::Sandbox
            } else if rec.share_host_network {
                GVisorNetworkMode::Host
            } else {
                GVisorNetworkMode::None
            };

            let cpu_mc = u64::from(rec.cpu_millicores);
            self.used_cpu_millicores = self.used_cpu_millicores.saturating_add(cpu_mc);
            self.used_memory_mib = self.used_memory_mib.saturating_add(rec.memory_mib);
            if !rec.allocated_gpus.is_empty() {
                let mut gpus = self
                    .allocated_gpu_devices
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for dev in &rec.allocated_gpus {
                    gpus.insert(dev.clone());
                }
            }

            let marker_fenced = rec
                .bundle_dir
                .join(crate::engine_kit::EGRESS_FENCED_MARKER_FILENAME)
                .exists();
            let lifecycle = mabox_core::fsm::node::RuntimeInstancePhase::from_reattach(
                state == SandboxState::Paused,
                marker_fenced,
            );
            let reattach_gpu_count = u8::try_from(rec.allocated_gpus.len()).unwrap_or(0);
            let reattach_policy = SandboxPolicy {
                cpu_millicores: Some(rec.cpu_millicores),
                gpu_count: reattach_gpu_count,
                ..SandboxPolicy::default()
            };
            let gpu_checkpoint = if reattach_gpu_count > 0
                && self.config.cuda_checkpoint_available()
                && state == SandboxState::Running
            {
                GpuCheckpointState::new_running(reattach_gpu_count, marker_fenced).ok()
            } else {
                None
            };
            self.sandboxes.insert(
                sb_id.clone(),
                GVisorRecord {
                    policy: reattach_policy,
                    cpu_millicores: cpu_mc,
                    memory_mib: rec.memory_mib,
                    allocated_gpus: rec.allocated_gpus.clone(),
                    bundle_dir: rec.bundle_dir.clone(),
                    rootfs_dir: rec.rootfs_dir.clone(),
                    image_ref: String::new(),
                    owns_bundle: true,
                    overlay_mounted: rec.overlay_mounted,
                    erofs_rootfs: None,
                    vfs_transport_mode: self.vfs_transport_mode(),
                    nvproxy_enabled: rec.nvproxy_enabled,
                    effective_network_mode,
                    network,
                    proxy_handle: None,
                    pinned_cpus: None,
                    lifecycle,
                    gpu_checkpoint,
                    cuda_target_pid: None,
                    active_execs: Arc::new(Mutex::new(HashMap::new())),
                },
            );

            report.reattached.push(ReattachedSandboxInfo {
                sandbox_id: sb_id,
                pid,
                state,
                vsock_path: rec.bundle_dir.clone(),
                last_checkpoint: None,
            });
        }
        Ok(report)
    }

    /// Prepares live gVisor containers for a rolling `mabox-node-agent` hot
    /// upgrade (`KillMode=process`): drains pending async CAS uploads, detaches
    /// proxy-less containers alive for Track A 0 ms reattach, marks containers
    /// with an in-process `mabox-proxy` fail-closed, and stops idle pre-warmed
    /// network slots without touching live container `veth`s.
    pub fn prepare_for_upgrade(&mut self) -> UpgradeDrainReport {
        let _ = self.platform.flush_async_uploads(Duration::from_secs(10));
        let mut report = UpgradeDrainReport::default();
        for (id, mut record) in self.sandboxes.drain() {
            if record.proxy_handle.is_none() {
                report.detached_for_reattach.push(id.as_str().to_owned());
            } else {
                if let Some(mut handle) = record.proxy_handle.take() {
                    handle.shutdown();
                }
                self.platform.remove_detached(id.as_str());
                report.marked_fail_closed.push(id.as_str().to_owned());
            }
        }
        self.evicted_paused.clear();
        self.platform.shutdown();
        report
    }

    fn query_runsc_state(&self, sandbox_id: &str) -> Option<(SandboxState, u32)> {
        let mut cmd = self.command_for(self.config.network_mode, self.config.nvproxy);
        cmd.arg("state").arg(sandbox_id);
        let out = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let parsed: Value = serde_json::from_slice(&out.stdout).ok()?;
        let status = parsed.get("status").and_then(Value::as_str)?;
        let pid = parsed
            .get("pid")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        match status {
            "running" | "created" => Some((SandboxState::Running, pid)),
            "paused" => Some((SandboxState::Paused, pid)),
            _ => None,
        }
    }

    /// Removes one local checkpoint directory under `<state_dir>/checkpoints/`.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError::Io`] if directory deletion fails.
    pub fn remove_checkpoint(
        &mut self,
        source_sandbox: &str,
        checkpoint_id: &str,
    ) -> Result<(), GVisorRuntimeError> {
        let cp_dir = self.checkpoint_dir(source_sandbox, checkpoint_id);
        if cp_dir.exists() {
            fs::remove_dir_all(cp_dir)?;
        }
        Ok(())
    }

    fn checkpoint_dir(&self, source_sandbox: &str, checkpoint_id: &str) -> PathBuf {
        self.config
            .state_dir
            .join("checkpoints")
            .join(source_sandbox)
            .join(checkpoint_id)
    }

    fn resolve_secret_value(
        &self,
        secret_ref: &str,
        env_name: &str,
        tenant: Option<&str>,
    ) -> Result<String, GVisorRuntimeError> {
        crate::egress_proxy::resolve_proxy_secret(
            &self.secret_resolver,
            &self.config.secret_overrides,
            secret_ref,
            env_name,
            tenant,
        )
        .map_err(GVisorRuntimeError::InvalidBundle)
    }

    fn policy_uses_builtin_proxy(policy: &SandboxPolicy) -> bool {
        crate::egress_proxy::policy_uses_builtin_proxy(policy)
    }

    /// Returns deduplicated, sorted lowercase egress hostnames observed by the
    /// sandbox's host-side `mabox-proxy` instance, when active.
    #[must_use]
    pub fn observed_egress_hosts(&self, id: &SandboxId) -> Vec<String> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.proxy_handle.as_ref())
            .map_or_else(Vec::new, ProxyServerHandle::observed_egress_hosts)
    }

    /// Returns a lock-free handle for reading host-observed egress hostnames
    /// without holding the runtime shard lock.
    #[must_use]
    pub fn observed_egress_hosts_handle(
        &self,
        id: &SandboxId,
    ) -> Option<mabox_proxy::ObservedEgressHostsHandle> {
        self.sandboxes
            .get(id)
            .and_then(|record| record.proxy_handle.as_ref())
            .map(ProxyServerHandle::observed_egress_hosts_handle)
    }

    /// Hot-reloads the running `gVisor` sandbox's host-side `mabox-proxy` policy.
    ///
    /// # Errors
    ///
    /// Returns [`GVisorRuntimeError`] when the sandbox or its active proxy cannot
    /// be found or policy resolution fails.
    pub fn update_egress_proxy_policy(
        &mut self,
        id: &SandboxId,
        network: &NetworkPolicy,
        drain_active: bool,
    ) -> Result<(Option<String>, Option<String>), GVisorRuntimeError> {
        let Some(record) = self.sandboxes.get(id) else {
            return Err(GVisorRuntimeError::InvalidBundle(format!(
                "sandbox {} not found on gVisor runtime",
                id.as_str()
            )));
        };
        let Some(handle) = record.proxy_handle.as_ref() else {
            return Err(GVisorRuntimeError::InvalidBundle(format!(
                "sandbox {} has no active host-side egress proxy for live hot-reload",
                id.as_str()
            )));
        };
        let tenant = record.policy.labels.get("mabox.tenant").map(String::as_str);
        crate::egress_proxy::hot_reload_proxy_handle(
            id,
            handle,
            network,
            drain_active,
            |secret_ref, label| {
                self.resolve_secret_value(secret_ref, label, tenant)
                    .map_err(|e| e.to_string())
            },
        )
        .map_err(GVisorRuntimeError::InvalidBundle)
    }

    fn start_egress_proxy_if_needed(
        &self,
        id: &SandboxId,
        policy: &SandboxPolicy,
        rootfs_dir: &Path,
        bind_ip: IpAddr,
        advertise_ip: IpAddr,
        transparent_sandbox_ip: Option<(bool, IpAddr)>,
    ) -> Result<StartedGVisorProxy, GVisorRuntimeError> {
        let mut normalized = policy.clone();
        normalized.ensure_secret_placeholders();
        if !Self::policy_uses_builtin_proxy(&normalized) {
            return Ok(StartedGVisorProxy::default());
        }

        let tenant = normalized.labels.get("mabox.tenant").map(String::as_str);
        let (proxy_policy, mut proxy_env) = crate::egress_proxy::build_egress_proxy_policy(
            id,
            &normalized,
            self.config.proxy_extra_upstream_ca_pem.clone(),
            self.config.proxy_dns_overrides.clone(),
            |secret_ref, label| {
                self.resolve_secret_value(secret_ref, label, tenant)
                    .map_err(|e| e.to_string())
            },
        )
        .map_err(GVisorRuntimeError::InvalidBundle)?;

        let sandbox_name = id.as_str().to_owned();
        let emit_all = env::var_os("MABOX_PROXY_AUDIT").is_some();
        let audit: AuditCallback = Arc::new(move |event: ProxyAuditEvent| {
            let alert = matches!(
                event.decision,
                ProxyDecision::BlockedCrossHostExfil | ProxyDecision::BlockedPlaintextSecret
            );
            if (emit_all || alert)
                && let Ok(encoded) = event.to_json()
            {
                eprintln!("mabox_proxy_audit sandbox_id={sandbox_name} event={encoded}");
            }
        });

        // Auto-promote host-wide shared pure transparent L7 interception
        // (`IP_TRANSPARENT` `TPROXY` + first-byte protocol sniffing for
        // arbitrary TCP ports + managed DNS, ZERO `HTTP_PROXY` env vars)
        // whenever gVisor `Sandbox` isolation is active; fall back to explicit
        // `HTTP_PROXY` only in `Host` networking mode (Issue #286, AGENTS.md §1).
        let (handle, port, transparent_ports) =
            if let Some((live_linux, sandbox_ip)) = transparent_sandbox_ip {
                let (h, tp) = crate::egress_proxy::register_transparent_sandbox(
                    live_linux,
                    sandbox_ip,
                    proxy_policy,
                    Some(audit),
                )
                .map_err(GVisorRuntimeError::InvalidBundle)?;
                (h, None, Some(tp))
            } else {
                let bind_addr = SocketAddr::new(bind_ip, 0);
                let h = EgressProxyServer::spawn_tcp(bind_addr, proxy_policy, Some(audit))?;
                let p = h.local_addr().map(|a| a.port());
                (h, p, None)
            };

        let needs_mitm_ca = crate::egress_proxy::policy_requires_mitm_ca(&normalized);
        if needs_mitm_ca {
            let ca_dst = rootfs_dir.join(GVISOR_PROXY_CA_REL);
            if let Some(parent) = ca_dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&ca_dst, handle.ca_cert_pem())?;
        }

        if let Some(p) = port {
            let proxy_url = format!("http://{advertise_ip}:{p}");
            proxy_env.insert("HTTP_PROXY".to_owned(), proxy_url.clone());
            proxy_env.insert("HTTPS_PROXY".to_owned(), proxy_url.clone());
            proxy_env.insert("http_proxy".to_owned(), proxy_url.clone());
            proxy_env.insert("https_proxy".to_owned(), proxy_url);
            proxy_env.insert("NO_PROXY".to_owned(), "127.0.0.1,localhost".to_owned());
        }
        if needs_mitm_ca {
            proxy_env.insert("SSL_CERT_FILE".to_owned(), GVISOR_PROXY_CA_PATH.to_owned());
            proxy_env.insert(
                "NODE_EXTRA_CA_CERTS".to_owned(),
                GVISOR_PROXY_CA_PATH.to_owned(),
            );
            proxy_env.insert("CURL_CA_BUNDLE".to_owned(), GVISOR_PROXY_CA_PATH.to_owned());
            proxy_env.insert(
                "REQUESTS_CA_BUNDLE".to_owned(),
                GVISOR_PROXY_CA_PATH.to_owned(),
            );
        }

        Ok(StartedGVisorProxy {
            handle: Some(handle),
            env: proxy_env,
            port,
            transparent_ports,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_and_materialize_oci_source(
        &self,
        image_ref: &str,
        policy: &SandboxPolicy,
    ) -> Result<ResolvedGVisorImage, GVisorRuntimeError> {
        let trimmed = image_ref.trim();
        let image = Path::new(trimmed);
        let candidate = if image.is_absolute() {
            image.to_path_buf()
        } else {
            self.config.bundle_root.join(image)
        };

        // 1. Existing local rootfs directory path.
        if candidate.is_dir() {
            let oci_metadata = load_oci_metadata_from_rootfs(&candidate).unwrap_or_default();
            return Ok(ResolvedGVisorImage {
                rootfs_dir: candidate,
                oci_metadata,
            });
        }

        // 2. CAS tar rootfs archive (`cas://<sha256>`), cached under `<state_dir>/oci-cache/cas-<hex>/`.
        if let Some(cas_res) = parse_cas_ref(trimmed) {
            let digest = cas_res?;
            let hex = digest.as_str();
            let cache_root = self.config.state_dir.join("oci-cache");
            let cache_entry = cache_root.join(format!("cas-{hex}"));
            let cached_rootfs = cache_entry.join("rootfs");
            let marker = cache_entry.join(".complete");
            if !marker.is_file() {
                fs::create_dir_all(&cache_entry)?;
                let (_blob_ref, blob_path) = self.storage.ensure_blob_local(&digest)?;
                let staging = cache_entry.join("rootfs.staging");
                let _ = fs::remove_dir_all(&staging);
                fs::create_dir_all(&staging)?;
                if is_erofs_image_file(&blob_path).unwrap_or(false) {
                    let raw = fs::read(&blob_path)?;
                    let reader = mabox_oci::ErofsImageReader::from_bytes(&raw).map_err(|err| {
                        GVisorRuntimeError::InvalidBundle(format!(
                            "invalid CAS EROFS image {}: {err}",
                            digest.as_str()
                        ))
                    })?;
                    extract_erofs_to_dir(&reader, &staging)
                        .map_err(GVisorRuntimeError::InvalidBundle)?;
                } else {
                    unpack_gvisor_tar_safely(&blob_path, &staging)?;
                }
                let _ = fs::remove_dir_all(&cached_rootfs);
                fs::rename(&staging, &cached_rootfs)?;
                fs::write(&marker, b"ok\n")?;
            }
            let oci_metadata = load_oci_metadata_from_rootfs(&cached_rootfs).unwrap_or_default();
            return Ok(ResolvedGVisorImage {
                rootfs_dir: cached_rootfs,
                oci_metadata,
            });
        }

        // 3. Local OCI Image Layout (`oci-layout:///...`) — always supported offline.
        //    Remote OCI registry refs (`python:3.12-slim`, `nvcr.io/...`) — pulled when enabled.
        let is_local_layout = trimmed.starts_with("oci-layout://");
        let should_pull_oci = is_local_layout
            || (self.config.pull_remote_oci_images
                && template_builder::is_oci_base_image(trimmed)
                && OciSource::parse(trimmed).is_ok());

        if should_pull_oci {
            let cache_key = mabox_oci::compute_step_cache_key("gvisor-oci-v1", trimmed.as_bytes());
            let cache_entry = self
                .config
                .state_dir
                .join("oci-cache")
                .join(format!("oci-{}", &cache_key[..24.min(cache_key.len())]));
            let cached_rootfs = cache_entry.join("rootfs");
            let meta_path = cache_entry.join("oci-metadata.json");
            let marker = cache_entry.join(".complete");

            if marker.is_file() && cached_rootfs.is_dir() {
                let oci_metadata = fs::read(&meta_path)
                    .ok()
                    .and_then(|raw| serde_json::from_slice::<TemplateOciMetadata>(&raw).ok())
                    .or_else(|| load_oci_metadata_from_rootfs(&cached_rootfs))
                    .unwrap_or_default();
                return Ok(ResolvedGVisorImage {
                    rootfs_dir: cached_rootfs,
                    oci_metadata,
                });
            }

            let auth = match policy
                .labels
                .get("mabox.registry_auth_ref")
                .map(String::as_str)
            {
                Some(secret_ref) => RegistryAuth::from_secret_ref(secret_ref)
                    .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?,
                None => RegistryAuth::Anonymous,
            };
            let staging = cache_entry.join("staging");
            let _ = fs::remove_dir_all(&staging);
            fs::create_dir_all(&staging)?;
            let req = OciBuildRequest {
                image_ref: trimmed.to_owned(),
                platform: OciPlatform::host_linux(),
                auth,
                cache_dir: Some(self.config.state_dir.join("oci-blobs")),
                output_dir: staging.clone(),
                guest_agent_bin: None,
                pack_ext4: false,
                ext4_options: Ext4PackOptions::default(),
                pack_erofs: self.erofs_capabilities().supported,
                erofs_options: ErofsPackOptions::default(),
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| {
                    GVisorRuntimeError::InvalidBundle(format!("tokio runtime for OCI pull: {err}"))
                })?;
            let built = rt.block_on(build_rootfs_from_oci(&req)).map_err(|err| {
                GVisorRuntimeError::InvalidBundle(format!(
                    "OCI image pull/unpack {trimmed:?} failed: {err}"
                ))
            })?;
            let oci_metadata = template_builder::oci_config_to_metadata(&built.config);
            if let Some(erofs_src) = &built.erofs_path
                && erofs_src.is_file()
            {
                let cached_erofs = cache_entry.join("rootfs.erofs");
                let _ = fs::remove_file(&cached_erofs);
                let _ = fs::rename(erofs_src, &cached_erofs);
            }
            let _ = fs::remove_dir_all(&cached_rootfs);
            fs::rename(&built.rootfs_dir, &cached_rootfs)?;
            let _ = fs::remove_dir_all(&staging);
            if let Ok(encoded) = serde_json::to_vec_pretty(&oci_metadata) {
                let _ = fs::write(&meta_path, encoded);
            }
            fs::write(&marker, built.resolved_manifest_digest.as_bytes())?;
            return Ok(ResolvedGVisorImage {
                rootfs_dir: cached_rootfs,
                oci_metadata,
            });
        }

        // 4. Fallback to configured default rootfs directory.
        if let Some(default_rootfs) = &self.config.default_rootfs_dir
            && default_rootfs.is_dir()
        {
            let oci_metadata = load_oci_metadata_from_rootfs(default_rootfs).unwrap_or_default();
            return Ok(ResolvedGVisorImage {
                rootfs_dir: default_rootfs.clone(),
                oci_metadata,
            });
        }

        Err(GVisorRuntimeError::InvalidBundle(format!(
            "bundle or rootfs {} is not a directory, OCI ref pulling is disabled or invalid, and no default_rootfs_dir is configured",
            candidate.display()
        )))
    }

    fn prepare_policy_mounts(
        &self,
        bundle_dir: &Path,
        policy: &SandboxPolicy,
    ) -> Result<Vec<Value>, GVisorRuntimeError> {
        let fallback_id = bundle_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("gvisor-sandbox");
        let mut ignored_binds = Vec::new();
        self.prepare_policy_mounts_for_sandbox(fallback_id, bundle_dir, policy, &mut ignored_binds)
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_policy_mounts_for_sandbox(
        &self,
        sandbox_id: &str,
        bundle_dir: &Path,
        policy: &SandboxPolicy,
        extra_vfs_binds: &mut Vec<PreparedHostVfsBind>,
    ) -> Result<Vec<Value>, GVisorRuntimeError> {
        let mut extra_mounts = Vec::new();
        for mount in &policy.mounts {
            let read_only = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
            let rw_opt = if read_only { "ro" } else { "rw" };
            match mount.kind {
                MountKind::Memory => {
                    extra_mounts.push(json!({
                        "destination": mount.mount_path,
                        "type": "tmpfs",
                        "source": "tmpfs",
                        "options": ["nosuid", "nodev", rw_opt, "mode=1777", "size=262144k"]
                    }));
                }
                MountKind::Shadow => {
                    let src = PathBuf::from(&mount.source);
                    if !src.is_dir() {
                        return Err(GVisorRuntimeError::InvalidBundle(format!(
                            "shadow mount {} source {} must be a directory",
                            mount.name, mount.source
                        )));
                    }
                    let dst = bundle_dir
                        .join("shadows")
                        .join(sanitize_id_fragment(&mount.name));
                    copy_tree_cow_with_hides(&src, &dst, &mount.hide_paths)?;
                    extra_mounts.push(json!({
                        "destination": mount.mount_path,
                        "type": "bind",
                        "source": dst.display().to_string(),
                        "options": ["rbind", rw_opt, "nosuid", "nodev"]
                    }));
                }
                MountKind::HostPath => {
                    if !self.config.local_dev {
                        return Err(GVisorRuntimeError::InvalidBundle(format!(
                            "host_path mount {} is forbidden in cloud gVisor mode; use Shadow, Memory, or ObjectStore",
                            mount.name
                        )));
                    }
                    extra_mounts.push(json!({
                        "destination": mount.mount_path,
                        "type": "bind",
                        "source": mount.source,
                        "options": ["rbind", rw_opt, "nosuid", "nodev"]
                    }));
                }
                MountKind::Block => {
                    return Err(GVisorRuntimeError::Unsupported(
                        "persistent block mount requires a Firecracker microVM runtime",
                    ));
                }
                MountKind::Volume => {
                    let Some(cfg) = mount.volume.as_ref() else {
                        return Err(GVisorRuntimeError::InvalidBundle(format!(
                            "volume mount {} is missing volume configuration",
                            mount.name
                        )));
                    };
                    if mabox_control::is_colocated_shared_posix_mount(cfg) {
                        let tenant = policy
                            .labels
                            .get("mabox.tenant")
                            .map_or("default", String::as_str);
                        let subpath = cfg.shared_posix.as_ref().and_then(|c| c.subpath.as_deref());
                        let acquired = self
                            .shared_posix_volumes
                            .acquire_mount(
                                tenant,
                                &cfg.volume_id,
                                sandbox_id,
                                cfg.size_mib,
                                cfg.epoch,
                                subpath,
                                cfg.forked_from.as_deref(),
                            )
                            .map_err(GVisorRuntimeError::InvalidBundle)?;
                        let ro = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
                        extra_mounts.push(json!({
                            "destination": mount.mount_path,
                            "type": "bind",
                            "source": acquired.host_path.display().to_string(),
                            "options": ["rbind", rw_opt, "nosuid", "nodev"]
                        }));
                        // Attach `dev.gvisor.spec.mount.<name>.share=shared` so runsc
                        // keeps `directfs`/gofer coherent with sibling co-located sandboxes (#144).
                        extra_vfs_binds.push(PreparedHostVfsBind {
                            mount_name: mount.name.clone(),
                            host_dir: acquired.host_path,
                            guest_mount_path: mount.mount_path.clone(),
                            read_only: ro,
                        });
                    } else {
                        return Err(GVisorRuntimeError::Unsupported(
                            "persistent block/volume mount requires a Firecracker microVM runtime",
                        ));
                    }
                }
                MountKind::ObjectStore | MountKind::OciImage | MountKind::VirtualFs => {
                    // Handled by host-managed `SandboxVfsManager` (ADR-015).
                }
            }
        }
        if let Some(harness) = &policy.resolved_harness {
            let src = Path::new(&harness.artifact_ref);
            if src.is_dir() {
                extra_mounts.push(json!({
                    "destination": harness.mount_path,
                    "type": "bind",
                    "source": src.display().to_string(),
                    "options": ["rbind", "ro", "nosuid", "nodev"]
                }));
                let host_bin_dir = src.join(&harness.bin_rel_path);
                for target in &harness.override_paths {
                    if let Some(basename) = target.rsplit('/').next().filter(|n| !n.is_empty()) {
                        let host_bin = host_bin_dir.join(basename);
                        if host_bin.is_file() {
                            extra_mounts.push(json!({
                                "destination": target,
                                "type": "bind",
                                "source": host_bin.display().to_string(),
                                "options": ["bind", "ro", "nosuid", "nodev"]
                            }));
                        }
                    }
                }
            }
        }
        if !policy.resolved_package_caches.is_empty() {
            let tenant = policy.labels.get("mabox.tenant").map(String::as_str);
            let overlays = crate::package_cache::prepare_sandbox_package_cache_overlays(
                &self.storage,
                bundle_dir,
                &policy.resolved_package_caches,
                tenant,
                self.config.use_overlayfs,
            )
            .map_err(GVisorRuntimeError::InvalidBundle)?;
            for ov in overlays {
                extra_mounts.push(json!({
                    "destination": ov.mount_path,
                    "type": "bind",
                    "source": ov.merged_dir.display().to_string(),
                    "options": ["rbind", "rw", "nosuid", "nodev"]
                }));
            }
        }
        Ok(extra_mounts)
    }

    fn effective_network_mode(&self, policy: &SandboxPolicy) -> GVisorNetworkMode {
        if matches!(policy.network.mode, mabox_control::NetworkMode::Tap)
            && self.config.network_mode == GVisorNetworkMode::None
        {
            GVisorNetworkMode::Sandbox
        } else {
            self.config.network_mode
        }
    }

    #[allow(clippy::too_many_lines)]
    fn setup_network_and_proxy(
        &mut self,
        id: &SandboxId,
        policy: &SandboxPolicy,
        bundle_dir: &Path,
        rootfs_dir: &Path,
        effective_net_mode: GVisorNetworkMode,
    ) -> Result<PreparedGVisorNetwork, GVisorRuntimeError> {
        if effective_net_mode == GVisorNetworkMode::Sandbox {
            let live_linux_tproxy =
                self.config.network_backend == GVisorNetworkBackend::LinuxSystem;
            let needs_l7_proxy = Self::policy_uses_builtin_proxy(policy);

            let (mut proxy_handle, mut proxy_env, proxy_port, transparent_ports) =
                if needs_l7_proxy && live_linux_tproxy {
                    let tp = crate::egress_proxy::ensure_live_tproxy_ports()
                        .map_err(GVisorRuntimeError::InvalidBundle)?;
                    (None, BTreeMap::new(), None, Some(tp))
                } else {
                    let StartedGVisorProxy {
                        handle,
                        env,
                        port,
                        transparent_ports,
                    } = self.start_egress_proxy_if_needed(
                        id,
                        policy,
                        rootfs_dir,
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        Some((false, IpAddr::V4(Ipv4Addr::LOCALHOST))),
                    )?;
                    (handle, env, port, transparent_ports)
                };

            match self.platform.acquire_network_with_transparent(
                &policy.network,
                proxy_port,
                transparent_ports,
                bundle_dir,
            ) {
                Ok(att) => {
                    if needs_l7_proxy && live_linux_tproxy {
                        match self.start_egress_proxy_if_needed(
                            id,
                            policy,
                            rootfs_dir,
                            IpAddr::V4(Ipv4Addr::LOCALHOST),
                            IpAddr::V4(Ipv4Addr::LOCALHOST),
                            Some((true, IpAddr::V4(att.container_ip))),
                        ) {
                            Ok(started) => {
                                proxy_handle = started.handle;
                                proxy_env = started.env;
                            }
                            Err(err) => {
                                self.platform.release_network(&att);
                                return Err(err);
                            }
                        }
                    }
                    if let Some(port) = proxy_port {
                        let proxy_url = format!("http://{}:{port}", att.host_ip);
                        proxy_env.insert("HTTP_PROXY".to_owned(), proxy_url.clone());
                        proxy_env.insert("HTTPS_PROXY".to_owned(), proxy_url.clone());
                        proxy_env.insert("http_proxy".to_owned(), proxy_url.clone());
                        proxy_env.insert("https_proxy".to_owned(), proxy_url);
                    }
                    if let Ok(meta_bytes) = serde_json::to_vec_pretty(&att) {
                        let _ = fs::write(bundle_dir.join("gvisor-network.json"), meta_bytes);
                    }
                    if let Err(err) = write_gvisor_resolv_conf(rootfs_dir) {
                        if let Some(mut h) = proxy_handle.take() {
                            h.shutdown();
                        }
                        self.platform.release_network(&att);
                        return Err(err);
                    }
                    return Ok(PreparedGVisorNetwork {
                        network: Some(att),
                        proxy_handle,
                        proxy_env,
                    });
                }
                Err(err) => {
                    if let Some(mut h) = proxy_handle.take() {
                        h.shutdown();
                    }
                    return Err(GVisorRuntimeError::InvalidBundle(err));
                }
            }
        }

        if effective_net_mode == GVisorNetworkMode::Host {
            let StartedGVisorProxy {
                handle: mut proxy_handle,
                env: proxy_env,
                ..
            } = self.start_egress_proxy_if_needed(
                id,
                policy,
                rootfs_dir,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                None,
            )?;
            if host_network_egress_allowed(&policy.network)
                && let Err(err) =
                    write_gvisor_host_resolv_conf(rootfs_dir, Path::new("/etc/resolv.conf"))
            {
                if let Some(mut h) = proxy_handle.take() {
                    h.shutdown();
                }
                return Err(err);
            }
            return Ok(PreparedGVisorNetwork {
                network: None,
                proxy_handle,
                proxy_env,
            });
        }

        Ok(PreparedGVisorNetwork::default())
    }

    /// Resolves an optional read-only `.erofs` backing for L2 `gVisor` native
    /// in-Sentry EROFS from:
    /// 1. Template-published `policy.template_erofs_digest` (local CAS or lazy
    ///    256 KiB `RootfsChunkIndex` + `#85` peer cache),
    /// 2. Direct local `.erofs` file path (`spec.image_ref`),
    /// 3. Direct `cas://<sha256>` blob carrying EROFS v1 magic,
    /// 4. Cached OCI image `.erofs` artifact (auto-packed on OCI pull when
    ///    `runsc` supports EROFS).
    #[allow(clippy::too_many_lines)]
    fn resolve_erofs_backing_for_launch(
        &self,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Option<(ErofsBackingSource, TemplateOciMetadata)> {
        let sparse_cache = self.config.state_dir.join("erofs-sparse");

        // 1. Explicit template EROFS digest (complete local/recovered CAS blob,
        //    never an unbacked sparse file — #292).
        if let Some(raw_digest) = policy.template_erofs_digest.as_deref() {
            let trimmed = raw_digest.strip_prefix("cas://").unwrap_or(raw_digest);
            if let Ok(digest) = Digest::parse(trimmed)
                && let Ok(Some(backing)) =
                    resolve_complete_cas_erofs_backing(&self.storage, &sparse_cache, &digest)
            {
                return Some((backing, TemplateOciMetadata::default()));
            }
        }

        let trimmed = spec.image_ref.trim();
        let image = Path::new(trimmed);
        let candidate = if image.is_absolute() {
            image.to_path_buf()
        } else {
            self.config.bundle_root.join(image)
        };

        // 2. Direct local `.erofs` image file.
        if candidate.is_file()
            && is_erofs_image_file(&candidate).unwrap_or(false)
            && let Ok(meta) = fs::metadata(&candidate)
        {
            return Some((
                ErofsBackingSource::LocalFile {
                    path: candidate,
                    digest: None,
                    size_bytes: meta.len(),
                },
                TemplateOciMetadata::default(),
            ));
        }

        // 3. Direct `cas://<sha256>` EROFS image (complete local/recovered CAS blob),
        //    or on-demand zero-mount `L3 ext4 -> .erofs` lazy conversion (`singleflight`).
        if let Some(Ok(digest)) = parse_cas_ref(trimmed) {
            if let Ok(Some(backing)) =
                resolve_complete_cas_erofs_backing(&self.storage, &sparse_cache, &digest)
            {
                return Some((backing, TemplateOciMetadata::default()));
            }
            if let Ok(Some(converted)) = crate::lazy_erofs::global_lazy_erofs_coordinator()
                .ensure_erofs_for_cas_ext4(&self.storage, &self.config.state_dir, &digest, None)
                && let Ok(Some(backing)) = resolve_complete_cas_erofs_backing(
                    &self.storage,
                    &sparse_cache,
                    &converted.erofs_digest,
                )
            {
                return Some((backing, TemplateOciMetadata::default()));
            }
        }

        // 4. OCI image (`oci-layout://` or remote OCI ref when enabled): materialize/cache
        //    its deterministic `rootfs.erofs` alongside `oci-metadata.json`.
        let is_local_layout = trimmed.starts_with("oci-layout://");
        let should_pull_oci = is_local_layout
            || (self.config.pull_remote_oci_images
                && template_builder::is_oci_base_image(trimmed)
                && OciSource::parse(trimmed).is_ok());
        if should_pull_oci {
            let cache_key = mabox_oci::compute_step_cache_key("gvisor-oci-v1", trimmed.as_bytes());
            let cache_entry = self
                .config
                .state_dir
                .join("oci-cache")
                .join(format!("oci-{}", &cache_key[..24.min(cache_key.len())]));
            let cached_erofs = cache_entry.join("rootfs.erofs");
            let meta_path = cache_entry.join("oci-metadata.json");
            let marker = cache_entry.join(".complete");

            if marker.is_file()
                && cached_erofs.is_file()
                && is_erofs_image_file(&cached_erofs).unwrap_or(false)
                && let Ok(meta) = fs::metadata(&cached_erofs)
            {
                let oci_metadata = fs::read(&meta_path)
                    .ok()
                    .and_then(|raw| serde_json::from_slice::<TemplateOciMetadata>(&raw).ok())
                    .unwrap_or_default();
                return Some((
                    ErofsBackingSource::LocalFile {
                        path: cached_erofs,
                        digest: None,
                        size_bytes: meta.len(),
                    },
                    oci_metadata,
                ));
            }

            // Trigger standard OCI cache population (which packs `rootfs.erofs` when
            // `erofs_capabilities().supported`), then return the cached `.erofs` file.
            if let Ok(resolved) = self.resolve_and_materialize_oci_source(trimmed, policy) {
                if !cached_erofs.is_file() && resolved.rootfs_dir.is_dir() {
                    let _ = pack_erofs_rootfs(
                        &resolved.rootfs_dir,
                        &cached_erofs,
                        &ErofsPackOptions::default(),
                    );
                }
                if cached_erofs.is_file()
                    && is_erofs_image_file(&cached_erofs).unwrap_or(false)
                    && let Ok(meta) = fs::metadata(&cached_erofs)
                {
                    return Some((
                        ErofsBackingSource::LocalFile {
                            path: cached_erofs,
                            digest: None,
                            size_bytes: meta.len(),
                        },
                        resolved.oci_metadata,
                    ));
                }
            }
        }

        None
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_bundle(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
        allocated_gpus: &[String],
    ) -> Result<PreparedGVisorBundle, GVisorRuntimeError> {
        let image = Path::new(spec.image_ref.trim());
        let candidate = if image.is_absolute() {
            image.to_path_buf()
        } else {
            self.config.bundle_root.join(image)
        };
        let effective_network_mode = self.effective_network_mode(policy);

        let is_prebuilt = candidate.is_dir() && candidate.join("config.json").is_file();
        let erofs_caps = self.erofs_capabilities().clone();
        let resolved_erofs = if !is_prebuilt && erofs_caps.supported {
            self.resolve_erofs_backing_for_launch(spec, policy)
        } else {
            None
        };
        let bundle_kind = if is_prebuilt {
            mabox_core::fsm::node::GVisorBundleKind::Prebuilt
        } else {
            mabox_core::fsm::node::GVisorBundleKind::Generated
        };
        let erofs_avail = if resolved_erofs.is_some() {
            mabox_core::fsm::node::ErofsBackingAvailability::Available
        } else {
            mabox_core::fsm::node::ErofsBackingAvailability::Unavailable
        };
        let overlay_pref = if !self.config.use_overlayfs {
            mabox_core::fsm::node::HostOverlayPreference::Disabled
        } else if self.config.prefer_lazy_oci_vfs {
            mabox_core::fsm::node::HostOverlayPreference::LazyVfsOverlay
        } else {
            mabox_core::fsm::node::HostOverlayPreference::EagerOverlay
        };
        let strategy = mabox_core::fsm::node::evaluate_gvisor_rootfs_strategy(
            bundle_kind,
            erofs_caps.supported,
            erofs_avail,
            overlay_pref,
        );

        // 1) Prebuilt OCI bundle with `config.json` (preserves legacy caller & CI compat).
        if strategy == mabox_core::fsm::node::GVisorRootfsStrategy::PrebuiltBundle {
            let rootfs_dir = candidate.join("rootfs");
            return Ok(PreparedGVisorBundle {
                bundle_dir: candidate,
                rootfs_dir,
                image_ref: spec.image_ref.clone(),
                owns_bundle: false,
                overlay_mounted: false,
                erofs_rootfs: None,
                vfs_transport_mode: self.vfs_transport_mode(),
                lisafs_mounts: Vec::new(),
                effective_network_mode,
                network: None,
                proxy_handle: None,
                pinned_cpus: None,
            });
        }

        let bundle_dir = self.config.state_dir.join("bundles").join(id.as_str());
        let rootfs_dir = bundle_dir.join("rootfs");
        if bundle_dir.exists() {
            unmount_overlay_if_mounted(&rootfs_dir);
            fs::remove_dir_all(&bundle_dir)?;
        }
        fs::create_dir_all(&rootfs_dir)?;

        // 2) Native in-Sentry EROFS fast path (P0 — zero Gofer/LISAFS hops for rootfs!).
        // Fail safe to host overlayfs whenever a writable rootfs is requested but
        // `runsc` did not advertise `--overlay2` support, preventing a silent
        // read-only EROFS `/` mount (Issue #279).
        let can_use_native_erofs = self.config.read_only_rootfs || erofs_caps.overlay2_supported;
        let mut erofs_attachment: Option<GVisorErofsAttachment> = None;
        let resolved_oci_metadata;
        let overlay_mounted = if strategy
            == mabox_core::fsm::node::GVisorRootfsStrategy::NativeSentryErofs
            && can_use_native_erofs
            && let Some((backing, oci_meta)) = resolved_erofs
            && let Ok(erofs_host_path) = backing.prepare_complete_host_backing()
        {
            resolved_oci_metadata = oci_meta;
            let overlay2_self = erofs_caps.overlay2_supported && !self.config.read_only_rootfs;
            erofs_attachment = Some(GVisorErofsAttachment {
                image_path: erofs_host_path,
                digest: backing.digest().map(str::to_owned),
                overlay2_self,
            });
            false
        } else {
            // 3) Fallback: Optional lazy `mabox-vfs` OCI `lowerdir` (PR #66 integration).
            let mut lazy_oci_lower: Option<PathBuf> = None;
            if strategy == mabox_core::fsm::node::GVisorRootfsStrategy::HostOverlayWithLazyVfs
                && let Some(vfs_mgr) = &self.config.vfs_manager
                && !spec.image_ref.trim().is_empty()
                && !Path::new(spec.image_ref.trim()).is_dir()
                && !spec.image_ref.trim().starts_with("cas://")
                && !spec.image_ref.trim().starts_with("oci-layout://")
            {
                let tenant_id = policy
                    .labels
                    .get("mabox.tenant")
                    .map_or("default", String::as_str);
                let reg_auth = policy
                    .labels
                    .get("mabox.registry_auth_ref")
                    .map(String::as_str);
                let secrets_map: HashMap<String, String> = self
                    .config
                    .secret_overrides
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                if let Ok(Some(bind)) = attach_lazy_oci_vfs_lowerdir(
                    vfs_mgr,
                    id.as_str(),
                    tenant_id,
                    spec.image_ref.trim(),
                    reg_auth,
                    None,
                    &secrets_map,
                ) {
                    lazy_oci_lower = Some(bind.host_dir);
                }
            }

            // 4) Standard eager OCI / CAS / local dir rootfs materialization.
            let resolved_img = if let Some(lower_dir) = lazy_oci_lower {
                ResolvedGVisorImage {
                    rootfs_dir: lower_dir,
                    oci_metadata: TemplateOciMetadata::default(),
                }
            } else {
                match self.resolve_and_materialize_oci_source(&spec.image_ref, policy) {
                    Ok(img) => img,
                    Err(err) => {
                        if let Some(erofs_digest) = policy.template_erofs_digest.as_deref() {
                            let cas_erofs = if erofs_digest.starts_with("cas://") {
                                erofs_digest.to_owned()
                            } else {
                                format!("cas://{erofs_digest}")
                            };
                            self.resolve_and_materialize_oci_source(&cas_erofs, policy)
                                .map_err(|_| err)?
                        } else {
                            return Err(err);
                        }
                    }
                }
            };
            resolved_oci_metadata = resolved_img.oci_metadata;
            materialize_overlay_or_cow(
                &resolved_img.rootfs_dir,
                &bundle_dir,
                &rootfs_dir,
                self.config.use_overlayfs,
                None,
            )?
        };

        let probed_vfs_mode = self.vfs_transport_mode();
        let mut effective_vfs_mode = probed_vfs_mode;
        let mut extra_vfs_binds = Vec::new();
        let mut extra_lisafs_mounts = Vec::new();
        if let Some(vfs_mgr) = &self.config.vfs_manager {
            let tenant_id = policy
                .labels
                .get("mabox.tenant")
                .map_or("default", String::as_str);
            let empty_secrets = HashMap::new();
            let vfs_mounts: Vec<&mabox_control::MountSpec> = policy
                .mounts
                .iter()
                .filter(|m| {
                    matches!(
                        m.kind,
                        MountKind::ObjectStore | MountKind::OciImage | MountKind::VirtualFs
                    )
                })
                .collect();

            if !vfs_mounts.is_empty() {
                let mut attached_direct_lisafs = false;
                if probed_vfs_mode == GVisorVfsTransportMode::DirectLisafsUds {
                    for mount in &vfs_mounts {
                        if let Err(err) = vfs_mgr.attach_mount_spec(
                            id.as_str(),
                            tenant_id,
                            1,
                            mount,
                            &empty_secrets,
                            false,
                        ) {
                            vfs_mgr.teardown_sandbox(id.as_str(), None);
                            if overlay_mounted {
                                unmount_overlay_if_mounted(&rootfs_dir);
                            }
                            let _ = fs::remove_dir_all(&bundle_dir);
                            return Err(GVisorRuntimeError::InvalidBundle(format!(
                                "failed to attach VFS mount {:?}: {err}",
                                mount.name
                            )));
                        }
                    }
                    let lisafs_dir = bundle_dir.join("lisafs");
                    if let Ok(bound) = vfs_mgr.bind_lisafs_mounts(id.as_str(), &lisafs_dir) {
                        extra_lisafs_mounts = bound;
                        attached_direct_lisafs = true;
                    } else {
                        // Graceful fallback to host `/dev/fuse` bind-mount when UDS binding
                        // is unsupported or fails on this host.
                        vfs_mgr.teardown_sandbox(id.as_str(), None);
                        effective_vfs_mode = GVisorVfsTransportMode::GoferHostFuse;
                    }
                }

                if !attached_direct_lisafs {
                    for mount in &vfs_mounts {
                        match vfs_mgr.attach_mount_spec(
                            id.as_str(),
                            tenant_id,
                            1,
                            mount,
                            &empty_secrets,
                            cfg!(target_os = "linux"),
                        ) {
                            Ok(Some(bind)) => extra_vfs_binds.push(bind),
                            Ok(None) => {}
                            Err(err) => {
                                vfs_mgr.teardown_sandbox(id.as_str(), None);
                                if overlay_mounted {
                                    unmount_overlay_if_mounted(&rootfs_dir);
                                }
                                let _ = fs::remove_dir_all(&bundle_dir);
                                return Err(GVisorRuntimeError::InvalidBundle(format!(
                                    "failed to attach VFS mount {:?}: {err}",
                                    mount.name
                                )));
                            }
                        }
                    }
                }
            }
        }

        let mut extra_mounts = match self.prepare_policy_mounts_for_sandbox(
            id.as_str(),
            &bundle_dir,
            policy,
            &mut extra_vfs_binds,
        ) {
            Ok(m) => m,
            Err(err) => {
                self.shared_posix_volumes.release_sandbox(id.as_str());
                if let Some(vfs_mgr) = &self.config.vfs_manager {
                    vfs_mgr.teardown_sandbox(id.as_str(), None);
                }
                if overlay_mounted {
                    unmount_overlay_if_mounted(&rootfs_dir);
                }
                let _ = fs::remove_dir_all(&bundle_dir);
                return Err(err);
            }
        };

        let PreparedGVisorNetwork {
            network,
            mut proxy_handle,
            proxy_env,
        } = match self.setup_network_and_proxy(
            id,
            policy,
            &bundle_dir,
            &rootfs_dir,
            effective_network_mode,
        ) {
            Ok(res) => res,
            Err(err) => {
                if let Some(vfs_mgr) = &self.config.vfs_manager {
                    vfs_mgr.teardown_sandbox(id.as_str(), None);
                }
                crate::package_cache::cleanup_sandbox_package_cache_overlays(&bundle_dir);
                if overlay_mounted {
                    unmount_overlay_if_mounted(&rootfs_dir);
                }
                let _ = fs::remove_dir_all(&bundle_dir);
                return Err(err);
            }
        };

        // When Sentry mounts `/` directly from an immutable `.erofs` image, bind-mount
        // generated `/etc/resolv.conf` and `/etc/mabox/proxy-ca.pem` explicitly so the
        // container sees runtime DNS & MITM proxy CA without touching the EROFS lower layer.
        if erofs_attachment.is_some() {
            let resolv_src = rootfs_dir.join("etc/resolv.conf");
            if resolv_src.is_file() {
                extra_mounts.push(json!({
                    "destination": "/etc/resolv.conf",
                    "type": "bind",
                    "source": resolv_src.display().to_string(),
                    "options": ["bind", "ro", "nosuid", "nodev"]
                }));
            }
            let proxy_ca_src = rootfs_dir.join(GVISOR_PROXY_CA_REL);
            if proxy_ca_src.is_file() {
                extra_mounts.push(json!({
                    "destination": GVISOR_PROXY_CA_PATH,
                    "type": "bind",
                    "source": proxy_ca_src.display().to_string(),
                    "options": ["bind", "ro", "nosuid", "nodev"]
                }));
            }
        }

        // Ensure configured working directory exists inside the rootfs so `runsc run`
        // never fails on a missing OCI `WORKDIR`.
        let effective_cwd = policy
            .template_workdir
            .as_deref()
            .or(resolved_oci_metadata.working_dir.as_deref())
            .filter(|dir| dir.starts_with('/'));
        if erofs_attachment.is_none()
            && let Some(cwd_path) = effective_cwd
        {
            let rel = cwd_path.trim_start_matches('/');
            if !rel.is_empty() && !rel.contains("..") {
                let _ = fs::create_dir_all(rootfs_dir.join(rel));
            }
        }

        let cpu_millicores = effective_cpu_millicores(spec.vcpu_count, policy.cpu_millicores);
        let mem_bytes = u64::from(spec.memory_mib).saturating_mul(1024 * 1024);
        let pinned_cpus = self.platform.pin_cpus(cpu_millicores);
        let memory_high_bytes = self.platform.cgroup_memory_high_bytes(mem_bytes);
        let memory_swap_max_bytes = self.platform.cgroup_memory_swap_max_bytes(mem_bytes);

        // Modern `runsc` ignores `--overlay2=root:self` for `dev.gvisor.spec.rootfs.type=erofs`
        // and mounts `/` read-only unless `dev.gvisor.spec.rootfs.overlay=memory` is explicitly
        // set in OCI annotations (#292).
        let erofs_overlay_mode = erofs_attachment.as_ref().and_then(|_att| {
            if self.config.read_only_rootfs {
                None
            } else {
                Some("memory".to_owned())
            }
        });
        let nvproxy_host_spec = prepare_nvproxy_host_spec_for_gpus(
            allocated_gpus,
            Path::new("/proc/driver/nvidia"),
            Path::new("/dev/nvidia-uvm"),
            &bundle_dir,
        );
        let (surplus_cpuset, surplus_cpu_weight, surplus_io_weight) =
            resolve_surplus_spec_overrides(
                self.config.surplus_partition.as_ref(),
                allocated_gpus.is_empty(),
                pinned_cpus.as_ref().map(|p| p.cpuset_cpus().to_owned()),
            );
        let overrides = GVisorSpecOverrides {
            oci_metadata: resolved_oci_metadata,
            rootfs_dir: erofs_attachment.is_none().then(|| rootfs_dir.clone()),
            extra_mounts,
            extra_env: proxy_env,
            netns_path: network.as_ref().map(|a| a.netns_path.clone()),
            run_oci_entrypoint: self.config.run_oci_entrypoint,
            pause_bin: self.config.pause_bin.clone(),
            read_only_rootfs: self.config.read_only_rootfs,
            extra_vfs_binds,
            extra_lisafs_mounts: extra_lisafs_mounts.clone(),
            cpuset_cpus: surplus_cpuset,
            cpuset_mems: pinned_cpus
                .as_ref()
                .and_then(|p| p.cpuset_mems().map(str::to_owned)),
            cpu_weight: surplus_cpu_weight,
            io_weight: surplus_io_weight,
            memory_high_bytes,
            erofs_rootfs_image: erofs_attachment.as_ref().map(|a| a.image_path.clone()),
            erofs_overlay_mode,
            memory_swap_max_bytes,
            nvproxy_host_spec,
            cuda_mps_pipe_directory: self.config.cuda_mps_pipe_directory.clone(),
            host_gpu_vram_mib: self.config.gpu_vram_mib,
        };

        let spec_json = build_gvisor_oci_spec_json_with_options(
            id.as_str(),
            spec,
            policy,
            allocated_gpus,
            effective_network_mode,
            self.config.pids_limit,
            &overrides,
        );
        let rendered = match serde_json::to_vec_pretty(&spec_json) {
            Ok(bytes) => bytes,
            Err(err) => {
                if let Some(mut h) = proxy_handle.take() {
                    h.shutdown();
                }
                if let Some(att) = &network {
                    self.platform.release_network(att);
                }
                if let Some(vfs_mgr) = &self.config.vfs_manager {
                    vfs_mgr.teardown_sandbox(id.as_str(), None);
                }
                crate::package_cache::cleanup_sandbox_package_cache_overlays(&bundle_dir);
                if overlay_mounted {
                    unmount_overlay_if_mounted(&rootfs_dir);
                }
                let _ = fs::remove_dir_all(&bundle_dir);
                return Err(GVisorRuntimeError::InvalidBundle(format!(
                    "failed to serialize OCI config.json: {err}"
                )));
            }
        };
        if let Err(err) = fs::write(bundle_dir.join("config.json"), rendered) {
            if let Some(mut h) = proxy_handle.take() {
                h.shutdown();
            }
            if let Some(att) = &network {
                self.platform.release_network(att);
            }
            if let Some(vfs_mgr) = &self.config.vfs_manager {
                vfs_mgr.teardown_sandbox(id.as_str(), None);
            }
            crate::package_cache::cleanup_sandbox_package_cache_overlays(&bundle_dir);
            if overlay_mounted {
                unmount_overlay_if_mounted(&rootfs_dir);
            }
            let _ = fs::remove_dir_all(&bundle_dir);
            return Err(GVisorRuntimeError::Io(err));
        }

        Ok(PreparedGVisorBundle {
            bundle_dir,
            rootfs_dir,
            image_ref: spec.image_ref.clone(),
            owns_bundle: true,
            overlay_mounted,
            erofs_rootfs: erofs_attachment,
            vfs_transport_mode: effective_vfs_mode,
            lisafs_mounts: extra_lisafs_mounts,
            effective_network_mode,
            network,
            proxy_handle,
            pinned_cpus,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn reserve_with_policy(
        &mut self,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(u64, u64, Vec<String>), GVisorRuntimeError> {
        let cpu_millicores = u64::from(effective_cpu_millicores(
            spec.vcpu_count,
            policy.cpu_millicores,
        ));
        let memory_mib = u64::from(spec.memory_mib);

        let available_millicores = self
            .config
            .effective_capacity_cpu_millicores()
            .map(|cap| cap.saturating_sub(self.used_cpu_millicores));
        let available_memory_mib = if self.config.capacity_memory_mib == 0 {
            None
        } else {
            Some(
                self.config
                    .capacity_memory_mib
                    .saturating_sub(self.used_memory_mib),
            )
        };

        if available_millicores.is_some_and(|avail| cpu_millicores > avail)
            || available_memory_mib.is_some_and(|avail| memory_mib > avail)
        {
            let requested_vcpus = u32::try_from(cpu_millicores.div_ceil(1_000)).unwrap_or(u32::MAX);
            let available_vcpus =
                available_millicores.map(|m| u32::try_from(m / 1_000).unwrap_or(u32::MAX));
            return Err(GVisorRuntimeError::Capacity {
                requested_vcpus,
                requested_memory_mib: memory_mib,
                available_vcpus,
                available_memory_mib,
            });
        }

        let requested_gpus = u32::from(policy.gpu_count);
        let mut allocated_gpus = Vec::new();
        if requested_gpus > 0 {
            if !self.config.nvproxy {
                return Err(GVisorRuntimeError::GpuUnavailable {
                    requested_gpus,
                    available_gpus: 0,
                    reason: "gVisor --nvproxy is disabled on this node".to_owned(),
                });
            }
            let pool = self.config.effective_gpu_devices();
            let mut gpu_guard = self
                .allocated_gpu_devices
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut vram_guard = self
                .allocated_gpu_vram_mib
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let take_count = usize::try_from(requested_gpus).unwrap_or(0);
            if let Some(req_vram) = policy.gpu_vram_mib {
                if req_vram == 0 {
                    return Err(GVisorRuntimeError::GpuUnavailable {
                        requested_gpus,
                        available_gpus: 0,
                        reason: "fractional gpu_vram_mib must be > 0".to_owned(),
                    });
                }
                let mut chosen = Vec::with_capacity(take_count);
                for dev in &pool {
                    if gpu_guard.contains(dev) {
                        continue;
                    }
                    let used = vram_guard.get(dev).copied().unwrap_or(0);
                    if self.config.gpu_vram_mib.saturating_sub(used) >= req_vram {
                        chosen.push(dev.clone());
                        if chosen.len() == take_count {
                            break;
                        }
                    }
                }
                if chosen.len() < take_count {
                    return Err(GVisorRuntimeError::GpuUnavailable {
                        requested_gpus,
                        available_gpus: u32::try_from(chosen.len()).unwrap_or(0),
                        reason: "insufficient fractional NVIDIA GPU VRAM headroom on this host"
                            .to_owned(),
                    });
                }
                for dev in &chosen {
                    let entry = vram_guard.entry(dev.clone()).or_insert(0);
                    *entry = entry.saturating_add(req_vram);
                }
                allocated_gpus.extend(chosen);
            } else {
                let idle_pool: Vec<String> = pool
                    .into_iter()
                    .filter(|dev| vram_guard.get(dev).copied().unwrap_or(0) == 0)
                    .collect();
                match mabox_core::fsm::node::resource_pool::allocate_exclusive_from_pool(
                    &idle_pool,
                    &mut gpu_guard,
                    take_count,
                ) {
                    Ok(chosen) => allocated_gpus.extend(chosen),
                    Err(avail) => {
                        return Err(GVisorRuntimeError::GpuUnavailable {
                            requested_gpus,
                            available_gpus: u32::try_from(avail).unwrap_or(u32::MAX),
                            reason: "insufficient unallocated NVIDIA GPU slots on this host"
                                .to_owned(),
                        });
                    }
                }
            }
        }

        self.used_cpu_millicores = self.used_cpu_millicores.saturating_add(cpu_millicores);
        self.used_memory_mib = self.used_memory_mib.saturating_add(memory_mib);
        Ok((cpu_millicores, memory_mib, allocated_gpus))
    }

    fn release_resources(&mut self, cpu_millicores: u64, memory_mib: u64, gpus: &[String]) {
        self.release_resources_with_vram(cpu_millicores, memory_mib, gpus, None);
    }

    fn release_resources_with_vram(
        &mut self,
        cpu_millicores: u64,
        memory_mib: u64,
        gpus: &[String],
        gpu_vram_mib: Option<u32>,
    ) {
        self.used_cpu_millicores = self.used_cpu_millicores.saturating_sub(cpu_millicores);
        self.used_memory_mib = self.used_memory_mib.saturating_sub(memory_mib);
        if !gpus.is_empty() {
            if let Some(req_vram) = gpu_vram_mib {
                let mut vram_guard = self
                    .allocated_gpu_vram_mib
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for dev in gpus {
                    if let Some(used) = vram_guard.get_mut(dev) {
                        *used = used.saturating_sub(req_vram);
                    }
                }
            } else {
                let mut gpu_guard = self
                    .allocated_gpu_devices
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                for dev in gpus {
                    gpu_guard.remove(dev);
                }
            }
        }
    }

    fn command_for(&self, network_mode: GVisorNetworkMode, nvproxy: bool) -> Command {
        self.command_for_with_overlay2(network_mode, nvproxy, None)
    }

    fn command_for_with_overlay2(
        &self,
        network_mode: GVisorNetworkMode,
        nvproxy: bool,
        overlay2_override: Option<&str>,
    ) -> Command {
        let mut command = Command::new(&self.config.runsc_bin);
        let erofs_overlay2_self = overlay2_override == Some("root:self");
        for arg in build_runsc_base_args_with_nvproxy_options(
            &self.config.state_dir,
            self.config.platform,
            network_mode,
            nvproxy,
            erofs_overlay2_self,
            self.config.nvproxy_driver_version.as_deref(),
            self.config.nvproxy_allow_unsupported_driver,
        ) {
            command.arg(arg);
        }
        if let Some(mode) = overlay2_override
            && mode != "root:self"
        {
            command.arg(format!("--overlay2={mode}"));
        }
        command
    }

    fn run_command(
        operation: &'static str,
        mut command: Command,
    ) -> Result<Output, GVisorRuntimeError> {
        let output = command.output()?;
        if output.status.success() {
            Ok(output)
        } else {
            let mut stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            if operation == "checkpoint" && stderr.contains("frontendFDMemmapFile") {
                stderr.push_str(
                    " (hint: gVisor `runsc checkpoint` cannot save active nvproxy GPU mappings; \
                     release CUDA contexts via a Cooperative Drain/Sleep hook before checkpointing L2 GPU sandboxes, \
                     or use L1 `crun` + `cuda-checkpoint` for transparent VRAM eviction; see Issue #266)",
                );
            }
            Err(GVisorRuntimeError::CommandFailed {
                operation,
                status: output.status.code(),
                stderr,
            })
        }
    }

    /// Runs a detached `runsc` command (`run --detach` / `restore --detach`) with
    /// file-backed stdio instead of pipes so the detached container process cannot
    /// inherit an open pipe FD and stall the parent forever.
    fn run_detached_command(
        operation: &'static str,
        mut command: Command,
        log_path: &Path,
    ) -> Result<(), GVisorRuntimeError> {
        let log_out = fs::File::create(log_path)?;
        let log_err = log_out.try_clone()?;
        let status = command
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err))
            .status()?;
        if status.success() {
            Ok(())
        } else {
            let stderr = fs::read_to_string(log_path).unwrap_or_default();
            Err(GVisorRuntimeError::CommandFailed {
                operation,
                status: status.code(),
                stderr: stderr.trim().to_owned(),
            })
        }
    }
}

/// Unmounts and removes gVisor's shared `<state_dir>/null-netns` bind-mount
/// created by `runsc` so ephemeral/temporary state directories can be removed
/// cleanly after shutdown without `Device or resource busy` (`EBUSY`, Issue #301).
pub(crate) fn unmount_gvisor_null_netns(state_dir: &Path) {
    let null_netns = state_dir.join("null-netns");
    if fs::symlink_metadata(&null_netns).is_err() {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        if nix::mount::umount2(&null_netns, nix::mount::MntFlags::empty()).is_err() {
            let _ = nix::mount::umount2(&null_netns, nix::mount::MntFlags::MNT_DETACH);
        }
    }
    let _ = fs::remove_file(&null_netns);
}

/// Returns `true` when `ledger_dir` still holds at least one detached
/// Track A reattach record (`.json`), indicating live containers were
/// preserved across a daemon upgrade and still share `<state_dir>/null-netns`.
fn has_detached_reattach_records(ledger_dir: &Path) -> bool {
    fs::read_dir(ledger_dir).is_ok_and(|mut entries| {
        entries.any(|entry| {
            entry.is_ok_and(|e| {
                e.path()
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            })
        })
    })
}

impl Drop for GVisorRuntime {
    fn drop(&mut self) {
        // Any sandboxes remaining here were NOT detached via `prepare_for_upgrade()`.
        // Destroy them cleanly so live `runsc` containers, shared GPU allocations,
        // network slots, and temporary bundle directories are never leaked.
        let ids: Vec<SandboxId> = self.sandboxes.keys().cloned().collect();
        for id in ids {
            let _ = self.destroy(&id);
        }
        let evicted_ids: Vec<SandboxId> = self.evicted_paused.keys().cloned().collect();
        for id in evicted_ids {
            let _ = self.destroy(&id);
        }
        self.sandboxes.clear();
        self.evicted_paused.clear();
        if !has_detached_reattach_records(self.platform.reattach_ledger().dir()) {
            unmount_gvisor_null_netns(&self.config.state_dir);
        }
    }
}

impl RuntimeControl for GVisorRuntime {
    type Error = GVisorRuntimeError;

    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error> {
        self.launch_with_policy(id, spec, &SandboxPolicy::default())
    }

    #[allow(clippy::too_many_lines)]
    fn launch_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        if self.sandboxes.contains_key(id) || self.evicted_paused.contains_key(id) {
            return Err(GVisorRuntimeError::AlreadyExists(id.clone()));
        }
        fs::create_dir_all(&self.config.state_dir)?;
        let (cpu_millicores, memory_mib, allocated_gpus) =
            self.reserve_with_policy(spec, policy)?;
        let mut prepared = match self.prepare_bundle(id, spec, policy, &allocated_gpus) {
            Ok(bundle) => bundle,
            Err(err) => {
                self.release_resources_with_vram(
                    cpu_millicores,
                    memory_mib,
                    &allocated_gpus,
                    policy.gpu_vram_mib,
                );
                return Err(err);
            }
        };
        let nvproxy_enabled = self.config.nvproxy || !allocated_gpus.is_empty();
        // Modern `runsc` defaults to `--overlay2=root:self`, which diverts guest rootfs
        // writes into an opaque `/.gvisor.filestore.<id>` file instead of the sandbox's
        // already-isolated host `overlayfs`/CoW `rootfs_dir` (causing template `RUN`
        // steps to lose mutations and leak `.gvisor.filestore*`). Explicitly pass
        // `--overlay2=none` on non-EROFS bundles whenever `runsc` supports `--overlay2`.
        let overlay2_cli = if prepared
            .erofs_rootfs
            .as_ref()
            .is_some_and(|e| e.overlay2_self)
        {
            Some("root:self")
        } else if prepared.erofs_rootfs.is_none() && self.erofs_capabilities().overlay2_supported {
            Some("none")
        } else {
            None
        };
        let mut command = self.command_for_with_overlay2(
            prepared.effective_network_mode,
            nvproxy_enabled,
            overlay2_cli,
        );
        if let Some(lisafs_arg) = format_runsc_lisafs_mounts_arg(&prepared.lisafs_mounts) {
            command.arg(format!("--lisafs-mounts={lisafs_arg}"));
        }
        command
            .arg("run")
            .arg("--detach")
            .arg("--bundle")
            .arg(prepared.bundle_dir.as_os_str())
            .arg(id.as_str());
        let log_path = prepared.bundle_dir.join("runtime.log");
        if let Err(error) = Self::run_detached_command("launch", command, &log_path) {
            if let Some(vfs_mgr) = &self.config.vfs_manager {
                vfs_mgr.teardown_sandbox(id.as_str(), None);
            }
            self.release_resources_with_vram(
                cpu_millicores,
                memory_mib,
                &allocated_gpus,
                policy.gpu_vram_mib,
            );
            if let Some(mut handle) = prepared.proxy_handle.take() {
                handle.shutdown();
            }
            if let Some(att) = prepared.network.take() {
                self.platform.release_network(&att);
            }
            if prepared.overlay_mounted {
                unmount_overlay_if_mounted(&prepared.rootfs_dir);
            }
            crate::package_cache::cleanup_sandbox_package_cache_overlays(&prepared.bundle_dir);
            if prepared.owns_bundle {
                let _ = fs::remove_dir_all(&prepared.bundle_dir);
            }
            return Err(error);
        }

        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        let detached_rec = DetachedSandboxRecord {
            sandbox_id: id.as_str().to_owned(),
            engine: "gvisor".to_owned(),
            tenant: policy.labels.get("mabox.tenant").cloned(),
            bundle_dir: prepared.bundle_dir.clone(),
            rootfs_dir: prepared.rootfs_dir.clone(),
            overlay_mounted: prepared.overlay_mounted,
            net_slot: prepared.network.as_ref().map(|a| a.slot),
            host_ip: prepared.network.as_ref().map(|a| a.host_ip),
            container_ip: prepared.network.as_ref().map(|a| a.container_ip),
            netns_name: prepared.network.as_ref().map(|a| a.netns_name.clone()),
            host_veth: prepared.network.as_ref().map(|a| a.host_veth.clone()),
            container_veth: prepared.network.as_ref().map(|a| a.container_veth.clone()),
            nft_table: prepared.network.as_ref().map(|a| a.nft_table.clone()),
            proxy_port: prepared.network.as_ref().and_then(|a| {
                a.proxy_port
                    .or_else(|| a.transparent_egress.map(|tp| tp.tproxy_port))
            }),
            share_host_network: prepared.effective_network_mode == GVisorNetworkMode::Host,
            pinned_cpus: prepared
                .pinned_cpus
                .as_ref()
                .map_or_default(|p| p.logical_cpus().to_vec()),
            cpu_millicores: u32::try_from(cpu_millicores).unwrap_or(u32::MAX),
            memory_mib,
            allocated_gpus: allocated_gpus.clone(),
            service_port: policy
                .labels
                .get("mabox.service_port")
                .and_then(|p| p.parse::<u16>().ok()),
            nvproxy_enabled,
            started_unix_ms,
        };
        let _ = self.platform.record_detached(&detached_rec);

        let gpu_slots = u8::try_from(allocated_gpus.len()).unwrap_or(0);
        let gpu_checkpoint = if gpu_slots > 0 && self.config.cuda_checkpoint_available() {
            GpuCheckpointState::new_running(gpu_slots, false).ok()
        } else {
            None
        };

        self.sandboxes.insert(
            id.clone(),
            GVisorRecord {
                policy: policy.clone(),
                cpu_millicores,
                memory_mib,
                allocated_gpus,
                bundle_dir: prepared.bundle_dir,
                rootfs_dir: prepared.rootfs_dir,
                image_ref: prepared.image_ref,
                owns_bundle: prepared.owns_bundle,
                overlay_mounted: prepared.overlay_mounted,
                erofs_rootfs: prepared.erofs_rootfs,
                vfs_transport_mode: prepared.vfs_transport_mode,
                nvproxy_enabled,
                effective_network_mode: prepared.effective_network_mode,
                network: prepared.network,
                proxy_handle: prepared.proxy_handle,
                pinned_cpus: prepared.pinned_cpus,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
                gpu_checkpoint,
                cuda_target_pid: None,
                active_execs: Arc::new(Mutex::new(HashMap::new())),
            },
        );
        Ok(())
    }

    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        let handle = self.exec_handle(id)?;
        handle.exec(request)
    }

    #[allow(clippy::too_many_lines)]
    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        use mabox_core::fsm::node::InstancePausePlan;
        if self.evicted_paused.contains_key(id) {
            return Ok(());
        }

        let gpu_pause_ctx = {
            let record = self
                .sandboxes
                .get(id)
                .ok_or_else(|| GVisorRuntimeError::NotFound(id.clone()))?;
            if self.record_uses_cuda_checkpoint(record) {
                let plan = record
                    .lifecycle
                    .plan_pause()
                    .map_err(|_| GVisorRuntimeError::NotFound(id.clone()))?;
                if plan == InstancePausePlan::AlreadyPausedNoOp {
                    return Ok(());
                }
                record
                    .gpu_checkpoint
                    .map(|state| (state, record.effective_network_mode, record.nvproxy_enabled))
            } else {
                None
            }
        };

        if let Some((gpu_state, effective_network_mode, nvproxy_enabled)) = gpu_pause_ctx {
            let runner = self.cuda_checkpoint_runner().ok_or_else(|| {
                GVisorRuntimeError::GpuUnavailable {
                    requested_gpus: u32::from(gpu_state.required_gpu_slots),
                    available_gpus: self.available_gpus(),
                    reason: "cuda-checkpoint binary is not configured on this node".to_owned(),
                }
            })?;

            // Phase 1: Fence egress (preserving any pre-existing quarantine) via GpuCheckpointFsm.
            let begin = GpuCheckpointFsm::step(&gpu_state, &GpuCheckpointEvent::BeginPause)
                .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;
            let fenced_state = begin.state;
            if begin.effects.contains(&GpuCheckpointEffect::FenceEgress)
                && let Err(err) = self.apply_record_egress_fence(id)
            {
                if let Ok(rb) =
                    GpuCheckpointFsm::step(&fenced_state, &GpuCheckpointEvent::FenceFailed)
                {
                    self.execute_gpu_pause_rollback(
                        id,
                        &runner,
                        None,
                        false,
                        rb.state,
                        &rb.effects,
                    );
                }
                return Err(err);
            }

            // Phase 2a: Resolve container host PID and lock CUDA context (`cuda-checkpoint --action lock`).
            let pid = match self.resolve_cuda_target_pid(id) {
                Ok(pid) => pid,
                Err(err) => {
                    if let Ok(rb) =
                        GpuCheckpointFsm::step(&fenced_state, &GpuCheckpointEvent::CudaLockFailed)
                    {
                        self.execute_gpu_pause_rollback(
                            id,
                            &runner,
                            None,
                            false,
                            rb.state,
                            &rb.effects,
                        );
                    }
                    return Err(err);
                }
            };
            if let Err(cuda_err) = runner.lock(pid) {
                if let Ok(rb) =
                    GpuCheckpointFsm::step(&fenced_state, &GpuCheckpointEvent::CudaLockFailed)
                {
                    self.execute_gpu_pause_rollback(
                        id,
                        &runner,
                        Some(pid),
                        false,
                        rb.state,
                        &rb.effects,
                    );
                }
                return Err(annotate_gvisor_cuda_checkpoint_error(cuda_err));
            }
            let locked =
                GpuCheckpointFsm::step(&fenced_state, &GpuCheckpointEvent::CudaLockSucceeded)
                    .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;

            // Phase 2b: Migrate GPU VRAM into host RAM (`cuda-checkpoint --action checkpoint`).
            if let Err(cuda_err) = runner.checkpoint(pid) {
                if let Ok(rb) =
                    GpuCheckpointFsm::step(&locked.state, &GpuCheckpointEvent::CudaCheckpointFailed)
                {
                    self.execute_gpu_pause_rollback(
                        id,
                        &runner,
                        Some(pid),
                        false,
                        rb.state,
                        &rb.effects,
                    );
                }
                return Err(annotate_gvisor_cuda_checkpoint_error(cuda_err));
            }
            let checkpointed =
                GpuCheckpointFsm::step(&locked.state, &GpuCheckpointEvent::CudaCheckpointSucceeded)
                    .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;

            // Phase 2c: Freeze gVisor container (`runsc pause`) so subsequent `snapshot` captures
            // a quiescent CPU + migrated-VRAM image. Roll back CUDA + fence on failure.
            let mut command = self.command_for(effective_network_mode, nvproxy_enabled);
            command.arg("pause").arg(id.as_str());
            if let Err(err) = Self::run_command("pause", command) {
                if let Ok(rb) = GpuCheckpointFsm::step(
                    &checkpointed.state,
                    &GpuCheckpointEvent::ContainerCheckpointFailed,
                ) {
                    self.execute_gpu_pause_rollback(
                        id,
                        &runner,
                        Some(pid),
                        false,
                        rb.state,
                        &rb.effects,
                    );
                }
                return Err(err);
            }

            if let Some(record) = self.sandboxes.get_mut(id) {
                let _ = record.lifecycle.commit_paused();
                record.gpu_checkpoint = Some(checkpointed.state);
                record.cuda_target_pid = Some(pid);
            }
            return Ok(());
        }

        let (effective_network_mode, nvproxy_enabled, plan, net_to_fence) = {
            let record = self
                .sandboxes
                .get(id)
                .ok_or_else(|| GVisorRuntimeError::NotFound(id.clone()))?;
            let plan = record
                .lifecycle
                .plan_pause()
                .map_err(|_| GVisorRuntimeError::NotFound(id.clone()))?;
            if plan == InstancePausePlan::AlreadyPausedNoOp {
                return Ok(());
            }
            if plan.should_fence_before_pause()
                && let Some(handle) = record.proxy_handle.as_ref()
            {
                handle.fence();
            }
            let net = if plan.should_fence_before_pause() {
                record
                    .network
                    .clone()
                    .map(|att| (att, record.bundle_dir.clone()))
            } else {
                None
            };
            (
                record.effective_network_mode,
                record.nvproxy_enabled,
                plan,
                net,
            )
        };
        // Fail-closed egress fencing before freezing the sandbox (PR #68),
        // preserving explicit quarantine on pause failure.
        if let Some((att, bundle_dir)) = &net_to_fence {
            self.platform
                .fence_network(att, bundle_dir)
                .map_err(GVisorRuntimeError::InvalidBundle)?;
        }
        let mut command = self.command_for(effective_network_mode, nvproxy_enabled);
        command.arg("pause").arg(id.as_str());
        if let Err(err) = Self::run_command("pause", command) {
            if plan.rollback_unfence_on_failure() {
                if let Some((att, bundle_dir)) = &net_to_fence {
                    let _ = self.platform.unfence_network(att, bundle_dir);
                }
                if let Some(record) = self.sandboxes.get(id)
                    && let Some(handle) = record.proxy_handle.as_ref()
                {
                    handle.unfence();
                }
            }
            return Err(err);
        }
        if let Some(record) = self.sandboxes.get_mut(id) {
            let _ = record.lifecycle.commit_paused();
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn snapshot(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        let (
            nvproxy_enabled,
            effective_network_mode,
            bundle_dir,
            rootfs_dir,
            overlay_mounted,
            image_ref,
            erofs_rootfs,
            cpu_millicores,
            memory_mib,
            allocated_gpus,
            container_was_paused,
            uses_cuda_checkpoint,
            initial_gpu_state,
            cached_pid,
        ) = {
            let record = self
                .sandboxes
                .get(id)
                .ok_or_else(|| GVisorRuntimeError::NotFound(id.clone()))?;
            let container_was_paused = matches!(
                record.lifecycle,
                mabox_core::fsm::node::RuntimeInstancePhase::PausedFenced
            );
            (
                record.nvproxy_enabled,
                record.effective_network_mode,
                record.bundle_dir.clone(),
                record.rootfs_dir.clone(),
                record.overlay_mounted,
                record.image_ref.clone(),
                record.erofs_rootfs.clone(),
                record.cpu_millicores,
                record.memory_mib,
                record.allocated_gpus.clone(),
                container_was_paused,
                self.record_uses_cuda_checkpoint(record),
                record.gpu_checkpoint,
                record.cuda_target_pid,
            )
        };
        let gpu_count = u32::try_from(allocated_gpus.len()).unwrap_or(0);

        // When `snapshot` is called directly on a Running GPU sandbox with
        // `cuda-checkpoint` enabled (without a prior `pause`), drive Phase 1+2a+2b
        // via `GpuCheckpointFsm` first so VRAM is safely migrated to host RAM.
        let (cuda_runner, cuda_pid, cuda_checkpointed_state) = if uses_cuda_checkpoint {
            let runner = self.cuda_checkpoint_runner().ok_or_else(|| {
                GVisorRuntimeError::GpuUnavailable {
                    requested_gpus: gpu_count.max(1),
                    available_gpus: self.available_gpus(),
                    reason: "cuda-checkpoint binary is not configured on this node".to_owned(),
                }
            })?;
            let gpu_state = initial_gpu_state.ok_or_else(|| {
                GVisorRuntimeError::InvalidBundle(format!(
                    "missing GpuCheckpointState for GPU sandbox {id}"
                ))
            })?;
            match gpu_state.phase {
                GpuCheckpointPhase::CudaCheckpointed => {
                    let pid = match cached_pid {
                        Some(pid) if pid > 0 => pid,
                        _ => match self.resolve_cuda_target_pid(id) {
                            Ok(pid) => pid,
                            Err(err) => {
                                if let Ok(rb) = GpuCheckpointFsm::step(
                                    &gpu_state,
                                    &GpuCheckpointEvent::ContainerCheckpointFailed,
                                ) {
                                    self.execute_gpu_pause_rollback(
                                        id,
                                        &runner,
                                        None,
                                        container_was_paused,
                                        rb.state,
                                        &rb.effects,
                                    );
                                }
                                return Err(err);
                            }
                        },
                    };
                    (Some(runner), Some(pid), Some(gpu_state))
                }
                GpuCheckpointPhase::Running => {
                    let begin = GpuCheckpointFsm::step(&gpu_state, &GpuCheckpointEvent::BeginPause)
                        .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;
                    if begin.effects.contains(&GpuCheckpointEffect::FenceEgress)
                        && let Err(err) = self.apply_record_egress_fence(id)
                    {
                        if let Ok(rb) =
                            GpuCheckpointFsm::step(&begin.state, &GpuCheckpointEvent::FenceFailed)
                        {
                            self.execute_gpu_pause_rollback(
                                id,
                                &runner,
                                None,
                                false,
                                rb.state,
                                &rb.effects,
                            );
                        }
                        return Err(err);
                    }
                    let pid = match self.resolve_cuda_target_pid(id) {
                        Ok(pid) => pid,
                        Err(err) => {
                            if let Ok(rb) = GpuCheckpointFsm::step(
                                &begin.state,
                                &GpuCheckpointEvent::CudaLockFailed,
                            ) {
                                self.execute_gpu_pause_rollback(
                                    id,
                                    &runner,
                                    None,
                                    false,
                                    rb.state,
                                    &rb.effects,
                                );
                            }
                            return Err(err);
                        }
                    };
                    if let Err(cuda_err) = runner.lock(pid) {
                        if let Ok(rb) = GpuCheckpointFsm::step(
                            &begin.state,
                            &GpuCheckpointEvent::CudaLockFailed,
                        ) {
                            self.execute_gpu_pause_rollback(
                                id,
                                &runner,
                                Some(pid),
                                false,
                                rb.state,
                                &rb.effects,
                            );
                        }
                        return Err(annotate_gvisor_cuda_checkpoint_error(cuda_err));
                    }
                    let locked = GpuCheckpointFsm::step(
                        &begin.state,
                        &GpuCheckpointEvent::CudaLockSucceeded,
                    )
                    .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;
                    if let Err(cuda_err) = runner.checkpoint(pid) {
                        if let Ok(rb) = GpuCheckpointFsm::step(
                            &locked.state,
                            &GpuCheckpointEvent::CudaCheckpointFailed,
                        ) {
                            self.execute_gpu_pause_rollback(
                                id,
                                &runner,
                                Some(pid),
                                false,
                                rb.state,
                                &rb.effects,
                            );
                        }
                        return Err(annotate_gvisor_cuda_checkpoint_error(cuda_err));
                    }
                    let checkpointed = GpuCheckpointFsm::step(
                        &locked.state,
                        &GpuCheckpointEvent::CudaCheckpointSucceeded,
                    )
                    .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;
                    if let Some(record) = self.sandboxes.get_mut(id) {
                        record.gpu_checkpoint = Some(checkpointed.state);
                        record.cuda_target_pid = Some(pid);
                    }
                    (Some(runner), Some(pid), Some(checkpointed.state))
                }
                other => {
                    return Err(GVisorRuntimeError::InvalidBundle(format!(
                        "unexpected GPU checkpoint phase {other:?} during snapshot of {id}"
                    )));
                }
            }
        } else {
            (None, None, None)
        };

        let source_sandbox = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or(id.as_str())
            .to_owned();
        let cp_dir = self.checkpoint_dir(&source_sandbox, &checkpoint.id);
        let image_dir = cp_dir.join("runsc-image");

        let checkpoint_io_res: Result<(u64, bool, Option<GpuCheckpointState>), GVisorRuntimeError> =
            (|| {
                let upper_dir = bundle_dir.join("upper");
                let (archive_source, is_overlay_delta, lower_image_ref) =
                    select_gvisor_snapshot_archive_source(
                        overlay_mounted,
                        upper_dir,
                        rootfs_dir.clone(),
                        &image_ref,
                    );
                // Pre-flight host disk space (`statvfs`) using actual allocated
                // physical bytes before invoking `runsc checkpoint`, preventing
                // host rootfs exhaustion (`ENOSPC`) on large ML sandboxes (#279).
                if archive_source.is_dir() {
                    let (non_filestore_bytes, filestore_bytes) =
                        estimate_gvisor_dir_allocated_bytes(&archive_source);
                    let archive_multiplier = if container_was_paused { 1_u64 } else { 2_u64 };
                    let estimated_bytes = filestore_bytes
                        .saturating_add(non_filestore_bytes.saturating_mul(archive_multiplier));
                    self.storage
                        .preflight_host_disk_space(estimated_bytes, &[])?;
                }

                fs::create_dir_all(&image_dir)?;
                let mut command = self.command_for(effective_network_mode, nvproxy_enabled);
                command
                    .arg("checkpoint")
                    .arg("--leave-running")
                    .arg("--image-path")
                    .arg(image_dir.as_os_str())
                    .arg(id.as_str());
                Self::run_command("snapshot", command)?;

                let container_cp_state = if let Some(gpu_state) = cuda_checkpointed_state {
                    let step = GpuCheckpointFsm::step(
                        &gpu_state,
                        &GpuCheckpointEvent::ContainerCheckpointSucceeded,
                    )
                    .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;
                    Some(step.state)
                } else {
                    None
                };

                let mut has_rootfs_archive = false;
                let mut archive_bytes = 0_u64;
                let mut rootfs_archive_digest = None;
                let mut rootfs_blob: Option<BlobRef> = None;
                if archive_source.is_dir() {
                    // Since `has_runsc_image == true`, `runsc checkpoint` already
                    // persisted `.gvisor.filestore.*` inside `runsc-image/pages.img`.
                    // Skip `.gvisor.filestore.*` to eliminate 3x-4x disk amplification
                    // (#279), and pack directly when the container is already paused
                    // to avoid copying an unnecessary `.live-stage` duplicate on ext4.
                    let tar_path = cp_dir.join("rootfs.tar");
                    let live_stage = gvisor_snapshot_stage_dir(&cp_dir, container_was_paused);
                    let pack_root = if let Some(stage) = &live_stage {
                        let _ = fs::remove_dir_all(stage);
                        crate::engine_kit::oci_rootfs::copy_dir_cow_live_filtered(
                            &archive_source,
                            stage,
                            &is_gvisor_filestore_entry,
                        )?;
                        stage.as_path()
                    } else {
                        archive_source.as_path()
                    };
                    let tar_res = (|| -> Result<(), GVisorRuntimeError> {
                        if is_overlay_delta {
                            crate::engine_kit::async_cas::pack_directory_to_tar_filtered(
                                pack_root,
                                &tar_path,
                                &is_gvisor_filestore_entry,
                            )
                            .map_err(GVisorRuntimeError::InvalidBundle)?;
                        } else {
                            let file = fs::File::create(&tar_path)?;
                            let writer = io::BufWriter::with_capacity(256 * 1024, file);
                            let mut builder = tar::Builder::new(writer);
                            let _ = append_dir_to_tar_filtered(
                                &mut builder,
                                pack_root,
                                Path::new(""),
                                &is_gvisor_filestore_entry,
                            )?;
                            let mut writer = builder.into_inner()?;
                            io::Write::flush(&mut writer)?;
                        }
                        Ok(())
                    })();
                    if let Some(stage) = &live_stage {
                        let _ = fs::remove_dir_all(stage);
                    }
                    tar_res?;
                    archive_bytes = fs::metadata(&tar_path).map_or(0, |m| m.len());
                    has_rootfs_archive = true;
                    if !checkpoint.local_only {
                        let label = format!("gv-cp-rootfs-{source_sandbox}-{}", checkpoint.id);
                        if let Ok(digest) = self
                            .platform
                            .async_cas()
                            .commit_file_async(&label, &tar_path)
                        {
                            rootfs_archive_digest = Some(digest.as_str().to_owned());
                            rootfs_blob = Some(BlobRef {
                                digest,
                                bytes: archive_bytes,
                            });
                        }
                    } else if let Ok(blob) = self.storage.put_file_local_only(&tar_path) {
                        rootfs_blob = Some(blob);
                    }
                }
                let mut image_blob: Option<BlobRef> = None;
                let runsc_image_digest = if checkpoint.local_only {
                    None
                } else {
                    let label = format!("gv-cp-img-{source_sandbox}-{}", checkpoint.id);
                    self.platform
                        .publish_dir_async(&label, &image_dir)
                        .ok()
                        .map(|d| {
                            if let Ok((blob_ref, _)) = self.storage.ensure_blob_local(&d) {
                                image_blob = Some(blob_ref);
                            }
                            d.as_str().to_owned()
                        })
                };
                let upload_pending =
                    !checkpoint.local_only && self.platform.async_cas().pending_count() > 0;

                let vcpu_u8 =
                    u8::try_from(cpu_millicores.div_ceil(1_000).clamp(1, 255)).unwrap_or(1);
                let mem_u32 =
                    u32::try_from(memory_mib.clamp(1, u64::from(u32::MAX))).unwrap_or(256);
                let gpu_u8 = u8::try_from(gpu_count).unwrap_or(0);
                let runtime_compat = self.checkpoint_runtime_compat(
                    if uses_cuda_checkpoint { gpu_u8 } else { 0 },
                    Some(vcpu_u8),
                    Some(mem_u32),
                );
                let checkpoint_kind = if uses_cuda_checkpoint {
                    GVisorCheckpointKind::CudaVram
                } else {
                    GVisorCheckpointKind::Standard
                };

                let meta = GVisorCheckpointMeta {
                    source_sandbox: source_sandbox.clone(),
                    checkpoint_id: checkpoint.id.clone(),
                    cpu_millicores,
                    memory_mib,
                    gpu_count,
                    has_runsc_image: true,
                    has_rootfs_archive,
                    runsc_image_digest,
                    rootfs_archive_digest,
                    is_overlay_delta,
                    lower_image_ref,
                    snapshot_kind: mabox_core::CheckpointKind::FullMemoryAndDisk,
                    metadata: BTreeMap::new(),
                    erofs_digest: erofs_rootfs.as_ref().and_then(|e| e.digest.clone()),
                    erofs_rootfs_image: erofs_rootfs
                        .as_ref()
                        .map(|e| e.image_path.display().to_string()),
                    checkpoint_kind,
                    runtime_compat: Some(runtime_compat.clone()),
                    source_gpu_devices: allocated_gpus.clone(),
                };
                let meta_bytes = serde_json::to_vec_pretty(&meta).map_err(|err| {
                    GVisorRuntimeError::InvalidBundle(format!(
                        "failed to encode checkpoint meta: {err}"
                    ))
                })?;
                fs::write(cp_dir.join("metadata.json"), &meta_bytes)?;

                // Commit durable `CheckpointManifest` into `LayerStore` with full
                // `RuntimeCompatFingerprint` (including GPU arch/driver/VRAM when present)
                // so cross-node restores and ADR-012 fencing work directly from CAS/OSS.
                let empty_blob = self.storage.put_bytes(b"")?;
                let writable_blob = rootfs_blob.unwrap_or_else(|| empty_blob.clone());
                let meta_blob = self.storage.put_bytes(&meta_bytes)?;
                let memory_blob = image_blob.unwrap_or(empty_blob);
                self.storage.commit_prepacked_checkpoint_manifest(
                    &source_sandbox,
                    &checkpoint.id,
                    writable_blob.clone(),
                    writable_blob,
                    meta_blob,
                    memory_blob,
                    Some(runtime_compat),
                    !checkpoint.local_only,
                )?;

                Ok((archive_bytes, upload_pending, container_cp_state))
            })();

        let (archive_bytes, upload_pending, container_cp_state) = match checkpoint_io_res {
            Ok(out) => out,
            Err(err) => {
                if let (Some(runner), Some(gpu_state)) =
                    (cuda_runner.as_ref(), cuda_checkpointed_state)
                    && let Ok(rb) = GpuCheckpointFsm::step(
                        &gpu_state,
                        &GpuCheckpointEvent::ContainerCheckpointFailed,
                    )
                {
                    self.execute_gpu_pause_rollback(
                        id,
                        runner,
                        cuda_pid,
                        container_was_paused,
                        rb.state,
                        &rb.effects,
                    );
                }
                return Err(err);
            }
        };

        // True GPU Scale-to-Zero: evict container and IMMEDIATELY release all physical
        // GPU slots back to `GVisorRuntime`'s GPU allocator so other sandboxes/tenants
        // can acquire that exact physical GPU while this sandbox is `Paused`.
        if let Some(container_cp_state) = container_cp_state {
            self.evict_checkpointed_gpu_sandbox(id, checkpoint, container_cp_state)?;
        }

        self.last_checkpoint_upload_pending
            .insert(id.clone(), upload_pending);
        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                paused_storage_bytes: Some(archive_bytes),
                proxy_egress_bytes: None,
            },
        );
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn live_disk_snapshot(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        metadata: &BTreeMap<String, String>,
    ) -> Result<(), Self::Error> {
        let (
            bundle_dir,
            rootfs_dir,
            overlay_mounted,
            image_ref,
            cpu_millicores,
            memory_mib,
            gpu_count,
            erofs_rootfs,
        ) = {
            let record = self
                .sandboxes
                .get(id)
                .ok_or_else(|| GVisorRuntimeError::NotFound(id.clone()))?;
            if !matches!(
                record.lifecycle,
                mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen
                    | mabox_core::fsm::node::RuntimeInstancePhase::RunningQuarantined
            ) {
                return Err(GVisorRuntimeError::InvalidBundle(format!(
                    "gVisor sandbox {} must be Running for live_disk_snapshot (phase={:?})",
                    id.as_str(),
                    record.lifecycle
                )));
            }
            (
                record.bundle_dir.clone(),
                record.rootfs_dir.clone(),
                record.overlay_mounted,
                record.image_ref.clone(),
                record.cpu_millicores,
                record.memory_mib,
                u32::try_from(record.allocated_gpus.len()).unwrap_or(0),
                record.erofs_rootfs.clone(),
            )
        };
        // Non-negotiable invariant: NEVER call `runsc pause` / `runsc checkpoint`
        // and NEVER fence egress during live_disk_snapshot.
        let source_sandbox = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or(id.as_str())
            .to_owned();
        let cp_dir = self.checkpoint_dir(&source_sandbox, &checkpoint.id);
        fs::create_dir_all(&cp_dir)?;

        let mut has_rootfs_archive = false;
        let mut archive_bytes = 0_u64;
        let mut rootfs_archive_digest = None;
        let upper_dir = bundle_dir.join("upper");
        let (archive_source, is_overlay_delta, lower_image_ref) =
            if overlay_mounted && upper_dir.is_dir() && !image_ref.trim().is_empty() {
                (upper_dir, true, Some(image_ref.clone()))
            } else {
                (rootfs_dir, false, None)
            };
        let mut disk_metadata = metadata.clone();
        if is_overlay_delta {
            disk_metadata.insert("mabox.overlay_delta".to_owned(), "true".to_owned());
            if let Some(ref lower) = lower_image_ref {
                disk_metadata.insert("mabox.lower_image_ref".to_owned(), lower.clone());
            }
        }
        if archive_source.is_dir() {
            let live_stage = cp_dir.join(".live-stage");
            let _ = fs::remove_dir_all(&live_stage);
            crate::engine_kit::oci_rootfs::copy_dir_cow_live(&archive_source, &live_stage)?;
            let tar_path = cp_dir.join("rootfs.tar");
            let tar_res = (|| -> Result<(), GVisorRuntimeError> {
                if is_overlay_delta {
                    crate::engine_kit::async_cas::pack_directory_to_tar(&live_stage, &tar_path)
                        .map_err(GVisorRuntimeError::InvalidBundle)?;
                } else {
                    let file = fs::File::create(&tar_path)?;
                    let writer = io::BufWriter::with_capacity(256 * 1024, file);
                    let mut builder = tar::Builder::new(writer);
                    let _ = append_dir_to_tar(&mut builder, &live_stage, Path::new(""))?;
                    let mut writer = builder.into_inner()?;
                    io::Write::flush(&mut writer)?;
                }
                Ok(())
            })();
            let _ = fs::remove_dir_all(&live_stage);
            tar_res?;
            archive_bytes = fs::metadata(&tar_path).map_or(0, |m| m.len());
            has_rootfs_archive = true;
            let label = format!("gv-live-rootfs-{source_sandbox}-{}", checkpoint.id);
            let digest_opt = if checkpoint.local_only {
                self.storage
                    .put_file_local_only(&tar_path)
                    .ok()
                    .map(|b| b.digest)
            } else {
                self.platform
                    .async_cas()
                    .commit_file_async(&label, &tar_path)
                    .ok()
            };
            if let Some(digest) = digest_opt {
                let blob_ref = mabox_storage::BlobRef {
                    digest: digest.clone(),
                    bytes: archive_bytes,
                };
                let _ = self.storage.commit_disk_only_checkpoint_from_blob(
                    &source_sandbox,
                    &checkpoint.id,
                    &blob_ref,
                    disk_metadata,
                    checkpoint.local_only,
                );
                rootfs_archive_digest = Some(digest.as_str().to_owned());
            }
        }
        let upload_pending =
            !checkpoint.local_only && self.platform.async_cas().pending_count() > 0;
        let meta = GVisorCheckpointMeta {
            source_sandbox,
            checkpoint_id: checkpoint.id.clone(),
            cpu_millicores,
            memory_mib,
            gpu_count,
            has_runsc_image: false,
            has_rootfs_archive,
            runsc_image_digest: None,
            rootfs_archive_digest,
            is_overlay_delta,
            lower_image_ref,
            snapshot_kind: mabox_core::CheckpointKind::DiskOnly,
            metadata: metadata.clone(),
            erofs_digest: erofs_rootfs.as_ref().and_then(|e| e.digest.clone()),
            erofs_rootfs_image: erofs_rootfs
                .as_ref()
                .map(|e| e.image_path.display().to_string()),
            checkpoint_kind: GVisorCheckpointKind::Standard,
            runtime_compat: None,
            source_gpu_devices: Vec::new(),
        };
        let meta_bytes = serde_json::to_vec_pretty(&meta).map_err(|err| {
            GVisorRuntimeError::InvalidBundle(format!("failed to encode checkpoint meta: {err}"))
        })?;
        fs::write(cp_dir.join("metadata.json"), meta_bytes)?;
        self.last_checkpoint_upload_pending
            .insert(id.clone(), upload_pending);
        self.last_telemetry.insert(
            id.clone(),
            SandboxTelemetrySnapshot {
                paused_storage_bytes: Some(archive_bytes),
                proxy_egress_bytes: None,
            },
        );
        Ok(())
    }

    fn restore(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        self.restore_with_spec_and_policy_inner(id, None, checkpoint, &SandboxPolicy::default())
    }

    fn restore_with_policy(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.restore_with_spec_and_policy_inner(id, None, checkpoint, policy)
    }

    fn restore_from_with_spec_and_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        let mut scoped = checkpoint.clone();
        scoped.source_sandbox = Some(source_sandbox.to_owned());
        self.restore_with_spec_and_policy_inner(id, Some(spec), &scoped, policy)
    }

    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        use mabox_core::fsm::node::InstanceResumePlan;
        if let Some(evicted) = self.evicted_paused.get(id).cloned() {
            return self.restore_with_policy(id, &evicted.checkpoint, &evicted.policy);
        }

        let (effective_network_mode, nvproxy_enabled, net_to_unfence, cuda_resume_ctx) = {
            let record = self
                .sandboxes
                .get(id)
                .ok_or_else(|| GVisorRuntimeError::NotFound(id.clone()))?;
            let plan = record
                .lifecycle
                .plan_resume()
                .map_err(|_| GVisorRuntimeError::NotFound(id.clone()))?;
            if plan == InstanceResumePlan::AlreadyRunningNoOp {
                return Ok(());
            }
            let cuda_ctx = record
                .gpu_checkpoint
                .filter(|s| s.phase == GpuCheckpointPhase::CudaCheckpointed)
                .map(|s| (s, record.cuda_target_pid));
            (
                record.effective_network_mode,
                record.nvproxy_enabled,
                record
                    .network
                    .clone()
                    .map(|att| (att, record.bundle_dir.clone())),
                cuda_ctx,
            )
        };
        let mut command = self.command_for(effective_network_mode, nvproxy_enabled);
        command.arg("resume").arg(id.as_str());
        Self::run_command("resume", command)?;

        let mut should_unfence = true;
        if let Some((gpu_state, cached_pid)) = cuda_resume_ctx {
            let runner = self.cuda_checkpoint_runner().ok_or_else(|| {
                GVisorRuntimeError::GpuUnavailable {
                    requested_gpus: u32::from(gpu_state.required_gpu_slots),
                    available_gpus: self.available_gpus(),
                    reason: "cuda-checkpoint binary is not configured on this node".to_owned(),
                }
            })?;
            let pid = match cached_pid {
                Some(pid) if pid > 0 => pid,
                _ => self.resolve_cuda_target_pid(id)?,
            };
            runner.restore(pid, None)?;
            runner.unlock(pid)?;
            let resumed =
                GpuCheckpointFsm::step(&gpu_state, &GpuCheckpointEvent::ContainerCheckpointFailed)
                    .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;
            should_unfence = resumed
                .effects
                .contains(&GpuCheckpointEffect::UnfenceEgress);
            if let Some(record) = self.sandboxes.get_mut(id) {
                record.gpu_checkpoint = Some(resumed.state);
                record.cuda_target_pid = None;
            }
        }

        // Unfence host network FIRST so proxy & lifecycle stay fail-closed on failure (Bug #21),
        // while preserving any pre-existing quarantine on GPU resume.
        let unfence_res = if should_unfence {
            if let Some((att, bundle_dir)) = net_to_unfence {
                self.platform
                    .unfence_network(&att, &bundle_dir)
                    .map_err(GVisorRuntimeError::InvalidBundle)
            } else {
                Ok(())
            }
        } else {
            Ok(())
        };
        if let Some(record) = self.sandboxes.get_mut(id) {
            if should_unfence
                && unfence_res.is_ok()
                && let Some(handle) = record.proxy_handle.as_ref()
            {
                handle.unfence();
            }
            let _ = record
                .lifecycle
                .commit_resumed(should_unfence && unfence_res.is_ok());
        }
        unfence_res
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        if !self.sandboxes.contains_key(id) {
            if let Some(evicted) = self.evicted_paused.remove(id) {
                let _ =
                    GpuCheckpointFsm::step(&evicted.gpu_checkpoint, &GpuCheckpointEvent::Destroy);
                return Ok(());
            }
            return Err(GVisorRuntimeError::NotFound(id.clone()));
        }
        let (nvproxy_enabled, effective_network_mode) = {
            let record = self
                .sandboxes
                .get(id)
                .ok_or_else(|| GVisorRuntimeError::NotFound(id.clone()))?;
            (record.nvproxy_enabled, record.effective_network_mode)
        };
        // Fail-closed egress fencing before killing the sandbox (PR #68).
        let _ = self.fence_egress(id);
        let mut kill = self.command_for(effective_network_mode, nvproxy_enabled);
        kill.arg("kill").arg(id.as_str()).arg("KILL");
        let _ = kill.output();
        let mut delete = self.command_for(effective_network_mode, nvproxy_enabled);
        delete.arg("delete").arg("--force").arg(id.as_str());
        let delete_res = Self::run_command("delete", delete);
        if let Some(vfs_mgr) = &self.config.vfs_manager {
            vfs_mgr.teardown_sandbox(id.as_str(), None);
        }
        self.shared_posix_volumes.release_sandbox(id.as_str());
        self.evicted_paused.remove(id);
        if let Some(mut record) = self.sandboxes.remove(id) {
            record.lifecycle.mark_destroyed();
            if let Some(state) = record.gpu_checkpoint {
                let _ = GpuCheckpointFsm::step(&state, &GpuCheckpointEvent::Destroy);
            }
            if let Some(mut handle) = record.proxy_handle.take() {
                handle.shutdown();
            }
            if let Some(att) = record.network.take() {
                self.platform.release_network(&att);
            }
            self.platform.remove_detached(id.as_str());
            drop(record.pinned_cpus.take());
            self.release_resources_with_vram(
                record.cpu_millicores,
                record.memory_mib,
                &record.allocated_gpus,
                record.policy.gpu_vram_mib,
            );
            if record.overlay_mounted {
                unmount_overlay_if_mounted(&record.rootfs_dir);
            }
            crate::package_cache::cleanup_sandbox_package_cache_overlays(&record.bundle_dir);
            if record.owns_bundle {
                let _ = fs::remove_dir_all(&record.bundle_dir);
            }
        }
        delete_res.map(|_| ())
    }

    fn fence_egress(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        use mabox_core::fsm::node::InstanceFencePlan;
        let (should_commit, net_to_fence) = if let Some(record) = self.sandboxes.get(id) {
            match record.lifecycle.plan_fence() {
                Ok(InstanceFencePlan::ApplyFence) => {
                    if let Some(handle) = record.proxy_handle.as_ref() {
                        handle.fence();
                    }
                    (
                        true,
                        record
                            .network
                            .clone()
                            .map(|att| (att, record.bundle_dir.clone())),
                    )
                }
                Ok(InstanceFencePlan::AlreadyFencedNoOp) | Err(_) => (false, None),
            }
        } else {
            (false, None)
        };
        if let Some((att, bundle_dir)) = net_to_fence {
            self.platform
                .fence_network(&att, &bundle_dir)
                .map_err(GVisorRuntimeError::InvalidBundle)?;
        }
        if should_commit && let Some(record) = self.sandboxes.get_mut(id) {
            let _ = record.lifecycle.commit_quarantine_fence();
            if let Some(state) = record.gpu_checkpoint
                && state.phase == GpuCheckpointPhase::Running
                && let Ok(outcome) =
                    GpuCheckpointFsm::step(&state, &GpuCheckpointEvent::QuarantineEgress)
            {
                record.gpu_checkpoint = Some(outcome.state);
            }
        }
        Ok(())
    }

    fn is_egress_fenced(&self, id: &SandboxId) -> bool {
        if let Some(evicted) = self.evicted_paused.get(id) {
            return evicted.gpu_checkpoint.is_egress_fenced();
        }
        self.sandboxes.get(id).is_some_and(|record| {
            record.lifecycle.is_egress_fenced()
                || record
                    .proxy_handle
                    .as_ref()
                    .is_some_and(ProxyServerHandle::is_fenced)
        })
    }
}

impl GVisorRuntime {
    #[allow(clippy::too_many_lines)]
    fn restore_with_spec_and_policy_inner(
        &mut self,
        id: &SandboxId,
        spec_override: Option<&SandboxSpec>,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), GVisorRuntimeError> {
        if self.sandboxes.contains_key(id) {
            return Err(GVisorRuntimeError::AlreadyExists(id.clone()));
        }
        let source_sandbox = checkpoint.source_sandbox.as_deref().unwrap_or(id.as_str());
        let cp_dir = self.checkpoint_dir(source_sandbox, &checkpoint.id);
        let (meta, _manifest) = self.load_checkpoint_meta_and_manifest(
            source_sandbox,
            &checkpoint.id,
            &cp_dir,
            spec_override,
            u32::from(policy.gpu_count),
        )?;

        let is_cuda_vram = meta.checkpoint_kind == GVisorCheckpointKind::CudaVram
            || meta
                .runtime_compat
                .as_ref()
                .is_some_and(RuntimeCompatFingerprint::has_gpu_checkpoint_state);

        // Fail-closed ADR-012 GPU compatibility fencing BEFORE reserving ANY CPU/RAM/GPU slots!
        let (cuda_runner, mut gpu_restore_state) = if is_cuda_vram {
            let compat_spec = meta
                .runtime_compat
                .as_ref()
                .and_then(RuntimeCompatFingerprint::gpu_compat_spec)
                .ok_or_else(|| {
                    GVisorRuntimeError::GpuCompatMismatch(
                        "GPU VRAM checkpoint is missing required RuntimeCompatFingerprint GPU metadata"
                            .to_owned(),
                    )
                })?;
            let node_candidate = self.host_gpu_compat_candidate();
            let paused_state =
                GpuCheckpointState::new_paused_released(compat_spec.gpu_count.max(1))
                    .map_err(|err| GVisorRuntimeError::GpuCompatMismatch(err.to_string()))?;
            if let Err(mismatch) = evaluate_gpu_checkpoint_compat(&compat_spec, &node_candidate) {
                let _ = GpuCheckpointFsm::step(
                    &paused_state,
                    &GpuCheckpointEvent::BeginRestore {
                        compat_ok: false,
                        gpu_slots_available: node_candidate.available_gpus
                            >= u32::from(compat_spec.gpu_count.max(1)),
                    },
                );
                return Err(GVisorRuntimeError::GpuCompatMismatch(mismatch.to_string()));
            }
            let runner = self.cuda_checkpoint_runner().ok_or_else(|| {
                GVisorRuntimeError::GpuCompatMismatch(
                    "target node lacks host cuda-checkpoint binary for GPU VRAM restore".to_owned(),
                )
            })?;
            let begin = GpuCheckpointFsm::step(
                &paused_state,
                &GpuCheckpointEvent::BeginRestore {
                    compat_ok: true,
                    gpu_slots_available: true,
                },
            )
            .map_err(|err| GVisorRuntimeError::GpuCompatMismatch(err.to_string()))?;
            (Some(runner), Some(begin.state))
        } else {
            (None, None)
        };

        let synthetic_spec = if !meta.has_runsc_image
            && let Some(override_spec) = spec_override
        {
            override_spec.clone()
        } else {
            let vcpu_count =
                u8::try_from(meta.cpu_millicores.div_ceil(1_000).clamp(1, 255)).unwrap_or(1);
            let memory_mib =
                u32::try_from(meta.memory_mib.clamp(1, u64::from(u32::MAX))).unwrap_or(256);
            SandboxSpec {
                image_ref: "checkpoint".to_owned(),
                vcpu_count,
                memory_mib,
                hard_ttl: None,
                lease_ttl: None,
                renewal_window: Duration::from_secs(30),
            }
        };
        let mut effective_policy = policy.clone();
        if effective_policy.cpu_millicores.is_none()
            && (meta.has_runsc_image || spec_override.is_none())
        {
            effective_policy.cpu_millicores = u32::try_from(meta.cpu_millicores).ok();
        }
        if effective_policy.gpu_count == 0 && meta.gpu_count > 0 {
            effective_policy.gpu_count = u8::try_from(meta.gpu_count).unwrap_or(1);
        }

        let (cpu_millicores, reserved_mem, allocated_gpus) =
            self.reserve_with_policy(&synthetic_spec, &effective_policy)?;
        let bundle_dir = self.config.state_dir.join("bundles").join(id.as_str());
        let rootfs_dir = bundle_dir.join("rootfs");
        if bundle_dir.exists() {
            unmount_overlay_if_mounted(&rootfs_dir);
            fs::remove_dir_all(&bundle_dir)?;
        }
        fs::create_dir_all(&rootfs_dir)?;

        let mut restored_overlay_mounted = false;
        let restored_image_ref = meta
            .lower_image_ref
            .clone()
            .or_else(|| spec_override.map(|s| s.image_ref.clone()))
            .unwrap_or_default();

        if meta.has_rootfs_archive {
            let local_tar = cp_dir.join("rootfs.tar");
            let tar_path = if local_tar.is_file() {
                local_tar
            } else if let Some(raw_digest) = meta.rootfs_archive_digest.as_deref() {
                let parsed = Digest::parse(raw_digest).map_err(|err| {
                    self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
                    let _ = fs::remove_dir_all(&bundle_dir);
                    GVisorRuntimeError::InvalidBundle(format!(
                        "invalid checkpoint rootfs digest {raw_digest:?}: {err}"
                    ))
                })?;
                let (_ref, blob_path) = match self.storage.ensure_blob_local(&parsed) {
                    Ok(v) => v,
                    Err(err) => {
                        self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
                        let _ = fs::remove_dir_all(&bundle_dir);
                        return Err(GVisorRuntimeError::Storage(err));
                    }
                };
                blob_path
            } else {
                local_tar
            };
            if meta.is_overlay_delta && !restored_image_ref.trim().is_empty() {
                let preseeded_upper = bundle_dir.join(".restore-upper");
                if let Err(err) = crate::engine_kit::async_cas::unpack_directory_from_tar(
                    &tar_path,
                    &preseeded_upper,
                ) {
                    self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
                    let _ = fs::remove_dir_all(&bundle_dir);
                    return Err(GVisorRuntimeError::InvalidBundle(err));
                }
                let resolved_img = match self
                    .resolve_and_materialize_oci_source(&restored_image_ref, &effective_policy)
                {
                    Ok(img) => img,
                    Err(err) => {
                        self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
                        let _ = fs::remove_dir_all(&bundle_dir);
                        return Err(err);
                    }
                };
                match materialize_overlay_or_cow(
                    &resolved_img.rootfs_dir,
                    &bundle_dir,
                    &rootfs_dir,
                    self.config.use_overlayfs,
                    Some(&preseeded_upper),
                ) {
                    Ok(mounted) => {
                        restored_overlay_mounted = mounted;
                        let _ = fs::remove_dir_all(&preseeded_upper);
                    }
                    Err(err) => {
                        self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
                        let _ = fs::remove_dir_all(&bundle_dir);
                        return Err(GVisorRuntimeError::Io(err));
                    }
                }
            } else {
                let tar_file = match fs::File::open(&tar_path) {
                    Ok(f) => f,
                    Err(err) => {
                        self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
                        let _ = fs::remove_dir_all(&bundle_dir);
                        return Err(GVisorRuntimeError::Io(err));
                    }
                };
                let reader = io::BufReader::with_capacity(256 * 1024, tar_file);
                let mut archive = tar::Archive::new(reader);
                if let Err(err) = archive.unpack(&rootfs_dir) {
                    self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
                    let _ = fs::remove_dir_all(&bundle_dir);
                    return Err(GVisorRuntimeError::Io(err));
                }
            }
        }

        // Hydrate `runsc-image` from local/remote CAS when restoring on a cold peer node.
        let runsc_image_dir = cp_dir.join("runsc-image");
        if meta.has_runsc_image
            && (!runsc_image_dir.is_dir()
                || fs::read_dir(&runsc_image_dir).map_or(true, |mut it| it.next().is_none()))
            && let Some(raw_digest) = meta.runsc_image_digest.as_deref()
        {
            let parsed = Digest::parse(raw_digest).map_err(|err| {
                if restored_overlay_mounted {
                    unmount_overlay_if_mounted(&rootfs_dir);
                }
                self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
                let _ = fs::remove_dir_all(&bundle_dir);
                GVisorRuntimeError::InvalidBundle(format!(
                    "invalid checkpoint runsc_image digest {raw_digest:?}: {err}"
                ))
            })?;
            if let Err(err) = self
                .platform
                .hydrate_dir_from_cas(&parsed, &runsc_image_dir)
            {
                if restored_overlay_mounted {
                    unmount_overlay_if_mounted(&rootfs_dir);
                }
                self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
                let _ = fs::remove_dir_all(&bundle_dir);
                return Err(GVisorRuntimeError::InvalidBundle(err));
            }
        }

        let effective_network_mode = self.effective_network_mode(&effective_policy);
        let extra_mounts = match self.prepare_policy_mounts(&bundle_dir, &effective_policy) {
            Ok(m) => m,
            Err(err) => {
                if restored_overlay_mounted {
                    unmount_overlay_if_mounted(&rootfs_dir);
                }
                self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
                let _ = fs::remove_dir_all(&bundle_dir);
                return Err(err);
            }
        };
        let PreparedGVisorNetwork {
            network,
            mut proxy_handle,
            proxy_env,
        } = match self.setup_network_and_proxy(
            id,
            &effective_policy,
            &bundle_dir,
            &rootfs_dir,
            effective_network_mode,
        ) {
            Ok(res) => res,
            Err(err) => {
                crate::package_cache::cleanup_sandbox_package_cache_overlays(&bundle_dir);
                if restored_overlay_mounted {
                    unmount_overlay_if_mounted(&rootfs_dir);
                }
                self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
                let _ = fs::remove_dir_all(&bundle_dir);
                return Err(err);
            }
        };

        let erofs_caps = self.erofs_capabilities().clone();
        let restored_erofs: Option<GVisorErofsAttachment> = if let Some(overlay2_self) =
            resolve_gvisor_erofs_overlay2_self(&erofs_caps, self.config.read_only_rootfs)
        {
            let sparse_cache = self.config.state_dir.join("erofs-sparse");
            if let Some(raw_digest) = meta.erofs_digest.as_deref()
                && let Ok(digest) = Digest::parse(raw_digest)
                && let Ok(Some(backing)) =
                    resolve_complete_cas_erofs_backing(&self.storage, &sparse_cache, &digest)
                && let Ok(host_path) = backing.prepare_complete_host_backing()
            {
                Some(GVisorErofsAttachment {
                    image_path: host_path,
                    digest: Some(raw_digest.to_owned()),
                    overlay2_self,
                })
            } else if let Some(img_str) = meta.erofs_rootfs_image.as_deref()
                && Path::new(img_str).is_file()
                && is_erofs_image_file(Path::new(img_str)).unwrap_or(false)
            {
                Some(GVisorErofsAttachment {
                    image_path: PathBuf::from(img_str),
                    digest: meta.erofs_digest.clone(),
                    overlay2_self,
                })
            } else {
                None
            }
        } else {
            None
        };

        let erofs_overlay_mode = restored_erofs.as_ref().and_then(|_att| {
            if self.config.read_only_rootfs {
                None
            } else {
                Some("memory".to_owned())
            }
        });
        let pinned_cpus = self
            .platform
            .pin_cpus(u32::try_from(cpu_millicores).unwrap_or(1000));
        let reserved_mem_bytes = reserved_mem.saturating_mul(1024 * 1024);
        let memory_high_bytes = self.platform.cgroup_memory_high_bytes(reserved_mem_bytes);
        let memory_swap_max_bytes = self
            .platform
            .cgroup_memory_swap_max_bytes(reserved_mem_bytes);
        let oci_metadata = load_oci_metadata_from_rootfs(&rootfs_dir).unwrap_or_default();
        let nvproxy_host_spec = prepare_nvproxy_host_spec_for_gpus(
            &allocated_gpus,
            Path::new("/proc/driver/nvidia"),
            Path::new("/dev/nvidia-uvm"),
            &bundle_dir,
        );
        let (surplus_cpuset, surplus_cpu_weight, surplus_io_weight) =
            resolve_surplus_spec_overrides(
                self.config.surplus_partition.as_ref(),
                allocated_gpus.is_empty(),
                pinned_cpus.as_ref().map(|p| p.cpuset_cpus().to_owned()),
            );
        let overrides = GVisorSpecOverrides {
            oci_metadata,
            rootfs_dir: restored_erofs.is_none().then(|| rootfs_dir.clone()),
            extra_mounts,
            extra_env: proxy_env,
            netns_path: network.as_ref().map(|a| a.netns_path.clone()),
            run_oci_entrypoint: self.config.run_oci_entrypoint,
            pause_bin: self.config.pause_bin.clone(),
            read_only_rootfs: self.config.read_only_rootfs,
            extra_vfs_binds: Vec::new(),
            extra_lisafs_mounts: Vec::new(),
            cpuset_cpus: surplus_cpuset,
            cpuset_mems: pinned_cpus
                .as_ref()
                .and_then(|p| p.cpuset_mems().map(str::to_owned)),
            cpu_weight: surplus_cpu_weight,
            io_weight: surplus_io_weight,
            memory_high_bytes,
            erofs_rootfs_image: restored_erofs.as_ref().map(|e| e.image_path.clone()),
            erofs_overlay_mode,
            memory_swap_max_bytes,
            nvproxy_host_spec,
            cuda_mps_pipe_directory: self.config.cuda_mps_pipe_directory.clone(),
            host_gpu_vram_mib: self.config.gpu_vram_mib,
        };
        let spec_json = build_gvisor_oci_spec_json_with_options(
            id.as_str(),
            &synthetic_spec,
            &effective_policy,
            &allocated_gpus,
            effective_network_mode,
            self.config.pids_limit,
            &overrides,
        );
        let rendered = match serde_json::to_vec_pretty(&spec_json) {
            Ok(bytes) => bytes,
            Err(err) => {
                if let Some(mut h) = proxy_handle.take() {
                    h.shutdown();
                }
                if let Some(att) = &network {
                    self.platform.release_network(att);
                }
                self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
                let _ = fs::remove_dir_all(&bundle_dir);
                return Err(GVisorRuntimeError::InvalidBundle(format!(
                    "failed to encode OCI config.json: {err}"
                )));
            }
        };
        if let Err(err) = fs::write(bundle_dir.join("config.json"), rendered) {
            if let Some(mut h) = proxy_handle.take() {
                h.shutdown();
            }
            if let Some(att) = &network {
                self.platform.release_network(att);
            }
            self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
            let _ = fs::remove_dir_all(&bundle_dir);
            return Err(GVisorRuntimeError::Io(err));
        }

        let nvproxy_enabled = self.config.nvproxy || !allocated_gpus.is_empty();
        let restore_overlay2_cli = if restored_erofs.as_ref().is_some_and(|e| e.overlay2_self) {
            Some("root:self")
        } else if restored_erofs.is_none() && self.erofs_capabilities().overlay2_supported {
            Some("none")
        } else {
            None
        };
        let mut command = self.command_for_with_overlay2(
            effective_network_mode,
            nvproxy_enabled,
            restore_overlay2_cli,
        );
        if meta.has_runsc_image {
            command
                .arg("restore")
                .arg("--detach")
                .arg("--image-path")
                .arg(runsc_image_dir.as_os_str())
                .arg("--bundle")
                .arg(bundle_dir.as_os_str())
                .arg(id.as_str());
        } else {
            command
                .arg("run")
                .arg("--detach")
                .arg("--bundle")
                .arg(bundle_dir.as_os_str())
                .arg(id.as_str());
        }
        let log_path = bundle_dir.join("runtime.log");
        if let Err(err) = Self::run_detached_command("restore", command, &log_path) {
            if let Some(state) = gpu_restore_state {
                let _ = GpuCheckpointFsm::step(&state, &GpuCheckpointEvent::RunscRestoreFailed);
            }
            if let Some(mut h) = proxy_handle.take() {
                h.shutdown();
            }
            if let Some(att) = &network {
                self.platform.release_network(att);
            }
            crate::package_cache::cleanup_sandbox_package_cache_overlays(&bundle_dir);
            if restored_overlay_mounted {
                unmount_overlay_if_mounted(&rootfs_dir);
            }
            self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
            let _ = fs::remove_dir_all(&bundle_dir);
            return Err(err);
        }

        // Phase 2 & 3 of GPU restore: DMA-restore VRAM onto the newly allocated
        // physical GPU slot(s) and unlock CUDA execution in exact FSM order.
        if let (Some(runner), Some(state)) = (cuda_runner.as_ref(), gpu_restore_state) {
            let container_up =
                GpuCheckpointFsm::step(&state, &GpuCheckpointEvent::RunscRestoreSucceeded)
                    .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;

            let device_map = if !meta.source_gpu_devices.is_empty()
                && meta.source_gpu_devices.len() == allocated_gpus.len()
                && meta.source_gpu_devices != allocated_gpus
            {
                let pairs: Vec<String> = meta
                    .source_gpu_devices
                    .iter()
                    .zip(allocated_gpus.iter())
                    .map(|(src, dst)| format!("{src}={dst}"))
                    .collect();
                Some(pairs.join(","))
            } else {
                None
            };

            let cuda_wake_res: Result<GpuCheckpointState, GVisorRuntimeError> = (|| {
                let restored_pid = self.resolve_cuda_target_pid(id)?;
                runner
                    .restore(restored_pid, device_map.as_deref())
                    .map_err(GVisorRuntimeError::CudaCheckpoint)?;
                let cuda_restored = GpuCheckpointFsm::step(
                    &container_up.state,
                    &GpuCheckpointEvent::CudaRestoreSucceeded,
                )
                .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;

                if let Err(unlock_err) = runner.unlock(restored_pid) {
                    let _ = GpuCheckpointFsm::step(
                        &cuda_restored.state,
                        &GpuCheckpointEvent::CudaUnlockFailed,
                    );
                    return Err(GVisorRuntimeError::CudaCheckpoint(unlock_err));
                }
                let running = GpuCheckpointFsm::step(
                    &cuda_restored.state,
                    &GpuCheckpointEvent::CudaUnlockSucceeded,
                )
                .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;
                Ok(running.state)
            })();

            match cuda_wake_res {
                Ok(running_state) => {
                    gpu_restore_state = Some(running_state);
                }
                Err(err) => {
                    let _ = GpuCheckpointFsm::step(
                        &container_up.state,
                        &GpuCheckpointEvent::CudaRestoreFailed,
                    );
                    let mut kill = self.command_for(effective_network_mode, nvproxy_enabled);
                    kill.arg("kill").arg(id.as_str()).arg("KILL");
                    let _ = kill.output();
                    let mut del = self.command_for(effective_network_mode, nvproxy_enabled);
                    del.arg("delete").arg("--force").arg(id.as_str());
                    let _ = del.output();
                    if let Some(mut h) = proxy_handle.take() {
                        h.shutdown();
                    }
                    if let Some(att) = &network {
                        self.platform.release_network(att);
                    }
                    crate::package_cache::cleanup_sandbox_package_cache_overlays(&bundle_dir);
                    if restored_overlay_mounted {
                        unmount_overlay_if_mounted(&rootfs_dir);
                    }
                    self.release_resources(cpu_millicores, reserved_mem, &allocated_gpus);
                    let _ = fs::remove_dir_all(&bundle_dir);
                    return Err(err);
                }
            }
        } else if !allocated_gpus.is_empty() && self.config.cuda_checkpoint_available() {
            gpu_restore_state = GpuCheckpointState::new_running(
                u8::try_from(allocated_gpus.len()).unwrap_or(1),
                false,
            )
            .ok();
        }

        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        let detached_rec = DetachedSandboxRecord {
            sandbox_id: id.as_str().to_owned(),
            engine: "gvisor".to_owned(),
            tenant: effective_policy.labels.get("mabox.tenant").cloned(),
            bundle_dir: bundle_dir.clone(),
            rootfs_dir: rootfs_dir.clone(),
            overlay_mounted: restored_overlay_mounted,
            net_slot: network.as_ref().map(|a| a.slot),
            host_ip: network.as_ref().map(|a| a.host_ip),
            container_ip: network.as_ref().map(|a| a.container_ip),
            netns_name: network.as_ref().map(|a| a.netns_name.clone()),
            host_veth: network.as_ref().map(|a| a.host_veth.clone()),
            container_veth: network.as_ref().map(|a| a.container_veth.clone()),
            nft_table: network.as_ref().map(|a| a.nft_table.clone()),
            proxy_port: network.as_ref().and_then(|a| {
                a.proxy_port
                    .or_else(|| a.transparent_egress.map(|tp| tp.tproxy_port))
            }),
            share_host_network: effective_network_mode == GVisorNetworkMode::Host,
            pinned_cpus: pinned_cpus
                .as_ref()
                .map_or_default(|p| p.logical_cpus().to_vec()),
            cpu_millicores: u32::try_from(cpu_millicores).unwrap_or(u32::MAX),
            memory_mib: reserved_mem,
            allocated_gpus: allocated_gpus.clone(),
            service_port: effective_policy
                .labels
                .get("mabox.service_port")
                .and_then(|p| p.parse::<u16>().ok()),
            nvproxy_enabled,
            started_unix_ms,
        };
        let _ = self.platform.record_detached(&detached_rec);

        self.evicted_paused.remove(id);
        self.sandboxes.insert(
            id.clone(),
            GVisorRecord {
                policy: effective_policy,
                cpu_millicores,
                memory_mib: reserved_mem,
                allocated_gpus,
                bundle_dir,
                rootfs_dir,
                image_ref: restored_image_ref,
                owns_bundle: true,
                overlay_mounted: restored_overlay_mounted,
                erofs_rootfs: restored_erofs,
                vfs_transport_mode: self.vfs_transport_mode(),
                nvproxy_enabled,
                effective_network_mode,
                network,
                proxy_handle,
                pinned_cpus,
                lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
                gpu_checkpoint: gpu_restore_state,
                cuda_target_pid: None,
                active_execs: Arc::new(Mutex::new(HashMap::new())),
            },
        );
        Ok(())
    }
}

fn host_network_egress_allowed(network: &NetworkPolicy) -> bool {
    network.default_egress == NetworkAction::Allow
        || !network.allowed_hosts.is_empty()
        || network
            .rules
            .iter()
            .any(|r| r.direction == NetworkDirection::Egress && r.action == NetworkAction::Allow)
}

fn select_gvisor_snapshot_archive_source(
    overlay_mounted: bool,
    upper_dir: PathBuf,
    rootfs_dir: PathBuf,
    image_ref: &str,
) -> (PathBuf, bool, Option<String>) {
    if overlay_mounted && upper_dir.is_dir() && !image_ref.trim().is_empty() {
        (upper_dir, true, Some(image_ref.to_owned()))
    } else {
        (rootfs_dir, false, None)
    }
}

fn gvisor_snapshot_stage_dir(cp_dir: &Path, container_was_paused: bool) -> Option<PathBuf> {
    (!container_was_paused).then(|| cp_dir.join(".live-stage"))
}

fn resolve_gvisor_erofs_overlay2_self(
    caps: &RunscErofsCapabilities,
    read_only_rootfs: bool,
) -> Option<bool> {
    if caps.supported && (read_only_rootfs || caps.overlay2_supported) {
        Some(caps.overlay2_supported && !read_only_rootfs)
    } else {
        None
    }
}

/// Renders `/etc/resolv.conf` content for `GVisorNetworkMode::Host` sandboxes
/// by reusing non-loopback `nameserver` entries from the host file when present
/// and falling back to [`DEFAULT_DNS_SERVERS`] (`1.1.1.1`, `8.8.8.8`) when the
/// host file is empty, missing, or points only to a local stub resolver
/// (`127.0.0.1`, `127.0.0.53`, `::1`).
#[must_use]
pub fn render_gvisor_host_resolv_conf(host_resolv_content: Option<&str>) -> String {
    let mut usable_lines = Vec::new();
    let mut has_nameserver = false;
    if let Some(raw) = host_resolv_content {
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                let server = rest.split_whitespace().next().unwrap_or("");
                if let Ok(ip) = server.parse::<IpAddr>()
                    && !ip.is_loopback()
                {
                    usable_lines.push(format!("nameserver {ip}"));
                    has_nameserver = true;
                }
            } else if trimmed.starts_with("search ")
                || trimmed.starts_with("domain ")
                || trimmed.starts_with("options ")
            {
                usable_lines.push(trimmed.to_owned());
            }
        }
    }
    if has_nameserver {
        let mut out = usable_lines.join("\n");
        out.push('\n');
        out
    } else {
        let mut content = String::new();
        for ns in DEFAULT_DNS_SERVERS {
            let _ = writeln!(content, "nameserver {ns}");
        }
        content
    }
}

fn write_resolv_conf_content(rootfs_dir: &Path, content: &str) -> Result<(), GVisorRuntimeError> {
    let etc = rootfs_dir.join("etc");
    fs::create_dir_all(&etc)?;
    let resolv_path = etc.join("resolv.conf");
    if fs::symlink_metadata(&resolv_path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        let _ = fs::remove_file(&resolv_path);
    }
    fs::write(resolv_path, content)?;
    Ok(())
}

fn write_gvisor_resolv_conf(rootfs_dir: &Path) -> Result<(), GVisorRuntimeError> {
    let mut content = String::new();
    for ns in DEFAULT_DNS_SERVERS {
        let _ = writeln!(content, "nameserver {ns}");
    }
    write_resolv_conf_content(rootfs_dir, &content)
}

fn write_gvisor_host_resolv_conf(
    rootfs_dir: &Path,
    host_resolv_path: &Path,
) -> Result<(), GVisorRuntimeError> {
    let host_content = fs::read_to_string(host_resolv_path).ok();
    let rendered = render_gvisor_host_resolv_conf(host_content.as_deref());
    write_resolv_conf_content(rootfs_dir, &rendered)
}

fn write_gvisor_oci_metadata_to_rootfs(
    rootfs_dir: &Path,
    meta: &TemplateOciMetadata,
) -> Result<(), GVisorRuntimeError> {
    let dir = rootfs_dir.join("etc/mabox");
    fs::create_dir_all(&dir)?;
    let encoded = serde_json::to_vec_pretty(meta)
        .map_err(|err| GVisorRuntimeError::InvalidBundle(err.to_string()))?;
    fs::write(dir.join("image-config.json"), encoded)?;
    Ok(())
}

fn unpack_gvisor_tar_safely(tar_path: &Path, dest_dir: &Path) -> Result<(), GVisorRuntimeError> {
    crate::engine_kit::async_cas::unpack_directory_from_tar(tar_path, dest_dir)
        .map_err(GVisorRuntimeError::Fs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(prefix: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn oci_spec_encodes_sub_core_millicores_gpu_nvproxy_and_security_hardening() {
        let spec = SandboxSpec {
            image_ref: "python:3.12".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let mut policy = SandboxPolicy {
            cpu_millicores: Some(250),
            gpu_count: 1,
            template_workdir: Some("/workspace".to_owned()),
            ..SandboxPolicy::default()
        };
        policy
            .template_env
            .insert("APP_MODE".to_owned(), "serverless".to_owned());

        let doc = build_oci_runtime_spec_json(
            "sb-gv-1",
            &spec,
            &policy,
            &["0".to_owned()],
            GVisorNetworkMode::None,
            256,
        );
        assert_eq!(doc["linux"]["resources"]["cpu"]["quota"], 25_000);
        assert_eq!(doc["linux"]["resources"]["cpu"]["period"], 100_000);
        assert_eq!(
            doc["linux"]["resources"]["memory"]["limit"],
            512 * 1024 * 1024
        );
        assert_eq!(doc["linux"]["resources"]["pids"]["limit"], 256);
        assert_eq!(doc["process"]["cwd"], "/workspace");
        assert_eq!(doc["process"]["noNewPrivileges"], true);
        let env_arr = doc["process"]["env"].as_array().expect("env array");
        assert!(env_arr.iter().any(|v| v == "NVIDIA_VISIBLE_DEVICES=0"));
        assert!(env_arr.iter().any(|v| v == "APP_MODE=serverless"));

        let args = build_runsc_base_args(
            Path::new("/var/lib/mabox/gvisor"),
            GVisorPlatform::Systrap,
            GVisorNetworkMode::None,
            true,
        );
        assert!(args.contains(&"--platform=systrap".to_owned()));
        assert!(args.contains(&"--network=none".to_owned()));
        assert!(args.contains(&"--nvproxy".to_owned()));
        assert!(args.contains(&"--nvproxy-docker=false".to_owned()));
    }

    #[cfg(unix)]
    #[test]
    fn confined_rootfs_resolution_blocks_symlink_escape_and_allows_nested_paths() {
        use std::os::unix::fs::symlink;

        let root = temp_dir("mabox-gvisor-confine");
        let rootfs = root.join("rootfs");
        let outside = root.join("outside-secret.txt");
        fs::create_dir_all(rootfs.join("workspace")).expect("mkdir workspace");
        fs::write(&outside, b"top-secret").expect("write outside");
        symlink(&outside, rootfs.join("workspace/escape")).expect("symlink escape");

        let ok = resolve_confined_rootfs_path(&rootfs, "/workspace/new/file.txt", true)
            .expect("valid nested write target");
        assert!(ok.ends_with("workspace/new/file.txt"));

        let err = resolve_confined_rootfs_path(&rootfs, "/workspace/escape", false)
            .expect_err("symlink escaping rootfs must fail closed");
        assert!(err.to_string().contains("escapes sandbox rootfs"));

        assert!(resolve_confined_rootfs_path(&rootfs, "relative/path", true).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn mock_runsc_exercises_gpu_slots_sub_core_exec_fs_and_checkpoint_restore() {
        let root = temp_dir("mabox-gvisor-mock");
        let mock_bin = root.join("mock-runsc.sh");
        let log_file = root.join("runsc.log");
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> {}\nfor a in \"$@\"; do\n  case \"$a\" in\n    exec)\n      echo \"gvisor-exec-ok\"\n      exit 0\n      ;;\n  esac\ndone\nexit 0\n",
            log_file.display()
        );
        crate::test_script_util::write_executable_test_script(&mock_bin, script);

        let base_rootfs = root.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("etc")).expect("mkdir etc");
        fs::write(base_rootfs.join("etc/os-release"), b"NAME=MaboxLinux\n").expect("write");

        let mut cfg = GVisorRuntimeConfig::new(&mock_bin, &root, root.join("state"))
            .with_capacity(2, 2048)
            .with_gpus(1, vec!["gpu-0".to_owned()]);
        cfg.default_rootfs_dir = Some(base_rootfs);

        let mut rt = GVisorRuntime::new(cfg);
        let sb1 = SandboxId::new("sb-gv-gpu-1").expect("id");
        let sb2 = SandboxId::new("sb-gv-gpu-2").expect("id");
        let spec = SandboxSpec {
            image_ref: "python:3.12".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let gpu_policy = SandboxPolicy {
            cpu_millicores: Some(500),
            gpu_count: 1,
            ..SandboxPolicy::default()
        };

        // 1) Launch first GPU sandbox -> consumes sole GPU slot.
        rt.launch_with_policy(&sb1, &spec, &gpu_policy)
            .expect("launch gpu sb1");
        assert_eq!(rt.available_gpus(), 0);

        // 2) Second GPU sandbox fails closed with GpuUnavailable!
        let gpu_err = rt
            .launch_with_policy(&sb2, &spec, &gpu_policy)
            .expect_err("second GPU sandbox must fail closed");
        assert!(matches!(gpu_err, GVisorRuntimeError::GpuUnavailable { .. }));

        // 3) Concurrent handle supports host-side fs read/write/stat/list/archive + runsc exec.
        let handle = rt.exec_handle(&sb1).expect("exec handle");
        let os_rel = handle.read_file("/etc/os-release", None).expect("read");
        assert_eq!(os_rel.data, b"NAME=MaboxLinux\n");
        handle
            .write_file(
                "/workspace/hello.txt",
                b"hi gvisor".to_vec(),
                Some(0o644),
                true,
            )
            .expect("write");
        let stat = handle.stat_path("/workspace/hello.txt").expect("stat");
        assert!(stat.exists && stat.is_file && stat.size_bytes == 9);
        let listing = handle.list_dir("/workspace").expect("list");
        assert_eq!(listing.len(), 1);
        assert_eq!(listing[0].name, "hello.txt");

        let exec_res = handle
            .exec(&ExecRequest {
                request_id: 1,
                program: "/bin/echo".to_owned(),
                args: vec!["hi".to_owned()],
                cwd: Some("/workspace".to_owned()),
                env: BTreeMap::new(),
                timeout_ms: Some(5_000),
            })
            .expect("exec");
        assert_eq!(exec_res.exit_code, 0);
        assert!(String::from_utf8_lossy(&exec_res.stdout).contains("gvisor-exec-ok"));

        // 4) Pause + snapshot + destroy releases GPU slot, then restore into sb2 succeeds!
        rt.pause(&sb1).expect("pause");
        let cp = CheckpointRef {
            id: "cp-1".to_owned(),
            source_sandbox: Some(sb1.as_str().to_owned()),
            local_only: false,
            eager_handoff: false,
        };
        rt.snapshot(&sb1, &cp).expect("snapshot");
        rt.destroy(&sb1).expect("destroy");
        assert_eq!(rt.available_gpus(), 1);

        rt.restore_with_policy(&sb2, &cp, &gpu_policy)
            .expect("restore into sb2");
        assert_eq!(rt.available_gpus(), 0);
        let restored = rt
            .exec_handle(&sb2)
            .expect("handle sb2")
            .read_file("/workspace/hello.txt", None)
            .expect("read restored file");
        assert_eq!(restored.data, b"hi gvisor");

        rt.destroy(&sb2).expect("destroy sb2");
        assert_eq!(rt.available_gpus(), 1);

        let inv_log = fs::read_to_string(&log_file).expect("read log");
        assert!(inv_log.contains("--nvproxy"));
        assert!(inv_log.contains("checkpoint"));
        assert!(inv_log.contains("restore"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn gvisor_oci_spec_injects_vfs_bind_mounts_and_sentry_guest_fuse_device() {
        let spec = SandboxSpec {
            image_ref: "alpine:3.20".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let mut policy = SandboxPolicy::default();
        policy
            .isolation
            .required_capabilities
            .push(RuntimeCapability::GuestFuse);

        let binds = vec![PreparedHostVfsBind {
            mount_name: "outputs".into(),
            host_dir: PathBuf::from("/var/lib/mabox/vfs/mnt/outputs"),
            guest_mount_path: "/mnt/outputs".into(),
            read_only: false,
        }];
        let oci = build_oci_runtime_spec_json_with_mounts(
            "sb-gv-vfs",
            &spec,
            &policy,
            &[],
            GVisorNetworkMode::None,
            256,
            &binds,
        );
        let mounts_arr = oci["mounts"].as_array().unwrap();
        assert!(mounts_arr.iter().any(|m| {
            m["destination"] == "/mnt/outputs"
                && m["source"] == "/var/lib/mabox/vfs/mnt/outputs"
                && m["options"].as_array().unwrap().iter().any(|o| o == "rw")
        }));
        let devs = oci["linux"]["devices"].as_array().unwrap();
        assert!(devs.iter().any(|d| d["path"] == "/dev/fuse"));
    }

    #[cfg(unix)]
    #[test]
    fn shared_gpu_allocator_prevents_cross_shard_double_allocation_and_releases_on_errors() {
        let root = temp_dir("mabox-gvisor-shared-gpu");
        let mock_bin = root.join("mock-runsc.sh");
        // Fail on `delete` to verify destroy still releases GPUs & removes sandbox record.
        let script = "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"delete\" ]; then echo \"already gone\" >&2; exit 1; fi\ndone\nexit 0\n";
        crate::test_script_util::write_executable_test_script(&mock_bin, script);

        let base_rootfs = root.join("base-rootfs");
        fs::create_dir_all(&base_rootfs).expect("mkdir rootfs");

        let shared_gpus = Arc::new(Mutex::new(BTreeSet::new()));
        let mut cfg = GVisorRuntimeConfig::new(&mock_bin, &root, root.join("state"))
            .with_capacity(4, 4096)
            .with_gpus(1, vec!["0".to_owned()])
            .with_shared_gpu_allocator(Arc::clone(&shared_gpus));
        cfg.default_rootfs_dir = Some(base_rootfs);

        let mut shard0 = GVisorRuntime::new(cfg.clone());
        let mut shard1 = GVisorRuntime::new(cfg);

        let spec = SandboxSpec {
            image_ref: "python:3.12".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let gpu_policy = SandboxPolicy {
            gpu_count: 1,
            ..SandboxPolicy::default()
        };
        let sb0 = SandboxId::new("sb-shard-0").expect("id");
        let sb1 = SandboxId::new("sb-shard-1").expect("id");

        shard0
            .launch_with_policy(&sb0, &spec, &gpu_policy)
            .expect("shard0 gets GPU 0");
        assert_eq!(shard1.available_gpus(), 0);
        let err = shard1
            .launch_with_policy(&sb1, &spec, &gpu_policy)
            .expect_err("shard1 must not double-allocate GPU 0");
        assert!(matches!(err, GVisorRuntimeError::GpuUnavailable { .. }));

        // destroy fails on `runsc delete`, yet must still remove sb0 and free GPU 0!
        assert!(shard0.destroy(&sb0).is_err());
        assert!(!shard0.sandboxes.contains_key(&sb0));
        assert_eq!(shard0.available_gpus(), 1);
        assert_eq!(shard1.available_gpus(), 1);

        // restore_with_policy early error (missing rootfs.tar) must also release GPU 0!
        let cp_dir = shard1.checkpoint_dir("sb-shard-0", "cp-corrupt");
        fs::create_dir_all(&cp_dir).expect("mkdir cp");
        let meta = GVisorCheckpointMeta {
            source_sandbox: "sb-shard-0".to_owned(),
            checkpoint_id: "cp-corrupt".to_owned(),
            cpu_millicores: 1000,
            memory_mib: 512,
            gpu_count: 1,
            has_runsc_image: false,
            has_rootfs_archive: true,
            rootfs_archive_digest: None,
            is_overlay_delta: false,
            lower_image_ref: None,
            runsc_image_digest: None,
            snapshot_kind: mabox_core::CheckpointKind::FullMemoryAndDisk,
            metadata: BTreeMap::new(),
            erofs_digest: None,
            erofs_rootfs_image: None,
            checkpoint_kind: GVisorCheckpointKind::Standard,
            runtime_compat: None,
            source_gpu_devices: Vec::new(),
        };
        fs::write(
            cp_dir.join("metadata.json"),
            serde_json::to_vec(&meta).unwrap(),
        )
        .expect("write meta");
        let cp = CheckpointRef {
            id: "cp-corrupt".to_owned(),
            source_sandbox: Some("sb-shard-0".to_owned()),
            local_only: false,
            eager_handoff: false,
        };
        assert!(shard1.restore_with_policy(&sb1, &cp, &gpu_policy).is_err());
        assert_eq!(shard1.available_gpus(), 1);
        assert_eq!(shard1.used_cpu_millicores, 0);
        assert_eq!(shard1.used_memory_mib, 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    fn write_mock_runsc(dir: &Path, log_file: &Path) -> PathBuf {
        let mock_bin = dir.join("mock-runsc.sh");
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> {}\nfor a in \"$@\"; do\n  case \"$a\" in\n    exec)\n      echo \"gvisor-exec-ok\"\n      exit 0\n      ;;\n  esac\ndone\nexit 0\n",
            log_file.display()
        );
        crate::test_script_util::write_executable_test_script(&mock_bin, script);
        mock_bin
    }

    fn build_local_oci_layout(
        dir: &Path,
        entrypoint: &[&str],
        cmd: &[&str],
        user: Option<&str>,
        working_dir: &str,
        files: &[(&str, &[u8])],
    ) -> PathBuf {
        use mabox_storage::Digest;

        let layout = dir.join("oci-layout");
        let blobs = layout.join("blobs/sha256");
        fs::create_dir_all(&blobs).expect("mkdir blobs");
        fs::write(
            layout.join("oci-layout"),
            r#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .expect("oci-layout marker");

        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            for (rel, content) in files {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o755);
                header.set_cksum();
                builder
                    .append_data(&mut header, rel, *content)
                    .expect("append tar entry");
            }
            builder.finish().expect("finish tar");
        }
        let layer_digest = Digest::from_bytes(&tar_bytes).as_str().to_owned();
        fs::write(blobs.join(&layer_digest), &tar_bytes).expect("write layer blob");

        let config_json = json!({
            "architecture": OciPlatform::host_linux().architecture,
            "os": "linux",
            "config": {
                "Env": ["MODEL_ENV=fp16", "PATH=/usr/local/bin:/usr/bin:/bin"],
                "Entrypoint": entrypoint,
                "Cmd": cmd,
                "WorkingDir": working_dir,
                "User": user.unwrap_or("")
            },
            "rootfs": {
                "type": "layers",
                "diff_ids": [format!("sha256:{layer_digest}")]
            }
        });
        let config_bytes = serde_json::to_vec(&config_json).expect("encode cfg");
        let config_digest = Digest::from_bytes(&config_bytes).as_str().to_owned();
        fs::write(blobs.join(&config_digest), &config_bytes).expect("write cfg blob");

        let manifest_json = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{config_digest}"),
                "size": config_bytes.len()
            },
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": format!("sha256:{layer_digest}"),
                    "size": tar_bytes.len()
                }
            ]
        });
        let manifest_bytes = serde_json::to_vec(&manifest_json).expect("encode manifest");
        let manifest_digest = Digest::from_bytes(&manifest_bytes).as_str().to_owned();
        fs::write(blobs.join(&manifest_digest), &manifest_bytes).expect("write manifest blob");

        let index_json = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": format!("sha256:{manifest_digest}"),
                    "size": manifest_bytes.len(),
                    "platform": {
                        "architecture": OciPlatform::host_linux().architecture,
                        "os": "linux"
                    }
                }
            ]
        });
        fs::write(
            layout.join("index.json"),
            serde_json::to_vec_pretty(&index_json).expect("encode index"),
        )
        .expect("write index.json");
        layout
    }

    #[test]
    fn gvisor_nftables_unconditionally_blocks_imds_even_with_allow_private_ips() {
        use mabox_control::NetworkRule;

        let (host_ip, container_ip) = allocate_gvisor_slot_ips(1).expect("slot 1 ips");
        assert_eq!(host_ip, Ipv4Addr::new(10, 201, 0, 5));
        assert_eq!(container_ip, Ipv4Addr::new(10, 201, 0, 6));
        assert!(allocate_gvisor_slot_ips(0).is_err());

        let att = GVisorNetworkAttachment {
            slot: 1,
            netns_name: "mbx_gv_1".to_owned(),
            netns_path: PathBuf::from("/var/run/netns/mbx_gv_1"),
            host_veth: "mbxg1h".to_owned(),
            container_veth: "mbxg1c".to_owned(),
            host_ip,
            container_ip,
            proxy_port: Some(19443),
            transparent_egress: None,
            imds_blocked: true,
            nft_table: "mbx_gv_fw_1".to_owned(),
            ruleset_path: PathBuf::from("/tmp/nftables.conf"),
        };
        let policy = NetworkPolicy {
            default_egress: NetworkAction::Deny,
            default_ingress: NetworkAction::Deny,
            allowed_hosts: vec!["huggingface.co".to_owned()],
            blocked_hosts: Vec::new(),
            allow_private_ips: true,
            rules: vec![NetworkRule {
                direction: NetworkDirection::Egress,
                cidr: "198.51.100.0/24".to_owned(),
                protocol: "tcp".to_owned(),
                port_start: 443,
                port_end: 443,
                action: NetworkAction::Allow,
            }],
            mode: mabox_control::NetworkMode::Tap,
            ..NetworkPolicy::default()
        };

        let rules = render_gvisor_nftables_ruleset(&att, &policy).expect("render rules");
        assert!(rules.contains("ip daddr 169.254.169.254 drop"));
        assert!(rules.contains("ip daddr 169.254.0.0/16 drop"));
        assert!(rules.contains("ip6 daddr fe80::/10 drop"));
        assert!(rules.contains("ip daddr 10.201.0.5 tcp dport 19443 accept"));
        assert!(rules.contains("oifname \"mbxg1h\" ip daddr 10.201.0.6 accept"));
        assert!(rules.contains("ip daddr 198.51.100.0/24 tcp dport 443 accept"));
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn gvisor_oci_layout_gpu_serverless_proxy_mounts_and_distroless_pause() {
        use mabox_control::{MountSpec, SecretBinding};

        let root = temp_dir("mabox-gvisor-oci-full");
        let log_file = root.join("runsc.log");
        let mock_bin = write_mock_runsc(&root, &log_file);
        let pause_bin = root.join("mabox-pause");
        fs::write(&pause_bin, b"#!/bin/sh\nsleep 3600\n").expect("write pause");

        let layout_dir = build_local_oci_layout(
            &root,
            &["/usr/bin/python3", "-m"],
            &["vllm.entrypoints.openai.api_server", "--port", "8080"],
            Some("1000:1000"),
            "/srv/infer",
            &[("srv/infer/model.txt", b"weights-ready\n")],
        );
        let oci_ref = format!("oci-layout://{}", layout_dir.display());

        let cfg = GVisorRuntimeConfig::for_cloud_oci(&mock_bin, &root, root.join("state"))
            .with_capacity(4, 8192)
            .with_gpus(1, vec!["gpu-0".to_owned()])
            .with_pause_bin(&pause_bin)
            .with_network_backend(GVisorNetworkBackend::DryRun)
            .with_secret_override("vault://hf", "hf_super_secret_do_not_expose");

        let mut rt = GVisorRuntime::new(cfg);

        // 1) Launch GPU HTTP Serverless Service from arbitrary OCI layout.
        let mut svc_policy = SandboxPolicy {
            cpu_millicores: Some(1500),
            gpu_count: 1,
            ..SandboxPolicy::default()
        };
        svc_policy
            .labels
            .insert("mabox.service_id".to_owned(), "llama-infer".to_owned());
        svc_policy
            .labels
            .insert("mabox.service_port".to_owned(), "8080".to_owned());
        svc_policy
            .network
            .allowed_hosts
            .push("huggingface.co".to_owned());
        svc_policy.secrets.push(SecretBinding {
            env_name: "HF_TOKEN".to_owned(),
            placeholder: "mabox_hf_placeholder".to_owned(),
            secret_ref: "vault://hf".to_owned(),
            allowed_hosts: vec!["huggingface.co".to_owned()],
        });
        let shadow_weights = root.join("shadow-weights");
        fs::create_dir_all(&shadow_weights).expect("mkdir shadow-weights");
        fs::write(shadow_weights.join("config.json"), b"{\"quant\":\"fp16\"}")
            .expect("write weights config");
        svc_policy.mounts.push(MountSpec {
            name: "weights-cache".to_owned(),
            kind: MountKind::Shadow,
            source: shadow_weights.display().to_string(),
            mount_path: "/root/.cache/huggingface".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadWrite,
            hide_paths: Vec::new(),
            object_store: None,
            oci_image: None,
            virtual_fs: None,
            volume: None,
        });
        svc_policy.mounts.push(MountSpec {
            name: "shm-scratch".to_owned(),
            kind: MountKind::Memory,
            source: String::new(),
            mount_path: "/cache/tmp".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadWrite,
            hide_paths: Vec::new(),
            object_store: None,
            oci_image: None,
            virtual_fs: None,
            volume: None,
        });

        let spec = SandboxSpec {
            image_ref: oci_ref.clone(),
            vcpu_count: 2,
            memory_mib: 2048,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let svc_id = SandboxId::new("sb-gv-svc-1").expect("svc id");
        rt.launch_with_policy(&svc_id, &spec, &svc_policy)
            .expect("launch gpu serverless");

        assert_eq!(rt.available_gpus(), 0);
        let net = rt.network_attachment(&svc_id).expect("veth attachment");
        assert!(net.imds_blocked);
        assert!(net.proxy_port.is_none());
        assert!(net.transparent_egress.is_some());
        assert_eq!(
            rt.ingress_target(&svc_id),
            Some(SandboxIngressTarget::DirectTcp {
                host_ip: IpAddr::V4(net.container_ip),
            })
        );

        let bundle_dir = rt.state_dir().join("bundles").join(svc_id.as_str());
        let cfg_raw = fs::read_to_string(bundle_dir.join("config.json")).expect("read config.json");
        // Zero plaintext secret leakage into OCI config.json!
        assert!(!cfg_raw.contains("hf_super_secret_do_not_expose"));
        assert!(cfg_raw.contains("HF_TOKEN=mabox_hf_placeholder"));

        let cfg_doc: Value = serde_json::from_str(&cfg_raw).expect("parse config.json");
        assert_eq!(
            cfg_doc["process"]["args"],
            json!([
                "/usr/bin/python3",
                "-m",
                "vllm.entrypoints.openai.api_server",
                "--port",
                "8080"
            ])
        );
        assert_eq!(cfg_doc["process"]["cwd"], "/srv/infer");
        assert_eq!(cfg_doc["process"]["user"]["uid"], 1000);
        assert_eq!(cfg_doc["process"]["user"]["gid"], 1000);
        assert_eq!(cfg_doc["root"]["readonly"], false);

        let envs = cfg_doc["process"]["env"].as_array().expect("env array");
        assert!(envs.iter().any(|v| v == "MODEL_ENV=fp16"));
        assert!(envs.iter().any(|v| v == "PORT=8080"));
        assert!(envs.iter().any(|v| v == "NVIDIA_VISIBLE_DEVICES=gpu-0"));
        assert!(
            !envs.iter().any(|v| {
                v.as_str()
                    .is_some_and(|s| s.starts_with("HTTP_PROXY=") || s.starts_with("HTTPS_PROXY="))
            }),
            "Sandbox transparent L7 must not inject HTTP_PROXY/HTTPS_PROXY: {envs:?}"
        );
        assert!(
            envs.iter()
                .any(|v| v == "SSL_CERT_FILE=/etc/mabox/proxy-ca.pem")
        );

        let mounts = cfg_doc["mounts"].as_array().expect("mounts");
        assert!(
            mounts
                .iter()
                .any(|m| m["destination"] == "/root/.cache/huggingface")
        );
        assert!(
            mounts
                .iter()
                .any(|m| m["destination"] == "/cache/tmp" && m["type"] == "tmpfs")
        );

        let nft_rules = fs::read_to_string(&net.ruleset_path).expect("read nftables.conf");
        assert!(nft_rules.contains("ip daddr 169.254.169.254 drop"));
        assert!(bundle_dir.join("rootfs/etc/mabox/proxy-ca.pem").is_file());

        // 2) Launch a CPU distroless/scratch CI sandbox (no service_id, no /bin/sh) -> uses /.mabox/pause!
        let ci_id = SandboxId::new("sb-gv-ci-1").expect("ci id");
        let ci_policy = SandboxPolicy {
            cpu_millicores: Some(500),
            ..SandboxPolicy::default()
        };
        rt.launch_with_policy(&ci_id, &spec, &ci_policy)
            .expect("launch distroless ci");
        let ci_cfg: Value = serde_json::from_str(
            &fs::read_to_string(
                rt.state_dir()
                    .join("bundles")
                    .join(ci_id.as_str())
                    .join("config.json"),
            )
            .expect("read ci config"),
        )
        .expect("parse ci config");
        assert_eq!(ci_cfg["process"]["args"], json!(["/.mabox/pause"]));
        let ci_mounts = ci_cfg["mounts"].as_array().expect("ci mounts");
        assert!(
            ci_mounts
                .iter()
                .any(|m| m["destination"] == "/.mabox/pause")
        );

        let inv_log = fs::read_to_string(&log_file).expect("read log");
        assert!(inv_log.contains("--network=sandbox"));
        assert!(inv_log.contains("--nvproxy"));

        rt.destroy(&svc_id).expect("destroy svc");
        rt.destroy(&ci_id).expect("destroy ci");
        assert_eq!(rt.available_gpus(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn gvisor_build_template_packs_cas_tar_and_launches_with_oci_metadata() {
        let root = temp_dir("mabox-gvisor-tmpl");
        let log_file = root.join("runsc.log");
        let mock_bin = write_mock_runsc(&root, &log_file);

        let layout_dir = build_local_oci_layout(
            &root,
            &["/usr/local/bin/app"],
            &["--serve"],
            Some("1001:1001"),
            "/opt/app",
            &[("opt/app/README.txt", b"baked-by-gvisor\n")],
        );
        let oci_ref = format!("oci-layout://{}", layout_dir.display());

        let cfg = GVisorRuntimeConfig::for_cloud_oci(&mock_bin, &root, root.join("state"))
            .with_capacity(2, 4096)
            .with_network_backend(GVisorNetworkBackend::DryRun);
        let mut rt = GVisorRuntime::new(cfg);

        let tmpl_spec = TemplateSpec {
            base_image: oci_ref,
            base_template_id: None,
            isolation_class: None,
            steps: vec![mabox_control::TemplateBuildStep::Env {
                vars: BTreeMap::from([("GVISOR_BAKED".to_owned(), "yes".to_owned())]),
            }],
            vcpu_count: 1,
            memory_mib: 512,
            gpu_count: 0,
            dockerfile: None,
            disk_size_mib: None,
            arch: OciPlatform::host_linux().architecture,
            pool: "gvisor-serverless".to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: None,
            bake_snapshot: false,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
        };
        let outcome = rt
            .build_template("acme", "infer-api", 1, &tmpl_spec)
            .expect("build template");
        let rootfs_digest = outcome.rootfs_digest.as_deref().expect("cas rootfs digest");
        assert_eq!(outcome.oci_metadata.entrypoint, vec!["/usr/local/bin/app"]);
        assert_eq!(outcome.oci_metadata.cmd, vec!["--serve"]);
        assert_eq!(
            outcome.oci_metadata.working_dir.as_deref(),
            Some("/opt/app")
        );
        assert_eq!(
            outcome
                .oci_metadata
                .env
                .get("GVISOR_BAKED")
                .map(String::as_str),
            Some("yes")
        );

        // Launch a Serverless Service directly from `cas://<rootfs_digest>`.
        let sb_id = SandboxId::new("sb-gv-cas-1").expect("cas sb id");
        let mut svc_policy = SandboxPolicy::default();
        svc_policy
            .labels
            .insert("mabox.service_id".to_owned(), "infer-api".to_owned());
        let cas_spec = SandboxSpec {
            image_ref: format!("cas://{rootfs_digest}"),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        rt.launch_with_policy(&sb_id, &cas_spec, &svc_policy)
            .expect("launch from cas tar");

        let cfg_doc: Value = serde_json::from_str(
            &fs::read_to_string(
                rt.state_dir()
                    .join("bundles")
                    .join(sb_id.as_str())
                    .join("config.json"),
            )
            .expect("read cas config"),
        )
        .expect("parse cas config");
        assert_eq!(
            cfg_doc["process"]["args"],
            json!(["/usr/local/bin/app", "--serve"])
        );
        assert_eq!(cfg_doc["process"]["cwd"], "/opt/app");
        assert_eq!(cfg_doc["process"]["user"]["uid"], 1001);
        let cas_envs = cfg_doc["process"]["env"].as_array().expect("cas env");
        assert!(cas_envs.iter().any(|v| v == "GVISOR_BAKED=yes"));

        let readme = rt
            .exec_handle(&sb_id)
            .expect("exec handle")
            .read_file("/opt/app/README.txt", None)
            .expect("read baked file");
        assert_eq!(readme.data, b"baked-by-gvisor\n");

        rt.destroy(&sb_id).expect("destroy cas sandbox");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    #[test]
    fn gvisor_engine_kit_pooled_net_cpu_pinning_track_a_reattach_and_cross_node_async_checkpoint() {
        use mabox_storage::{
            ArtifactBackend, FilesystemObjectStore, LayerStoreConfig, ObjectArtifactBackend,
        };

        let root = temp_dir("gvisor-engine-kit");
        let base_rootfs = root.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("app")).expect("mkdir app");
        fs::write(base_rootfs.join("app/hello.txt"), b"from-base").expect("write hello");

        // Mock `runsc` supporting `run`, `state`, `checkpoint`, `restore`, `kill`, `delete`.
        let mock_runsc = root.join("mock-runsc.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_runsc,
            r#"#!/bin/sh
set -eu
ROOT=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --root) ROOT="$2"; shift 2 ;;
    --root=*) ROOT="${1#--root=}"; shift ;;
    --platform=*|--network=*|--nvproxy|--nvproxy-docker=*) shift ;;
    *) break ;;
  esac
done
CMD="${1:-}"; shift || true
case "$CMD" in
  run)
    ID=""
    for arg in "$@"; do ID="$arg"; done
    mkdir -p "$ROOT/mock-state/$ID"
    echo "running" > "$ROOT/mock-state/$ID/status"
    ;;
  state)
    ID="$1"
    if [ -f "$ROOT/mock-state/$ID/status" ]; then
      ST="$(cat "$ROOT/mock-state/$ID/status")"
      printf '{"id":"%s","status":"%s","pid":5353}\n' "$ID" "$ST"
    else
      exit 1
    fi
    ;;
  checkpoint)
    IMG=""
    ID=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --image-path) IMG="$2"; shift 2 ;;
        --leave-running) shift ;;
        *) ID="$1"; shift ;;
      esac
    done
    mkdir -p "$IMG"
    echo "gvisor-memory-pages-for-$ID" > "$IMG/pages.img"
    ;;
  restore)
    IMG=""
    ID=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --image-path) IMG="$2"; shift 2 ;;
        --bundle) shift 2 ;;
        --detach) shift ;;
        *) ID="$1"; shift ;;
      esac
    done
    test -f "$IMG/pages.img"
    mkdir -p "$ROOT/mock-state/$ID"
    echo "running" > "$ROOT/mock-state/$ID/status"
    ;;
  delete)
    ID=""
    for arg in "$@"; do ID="$arg"; done
    rm -rf "$ROOT/mock-state/$ID"
    ;;
  *)
    exit 0
    ;;
esac
"#,
        );

        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(root.join("remote-cas")),
        ));
        let store_a = LayerStore::with_backend(
            root.join("node-a-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );
        let store_b = LayerStore::with_backend(
            root.join("node-b-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );

        let make_cfg_a = || {
            let mut cfg = GVisorRuntimeConfig::new(&mock_runsc, &root, root.join("node-a"))
                .with_capacity(4, 4096)
                .with_gpus(2, vec!["gpu0".to_owned(), "gpu1".to_owned()])
                .with_overlayfs(false)
                .with_network_mode(GVisorNetworkMode::Sandbox)
                .with_network_backend(GVisorNetworkBackend::DryRun)
                .with_net_prewarm_slots(2)
                .with_host_preset(HostPreset::AgentDensity)
                .with_pin_physical_cores(true)
                .with_storage(store_a.clone());
            cfg.default_rootfs_dir = Some(base_rootfs.clone());
            cfg
        };

        let mut rt_a = GVisorRuntime::new(make_cfg_a());
        let spec = SandboxSpec {
            image_ref: "python:3.12".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let policy = SandboxPolicy {
            gpu_count: 1,
            ..SandboxPolicy::default()
        };

        let sb1 = SandboxId::new("sb-gv-kit-1").expect("sb1");
        rt_a.launch_with_policy(&sb1, &spec, &policy)
            .expect("launch sb1");

        // 1. Pooled single-table mbx_gv_fw + CPU pinning + cgroup v2 memory.high in OCI config.json!
        let att1 = rt_a.network_attachment(&sb1).expect("net att1");
        assert_eq!(att1.nft_table, "mbx_gv_fw");
        assert_eq!(rt_a.available_gpus(), 1);
        let cfg_json: Value = serde_json::from_slice(
            &fs::read(root.join("node-a/bundles/sb-gv-kit-1/config.json")).expect("read oci cfg"),
        )
        .expect("parse oci cfg");
        assert!(
            cfg_json["linux"]["resources"]["cpu"]["cpus"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "gVisor cpuset.cpus must be set when physical core pinning is enabled"
        );
        assert_eq!(
            cfg_json["linux"]["resources"]["unified"]["memory.high"].as_str(),
            Some("429496729"),
            "AgentDensity preset must set memory.high to 80% of 512 MiB"
        );

        // 1b. Fail-closed egress fencing before pause & unfence on resume (PR #68).
        assert!(!rt_a.is_egress_fenced(&sb1));
        rt_a.pause(&sb1).expect("pause fences egress");
        assert!(rt_a.is_egress_fenced(&sb1));
        assert!(
            root.join("node-a/bundles/sb-gv-kit-1")
                .join(crate::engine_kit::EGRESS_FENCED_MARKER_FILENAME)
                .is_file()
        );
        rt_a.resume(&sb1).expect("resume unfences egress");
        assert!(!rt_a.is_egress_fenced(&sb1));
        assert!(
            !root
                .join("node-a/bundles/sb-gv-kit-1")
                .join(crate::engine_kit::EGRESS_FENCED_MARKER_FILENAME)
                .exists()
        );

        // 2. Async CAS `runsc checkpoint` replicates both `runsc-image` and `rootfs.tar` to remote CAS!
        fs::write(
            root.join("node-a/bundles/sb-gv-kit-1/rootfs/app/checkpointed.txt"),
            b"live-state-v1",
        )
        .expect("write live state");
        let cp = CheckpointRef {
            id: "cp-gv-1".to_owned(),
            source_sandbox: None,
            local_only: false,
            eager_handoff: false,
        };
        rt_a.snapshot(&sb1, &cp).expect("gvisor snapshot");
        assert!(rt_a.flush_async_uploads(Duration::from_secs(5)));

        // 3. Track A 0ms hot-upgrade reattach: preserves live container, GPU reservation & net slot!
        let drain = rt_a.prepare_for_upgrade();
        assert_eq!(drain.detached_for_reattach, vec!["sb-gv-kit-1".to_owned()]);
        drop(rt_a);

        let mut rt_restarted = GVisorRuntime::new(make_cfg_a());
        let reattach = rt_restarted
            .reattach_sandboxes_matching(|_| true)
            .expect("reattach live gvisor");
        assert_eq!(reattach.reattached.len(), 1);
        assert_eq!(reattach.reattached[0].sandbox_id.as_str(), "sb-gv-kit-1");
        assert_eq!(reattach.reattached[0].pid, 5353);
        assert_eq!(
            rt_restarted.available_gpus(),
            1,
            "reattached GPU lease must stay reserved"
        );
        assert_eq!(
            rt_restarted
                .cleanup_orphaned_sandboxes_skipping(&reattach.reattached_ids())
                .expect("cleanup orphans"),
            0
        );

        let sb2 = SandboxId::new("sb-gv-kit-2").expect("sb2");
        rt_restarted
            .launch_with_policy(&sb2, &spec, &policy)
            .expect("launch sb2 on second GPU & net slot");
        let att2 = rt_restarted.network_attachment(&sb2).expect("att2");
        assert_ne!(att1.slot, att2.slot);
        assert_eq!(rt_restarted.available_gpus(), 0);
        rt_restarted.destroy(&sb2).expect("destroy sb2");
        rt_restarted.destroy(&sb1).expect("destroy sb1");

        // 4. Cold peer Node B restores gVisor checkpoint from remote CAS (with ONLY metadata.json,
        //    no local runsc-image or rootfs.tar!).
        let src_meta = root.join("node-a/checkpoints/sb-gv-kit-1/cp-gv-1/metadata.json");
        let dst_meta = root.join("node-b/checkpoints/sb-gv-kit-1/cp-gv-1/metadata.json");
        fs::create_dir_all(dst_meta.parent().expect("parent")).expect("mkdir");
        fs::copy(&src_meta, &dst_meta).expect("copy checkpoint metadata");

        let mut cfg_b = GVisorRuntimeConfig::new(&mock_runsc, &root, root.join("node-b"))
            .with_capacity(4, 4096)
            .with_gpus(1, vec!["gpu0".to_owned()])
            .with_overlayfs(false)
            .with_network_mode(GVisorNetworkMode::Sandbox)
            .with_network_backend(GVisorNetworkBackend::DryRun)
            .with_storage(store_b);
        cfg_b.default_rootfs_dir = Some(base_rootfs);
        let mut rt_b = GVisorRuntime::new(cfg_b);
        let sb_peer = SandboxId::new("sb-gv-peer-restored").expect("sb peer");
        rt_b.restore(
            &sb_peer,
            &CheckpointRef {
                id: "cp-gv-1".to_owned(),
                source_sandbox: Some("sb-gv-kit-1".to_owned()),
                local_only: false,
                eager_handoff: false,
            },
        )
        .expect("cold peer node hydrates runsc-image & rootfs from remote CAS");
        assert_eq!(
            fs::read(root.join("node-b/bundles/sb-gv-peer-restored/rootfs/app/checkpointed.txt"))
                .expect("read restored file"),
            b"live-state-v1"
        );
        rt_b.destroy(&sb_peer).expect("destroy peer");

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn gvisor_archive_upload_and_cas_unpack_block_symlink_escape() {
        let dir = temp_dir("gvisor-symlink-escape-bughunt");
        let rootfs = dir.join("rootfs");
        let outside = dir.join("outside");
        fs::create_dir_all(rootfs.join("workspace")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let outside_victim = outside.join("secret.txt");
        fs::write(&outside_victim, b"HOST-SECRET").unwrap();

        std::os::unix::fs::symlink(&outside, rootfs.join("workspace/esc")).unwrap();
        std::os::unix::fs::symlink(&outside_victim, rootfs.join("workspace/evil")).unwrap();

        let handle = GVisorExecHandle {
            sandbox_id: "sb-gv-escape".to_owned(),
            runsc_bin: PathBuf::from("/bin/false"),
            state_dir: dir.join("state"),
            platform: GVisorPlatform::Ptrace,
            network_mode: GVisorNetworkMode::None,
            nvproxy: false,
            rootfs_dir: rootfs.clone(),
            active_execs: Arc::new(Mutex::new(HashMap::new())),
            vfs_manager: None,
        };

        let mut tar_dir_esc = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_dir_esc);
            let mut hdr = tar::Header::new_gnu();
            let payload = b"PWNED-GVISOR-HOST";
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            b.append_data(&mut hdr, "esc/pwned.txt", &payload[..])
                .unwrap();
            b.finish().unwrap();
        }
        let mut cursor = io::Cursor::new(&tar_dir_esc);
        let res1 = handle.archive_upload("/workspace", false, None, &mut cursor);
        assert!(
            res1.is_err(),
            "gvisor archive_upload must reject tar entry escaping via dir symlink!"
        );
        assert!(
            !outside.join("pwned.txt").exists(),
            "CRITICAL ESCAPE: gvisor archive_upload created file outside sandbox rootfs!"
        );

        let mut tar_leaf_esc = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_leaf_esc);
            let mut hdr = tar::Header::new_gnu();
            let payload = b"OVERWRITTEN";
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            b.append_data(&mut hdr, "evil", &payload[..]).unwrap();
            b.finish().unwrap();
        }
        let mut cursor2 = io::Cursor::new(&tar_leaf_esc);
        let res2 = handle.archive_upload("/workspace", false, None, &mut cursor2);
        assert!(
            res2.is_err(),
            "gvisor archive_upload must reject tar entry escaping via leaf symlink!"
        );
        assert_eq!(
            fs::read(&outside_victim).unwrap(),
            b"HOST-SECRET",
            "CRITICAL ESCAPE: gvisor archive_upload overwrote host file via leaf symlink!"
        );

        let mut tar_cas = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_cas);
            let mut sh = tar::Header::new_gnu();
            sh.set_entry_type(tar::EntryType::Symlink);
            sh.set_size(0);
            sh.set_mode(0o777);
            sh.set_cksum();
            b.append_link(&mut sh, "esc", &outside).unwrap();

            let mut fh = tar::Header::new_gnu();
            let payload = b"CAS-PWN";
            fh.set_size(payload.len() as u64);
            fh.set_mode(0o644);
            fh.set_cksum();
            b.append_data(&mut fh, "esc/cas_pwn.txt", &payload[..])
                .unwrap();
            b.finish().unwrap();
        }
        let cas_tar = dir.join("evil.tar");
        fs::write(&cas_tar, &tar_cas).unwrap();
        let cas_dest = dir.join("cas-dest");
        fs::create_dir_all(&cas_dest).unwrap();
        let res3 = unpack_gvisor_tar_safely(&cas_tar, &cas_dest);
        assert!(
            res3.is_err(),
            "unpack_gvisor_tar_safely must reject symlink escape"
        );
        assert!(
            !outside.join("cas_pwn.txt").exists(),
            "CRITICAL ESCAPE: unpack_gvisor_tar_safely wrote outside dest_dir!"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn gvisor_quarantined_reattach_preserves_fence_and_failed_pause_keeps_quarantine() {
        let dir = temp_dir("gv-quarantine-reattach");
        let base_rootfs = dir.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("etc")).expect("mkdir etc");
        let mock_runsc = dir.join("mock-runsc.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_runsc,
            r#"#!/bin/sh
ROOT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --root=*) ROOT="${1#--root=}"; shift ;;
    --root) ROOT="$2"; shift 2 ;;
    --*) shift ;;
    *) break ;;
  esac
done
CMD="$1"
shift
case "$CMD" in
  run)
    ID=""
    for arg in "$@"; do ID="$arg"; done
    mkdir -p "$ROOT/$ID"
    echo "running" > "$ROOT/$ID/state"
    ;;
  pause)
    echo "injected pause failure" >&2
    exit 1
    ;;
  state)
    ID="$1"
    if [ -f "$ROOT/$ID/state" ]; then
      ST=$(cat "$ROOT/$ID/state")
      printf '{"id":"%s","status":"%s","pid":6161}\n' "$ID" "$ST"
    else
      exit 1
    fi
    ;;
  delete)
    ID=""
    for arg in "$@"; do ID="$arg"; done
    rm -rf "$ROOT/$ID"
    ;;
  *)
    exit 0
    ;;
esac
"#,
        );

        let make_cfg = || {
            let mut cfg = GVisorRuntimeConfig::new(&mock_runsc, &dir, dir.join("state"))
                .with_network_mode(GVisorNetworkMode::Sandbox)
                .with_network_backend(GVisorNetworkBackend::DryRun)
                .with_overlayfs(false);
            cfg.default_rootfs_dir = Some(base_rootfs.clone());
            cfg
        };
        let spec = SandboxSpec {
            image_ref: "python:3.12".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let mut rt = GVisorRuntime::new(make_cfg());
        let sb = SandboxId::new("sb-gv-quar").expect("sb");
        rt.launch_with_policy(&sb, &spec, &SandboxPolicy::default())
            .expect("launch");

        // Explicit quarantine via fence_egress while Running.
        rt.fence_egress(&sb).expect("fence_egress");
        assert!(rt.is_egress_fenced(&sb));
        let marker = dir
            .join("state/bundles/sb-gv-quar")
            .join(crate::engine_kit::EGRESS_FENCED_MARKER_FILENAME);
        assert!(marker.is_file(), "fence_egress must persist marker");

        // Bug #24 regression: failed pause MUST preserve explicit RunningQuarantined fence!
        assert!(rt.pause(&sb).is_err(), "mock runsc pause fails");
        assert!(rt.is_egress_fenced(&sb));
        assert!(marker.is_file());

        // Bug #23 regression: Track A reattach MUST restore RunningQuarantined from marker!
        let _ = rt.prepare_for_upgrade();
        drop(rt);
        let mut rt2 = GVisorRuntime::new(make_cfg());
        let report = rt2.reattach_sandboxes_matching(|_| true).expect("reattach");
        assert_eq!(report.reattached.len(), 1);
        assert_eq!(report.reattached[0].state, SandboxState::Running);
        assert!(
            rt2.is_egress_fenced(&sb),
            "Track A reattach MUST preserve egress quarantine on Running gVisor container"
        );
        rt2.resume(&sb).expect("idempotent resume on running");
        assert!(rt2.is_egress_fenced(&sb));

        rt2.destroy(&sb).expect("destroy");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn write_gpu_mock_runsc(
        root: &Path,
        runsc_log: &Path,
        fail_checkpoint_flag: Option<&Path>,
        pid: u32,
    ) -> PathBuf {
        let script_path = root.join(format!("mock-gpu-runsc-{pid}.sh"));
        let fail_cp_check = fail_checkpoint_flag.map_or_else(String::new, |p| {
            format!(
                "if [ -f '{}' ]; then echo 'injected runsc checkpoint failure' >&2; exit 1; fi\n",
                p.display()
            )
        });
        let script = format!(
            r#"#!/bin/sh
set -eu
ROOT=""
echo "runsc $*" >> '{log}'
while [ "$#" -gt 0 ]; do
  case "$1" in
    --root) ROOT="$2"; shift 2 ;;
    --root=*) ROOT="${{1#--root=}}"; shift ;;
    --platform=*|--network=*|--nvproxy|--nvproxy-docker=*) shift ;;
    *) break ;;
  esac
done
CMD="${{1:-}}"; shift || true
case "$CMD" in
  run)
    ID=""
    for arg in "$@"; do ID="$arg"; done
    mkdir -p "$ROOT/mock-state/$ID"
    echo "running" > "$ROOT/mock-state/$ID/status"
    ;;
  pause)
    ID="$1"
    mkdir -p "$ROOT/mock-state/$ID"
    echo "paused" > "$ROOT/mock-state/$ID/status"
    ;;
  resume)
    ID="$1"
    mkdir -p "$ROOT/mock-state/$ID"
    echo "running" > "$ROOT/mock-state/$ID/status"
    ;;
  state)
    ID="$1"
    if [ -f "$ROOT/mock-state/$ID/status" ]; then
      ST="$(cat "$ROOT/mock-state/$ID/status")"
      printf '{{"id":"%s","status":"%s","pid":{pid}}}\n' "$ID" "$ST"
    else
      exit 1
    fi
    ;;
  checkpoint)
    {fail_cp_check}IMG=""
    ID=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --image-path) IMG="$2"; shift 2 ;;
        --leave-running) shift ;;
        *) ID="$1"; shift ;;
      esac
    done
    mkdir -p "$IMG"
    echo "gvisor-gpu-ram-and-vram-pages-for-$ID" > "$IMG/pages.img"
    ;;
  restore)
    IMG=""
    ID=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --image-path) IMG="$2"; shift 2 ;;
        --bundle) shift 2 ;;
        --detach) shift ;;
        *) ID="$1"; shift ;;
      esac
    done
    test -f "$IMG/pages.img"
    mkdir -p "$ROOT/mock-state/$ID"
    echo "running" > "$ROOT/mock-state/$ID/status"
    ;;
  exec)
    echo "gpu-exec-ok"
    ;;
  delete)
    ID=""
    for arg in "$@"; do ID="$arg"; done
    rm -rf "$ROOT/mock-state/$ID"
    ;;
  *)
    exit 0
    ;;
esac
"#,
            log = runsc_log.display(),
            pid = pid,
            fail_cp_check = fail_cp_check,
        );
        crate::test_script_util::write_executable_test_script(&script_path, script);
        script_path
    }

    #[cfg(unix)]
    fn write_mock_cuda_checkpoint(
        root: &Path,
        name: &str,
        cuda_log: &Path,
        fail_action: Option<&str>,
    ) -> PathBuf {
        let bin_path = root.join(name);
        let fail_case = fail_action.map_or_else(String::new, |act| {
            format!(
                "if [ \"$ACTION\" = \"{act}\" ]; then echo 'injected cuda-checkpoint {act} failure' >&2; exit 1; fi\n"
            )
        });
        let script = format!(
            r#"#!/bin/sh
set -eu
echo "cuda-checkpoint $*" >> '{log}'
ACTION=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --action) ACTION="$2"; shift 2 ;;
    --action=*) ACTION="${{1#--action=}}"; shift ;;
    *) shift ;;
  esac
done
{fail_case}exit 0
"#,
            log = cuda_log.display(),
            fail_case = fail_case,
        );
        crate::test_script_util::write_executable_test_script(&bin_path, script);
        bin_path
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    #[test]
    fn gvisor_gpu_cuda_checkpoint_scale_to_zero_slot_reuse_and_cross_slot_restore() {
        use mabox_storage::{
            ArtifactBackend, FilesystemObjectStore, LayerStoreConfig, ObjectArtifactBackend,
        };

        let root = temp_dir("gv-gpu-scale-to-zero");
        let base_rootfs = root.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("workspace")).expect("mkdir workspace");
        fs::write(base_rootfs.join("workspace/base.txt"), b"pytorch").expect("write base");

        let runsc_log_a = root.join("runsc-a.log");
        let cuda_log_a = root.join("cuda-a.log");
        let mock_runsc_a = write_gpu_mock_runsc(&root, &runsc_log_a, None, 7701);
        let mock_cuda_a = write_mock_cuda_checkpoint(&root, "cuda-cp-a.sh", &cuda_log_a, None);

        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(root.join("remote-cas")),
        ));
        let store_a = LayerStore::with_backend(
            root.join("node-a-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );
        let store_b = LayerStore::with_backend(
            root.join("node-b-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );

        let mut cfg_a = GVisorRuntimeConfig::new(&mock_runsc_a, &root, root.join("node-a"))
            .with_capacity(4, 8192)
            .with_gpus(1, vec!["gpu-0".to_owned()])
            .with_cuda_checkpoint(&mock_cuda_a, "8.9", "550.54.15", 24_576)
            .with_overlayfs(false)
            .with_network_mode(GVisorNetworkMode::Sandbox)
            .with_network_backend(GVisorNetworkBackend::DryRun)
            .with_storage(store_a);
        cfg_a.default_rootfs_dir = Some(base_rootfs.clone());
        let mut rt_a = GVisorRuntime::new(cfg_a);

        let spec = SandboxSpec {
            image_ref: "nvcr.io/nvidia/pytorch:24.04".to_owned(),
            vcpu_count: 2,
            memory_mib: 2048,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let gpu_policy = SandboxPolicy {
            gpu_count: 1,
            ..SandboxPolicy::default()
        };

        // 1. Launch sb1 -> consumes sole physical GPU `gpu-0`.
        let sb1 = SandboxId::new("sb-gpu-1").expect("sb1");
        let sb2 = SandboxId::new("sb-gpu-2").expect("sb2");
        rt_a.launch_with_policy(&sb1, &spec, &gpu_policy)
            .expect("launch sb1");
        assert_eq!(rt_a.available_gpus(), 0);
        assert_eq!(rt_a.sandbox_allocated_gpus(&sb1), vec!["gpu-0".to_owned()]);
        assert!(matches!(
            rt_a.launch_with_policy(&sb2, &spec, &gpu_policy),
            Err(GVisorRuntimeError::GpuUnavailable { .. })
        ));
        rt_a.exec_handle(&sb1)
            .expect("handle sb1")
            .write_file(
                "/workspace/vram_tag.txt",
                b"weights-loaded".to_vec(),
                None,
                true,
            )
            .expect("write state");

        // 2. Pause + snapshot sb1 -> TRUE GPU SCALE-TO-ZERO: physical `gpu-0` is IMMEDIATELY freed!
        rt_a.pause(&sb1).expect("pause sb1");
        let cp = CheckpointRef {
            id: "cp-gpu-1".to_owned(),
            source_sandbox: Some(sb1.as_str().to_owned()),
            local_only: false,
            eager_handoff: false,
        };
        rt_a.snapshot(&sb1, &cp).expect("snapshot sb1");
        assert_eq!(
            rt_a.available_gpus(),
            1,
            "Paused GPU sandbox MUST hold zero physical GPU slots"
        );
        assert!(rt_a.is_paused_gpu_released(&sb1));
        assert_eq!(rt_a.sandbox_allocated_gpus(&sb1), Vec::<String>::new());

        // 3. Another tenant/sandbox sb2 IMMEDIATELY acquires the exact same physical GPU `gpu-0`!
        rt_a.launch_with_policy(&sb2, &spec, &gpu_policy)
            .expect("sb2 acquires released gpu-0 while sb1 is paused");
        assert_eq!(rt_a.available_gpus(), 0);
        assert_eq!(rt_a.sandbox_allocated_gpus(&sb2), vec!["gpu-0".to_owned()]);

        // 4. Verify durable CheckpointManifest in LayerStore carries GPU compat fingerprint.
        let manifest = rt_a
            .storage()
            .load_checkpoint(sb1.as_str(), "cp-gpu-1")
            .expect("load gpu checkpoint manifest");
        let compat = manifest
            .runtime_compat
            .as_ref()
            .expect("runtime_compat recorded on manifest");
        assert_eq!(compat.gpu_arch.as_deref(), Some("sm_89"));
        assert_eq!(compat.gpu_driver_major, Some(550));
        assert_eq!(compat.gpu_driver_minor, Some(54));
        assert_eq!(compat.gpu_vram_mib, Some(24_576));
        assert_eq!(compat.gpu_count, Some(1));
        assert!(rt_a.flush_async_uploads(Duration::from_secs(5)));

        // Verify exact lock -> checkpoint order on Node A.
        let cuda_a = fs::read_to_string(&cuda_log_a).expect("read cuda a log");
        let lock_pos = cuda_a
            .find("--action lock --pid 7701")
            .expect("lock invoked");
        let cp_pos = cuda_a
            .find("--action checkpoint --pid 7701")
            .expect("checkpoint invoked");
        assert!(lock_pos < cp_pos, "lock MUST precede checkpoint");

        // While sb2 holds gpu-0, waking sb1 on Node A fails closed without dropping evicted record.
        assert!(matches!(
            rt_a.resume(&sb1),
            Err(GVisorRuntimeError::GpuCompatMismatch(_))
        ));
        assert!(rt_a.is_paused_gpu_released(&sb1));

        // 5. Cold peer Node B (ZERO local checkpoint files!) restores sb1 onto DIFFERENT GPU slot `gpu-b`.
        let runsc_log_b = root.join("runsc-b.log");
        let cuda_log_b = root.join("cuda-b.log");
        let mock_runsc_b = write_gpu_mock_runsc(&root, &runsc_log_b, None, 8802);
        let mock_cuda_b = write_mock_cuda_checkpoint(&root, "cuda-cp-b.sh", &cuda_log_b, None);
        let mut cfg_b = GVisorRuntimeConfig::new(&mock_runsc_b, &root, root.join("node-b"))
            .with_capacity(8, 16_384)
            .with_gpus(2, vec!["gpu-a".to_owned(), "gpu-b".to_owned()])
            .with_cuda_checkpoint(&mock_cuda_b, "sm_89", "550.90.07", 24_576)
            .with_overlayfs(false)
            .with_network_mode(GVisorNetworkMode::Sandbox)
            .with_network_backend(GVisorNetworkBackend::DryRun)
            .with_storage(store_b);
        cfg_b.default_rootfs_dir = Some(base_rootfs);
        let mut rt_b = GVisorRuntime::new(cfg_b);

        // Occupy `gpu-a` so restore MUST map `gpu-0 -> gpu-b`!
        let sb_busy = SandboxId::new("sb-busy-a").expect("busy");
        rt_b.launch_with_policy(&sb_busy, &spec, &gpu_policy)
            .expect("occupy gpu-a");
        assert_eq!(
            rt_b.sandbox_allocated_gpus(&sb_busy),
            vec!["gpu-a".to_owned()]
        );

        let sb_restored = SandboxId::new("sb-gpu-1-restored").expect("restored");
        rt_b.restore_with_policy(&sb_restored, &cp, &gpu_policy)
            .expect("cross-node GPU restore onto different physical GPU slot");
        assert_eq!(rt_b.available_gpus(), 0);
        assert_eq!(
            rt_b.sandbox_allocated_gpus(&sb_restored),
            vec!["gpu-b".to_owned()]
        );
        let restored_cfg: Value = serde_json::from_slice(
            &fs::read(root.join("node-b/bundles/sb-gpu-1-restored/config.json"))
                .expect("read restored config"),
        )
        .expect("parse restored config");
        let env_list = restored_cfg["process"]["env"]
            .as_array()
            .expect("env array");
        assert!(
            env_list.iter().any(|v| v == "NVIDIA_VISIBLE_DEVICES=gpu-b"),
            "restored container MUST bind the newly allocated physical GPU slot"
        );
        let restored_file = rt_b
            .exec_handle(&sb_restored)
            .expect("handle restored")
            .read_file("/workspace/vram_tag.txt", None)
            .expect("read restored tag");
        assert_eq!(restored_file.data, b"weights-loaded");

        // Verify exact `restore --device-map gpu-0=gpu-b` -> `unlock` order on Node B.
        let cuda_b = fs::read_to_string(&cuda_log_b).expect("read cuda b log");
        let restore_pos = cuda_b
            .find("--action restore --pid 8802 --device-map gpu-0=gpu-b")
            .expect("cuda-checkpoint restore with device-map invoked");
        let unlock_pos = cuda_b
            .find("--action unlock --pid 8802")
            .expect("cuda-checkpoint unlock invoked");
        assert!(restore_pos < unlock_pos, "restore MUST precede unlock");

        // 6. On Node A, once sb2 exits, same-node `resume(&sb1)` wakes sb1 back onto `gpu-0`,
        //    and destroying a paused-evicted sandbox never double-releases slots.
        rt_a.destroy(&sb2).expect("destroy sb2");
        assert_eq!(rt_a.available_gpus(), 1);
        rt_a.resume(&sb1)
            .expect("wake paused-evicted sb1 onto gpu-0");
        assert_eq!(rt_a.available_gpus(), 0);
        assert!(!rt_a.is_paused_gpu_released(&sb1));
        rt_a.destroy(&sb1).expect("destroy woken sb1");
        assert_eq!(rt_a.available_gpus(), 1);

        rt_b.destroy(&sb_restored).expect("destroy restored");
        rt_b.destroy(&sb_busy).expect("destroy busy");
        assert_eq!(rt_b.available_gpus(), 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    #[test]
    fn gvisor_gpu_cuda_checkpoint_mid_transition_failures_rollback_cleanly_and_preserve_quarantine()
    {
        let root = temp_dir("gv-gpu-rollback");
        let base_rootfs = root.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("workspace")).expect("mkdir workspace");

        let spec = SandboxSpec {
            image_ref: "nvcr.io/nvidia/pytorch:24.04".to_owned(),
            vcpu_count: 1,
            memory_mib: 1024,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let gpu_policy = SandboxPolicy {
            gpu_count: 1,
            ..SandboxPolicy::default()
        };

        // Subtest A: `cuda-checkpoint --action checkpoint` fails mid-transition after `--action lock`.
        let runsc_log_a = root.join("runsc-a.log");
        let cuda_log_a = root.join("cuda-a.log");
        let mock_runsc_a = write_gpu_mock_runsc(&root, &runsc_log_a, None, 9101);
        let mock_cuda_fail_cp =
            write_mock_cuda_checkpoint(&root, "cuda-fail-cp.sh", &cuda_log_a, Some("checkpoint"));
        let mut cfg_a = GVisorRuntimeConfig::new(&mock_runsc_a, &root, root.join("state-a"))
            .with_capacity(2, 4096)
            .with_gpus(1, vec!["gpu-0".to_owned()])
            .with_cuda_checkpoint(&mock_cuda_fail_cp, "sm_89", "550.54.15", 24_576)
            .with_overlayfs(false)
            .with_network_mode(GVisorNetworkMode::Sandbox)
            .with_network_backend(GVisorNetworkBackend::DryRun);
        cfg_a.default_rootfs_dir = Some(base_rootfs.clone());
        let mut rt_a = GVisorRuntime::new(cfg_a);

        let sb_a = SandboxId::new("sb-gpu-rb-a").expect("sb_a");
        rt_a.launch_with_policy(&sb_a, &spec, &gpu_policy)
            .expect("launch sb_a");
        assert_eq!(rt_a.available_gpus(), 0);
        assert!(matches!(
            rt_a.pause(&sb_a),
            Err(GVisorRuntimeError::CudaCheckpoint(_))
        ));
        assert_eq!(
            rt_a.available_gpus(),
            0,
            "failed pause MUST retain physical GPU slot"
        );
        assert!(!rt_a.is_paused_gpu_released(&sb_a));
        assert!(
            !rt_a.is_egress_fenced(&sb_a),
            "unquarantined sandbox MUST be unfenced after failed pause rollback"
        );
        let log_a = fs::read_to_string(&cuda_log_a).expect("read cuda log a");
        let p_lock = log_a.find("--action lock --pid 9101").expect("lock called");
        let p_cp = log_a
            .find("--action checkpoint --pid 9101")
            .expect("checkpoint called");
        let p_unlock = log_a
            .find("--action unlock --pid 9101")
            .expect("unlock rollback called");
        assert!(p_lock < p_cp && p_cp < p_unlock);
        rt_a.destroy(&sb_a).expect("destroy sb_a");
        assert_eq!(rt_a.available_gpus(), 1);

        // Subtest B: `runsc checkpoint` fails AFTER CUDA lock+checkpoint+runsc pause,
        // while sandbox had pre-existing egress quarantine (`INV-SEC4`).
        let runsc_log_b = root.join("runsc-b.log");
        let cuda_log_b = root.join("cuda-b.log");
        let fail_flag = root.join("fail-runsc-checkpoint");
        fs::write(&fail_flag, b"fail").expect("write fail flag");
        let mock_runsc_b = write_gpu_mock_runsc(&root, &runsc_log_b, Some(&fail_flag), 9202);
        let mock_cuda_ok = write_mock_cuda_checkpoint(&root, "cuda-ok.sh", &cuda_log_b, None);
        let mut cfg_b = GVisorRuntimeConfig::new(&mock_runsc_b, &root, root.join("state-b"))
            .with_capacity(2, 4096)
            .with_gpus(1, vec!["gpu-0".to_owned()])
            .with_cuda_checkpoint(&mock_cuda_ok, "sm_89", "550.54.15", 24_576)
            .with_overlayfs(false)
            .with_network_mode(GVisorNetworkMode::Sandbox)
            .with_network_backend(GVisorNetworkBackend::DryRun);
        cfg_b.default_rootfs_dir = Some(base_rootfs);
        let mut rt_b = GVisorRuntime::new(cfg_b);

        let sb_b = SandboxId::new("sb-gpu-rb-b").expect("sb_b");
        rt_b.launch_with_policy(&sb_b, &spec, &gpu_policy)
            .expect("launch sb_b");
        // Apply explicit quarantine before pause (`INV-SEC4`).
        rt_b.fence_egress(&sb_b).expect("quarantine sb_b");
        assert!(rt_b.is_egress_fenced(&sb_b));

        rt_b.pause(&sb_b).expect("phase 1+2 pause succeeds");
        let cp = CheckpointRef {
            id: "cp-fail".to_owned(),
            source_sandbox: Some(sb_b.as_str().to_owned()),
            local_only: false,
            eager_handoff: false,
        };
        assert!(matches!(
            rt_b.snapshot(&sb_b, &cp),
            Err(GVisorRuntimeError::CommandFailed {
                operation: "snapshot",
                ..
            })
        ));
        assert_eq!(
            rt_b.available_gpus(),
            0,
            "failed runsc checkpoint MUST retain physical GPU slot"
        );
        assert!(!rt_b.is_paused_gpu_released(&sb_b));
        assert!(
            rt_b.is_egress_fenced(&sb_b),
            "INV-SEC4: failed GPU checkpoint rollback MUST preserve pre-existing quarantine"
        );
        // Matches NodeAgent::pause error recovery calling `runtime.resume(&sb_b)`:
        // must succeed as a no-op and STILL preserve quarantine!
        rt_b.resume(&sb_b)
            .expect("idempotent resume after rollback");
        assert!(rt_b.is_egress_fenced(&sb_b));

        let runsc_b = fs::read_to_string(&runsc_log_b).expect("read runsc log b");
        assert!(
            runsc_b.contains("resume sb-gpu-rb-b"),
            "rollback MUST resume paused runsc container"
        );
        let cuda_b = fs::read_to_string(&cuda_log_b).expect("read cuda log b");
        let p_cp_b = cuda_b
            .find("--action checkpoint --pid 9202")
            .expect("checkpoint");
        let p_res_b = cuda_b
            .find("--action restore --pid 9202")
            .expect("restore rollback");
        let p_unl_b = cuda_b
            .find("--action unlock --pid 9202")
            .expect("unlock rollback");
        assert!(
            p_cp_b < p_res_b && p_res_b < p_unl_b,
            "rollback MUST run restore then unlock after failed runsc checkpoint"
        );

        rt_b.destroy(&sb_b).expect("destroy sb_b");
        assert_eq!(rt_b.available_gpus(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    #[test]
    fn gvisor_gpu_checkpoint_restore_fails_closed_on_incompat_arch_vram_driver_cap_and_cuda_error()
    {
        use mabox_storage::{
            ArtifactBackend, FilesystemObjectStore, LayerStoreConfig, ObjectArtifactBackend,
        };

        struct RejectCase<'a> {
            label: &'a str,
            bin: Option<&'a Path>,
            arch: &'a str,
            driver: &'a str,
            vram: u32,
            expected_msg: &'a str,
        }

        let root = temp_dir("gv-gpu-compat-fence");
        let base_rootfs = root.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("workspace")).expect("mkdir workspace");

        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(root.join("remote-cas")),
        ));
        let make_store = |name: &str| {
            LayerStore::with_backend(
                root.join(name),
                LayerStoreConfig::default(),
                Arc::clone(&remote),
            )
        };

        let runsc_log = root.join("runsc.log");
        let cuda_log = root.join("cuda.log");
        let mock_runsc = write_gpu_mock_runsc(&root, &runsc_log, None, 9303);
        let mock_cuda_ok = write_mock_cuda_checkpoint(&root, "cuda-ok.sh", &cuda_log, None);
        let mock_cuda_fail_restore =
            write_mock_cuda_checkpoint(&root, "cuda-fail-restore.sh", &cuda_log, Some("restore"));

        // Source node: H100 (`sm_90`, driver `550.54.15`, `81920 MiB`).
        let mut src_cfg = GVisorRuntimeConfig::new(&mock_runsc, &root, root.join("src-h100"))
            .with_capacity(4, 8192)
            .with_gpus(1, vec!["gpu-h100".to_owned()])
            .with_cuda_checkpoint(&mock_cuda_ok, "sm_90", "550.54.15", 81_920)
            .with_overlayfs(false)
            .with_storage(make_store("cas-src"));
        src_cfg.default_rootfs_dir = Some(base_rootfs.clone());
        let mut rt_src = GVisorRuntime::new(src_cfg);

        let spec = SandboxSpec {
            image_ref: "nvcr.io/nvidia/pytorch:24.04".to_owned(),
            vcpu_count: 1,
            memory_mib: 1024,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let gpu_policy = SandboxPolicy {
            gpu_count: 1,
            ..SandboxPolicy::default()
        };
        let sb_src = SandboxId::new("sb-h100").expect("sb_src");
        rt_src
            .launch_with_policy(&sb_src, &spec, &gpu_policy)
            .expect("launch h100");
        rt_src.pause(&sb_src).expect("pause h100");
        let cp = CheckpointRef {
            id: "cp-h100".to_owned(),
            source_sandbox: Some(sb_src.as_str().to_owned()),
            local_only: false,
            eager_handoff: false,
        };
        rt_src.snapshot(&sb_src, &cp).expect("snapshot h100");
        assert!(rt_src.flush_async_uploads(Duration::from_secs(5)));

        let cases = [
            RejectCase {
                label: "wrong-arch-a100",
                bin: Some(&mock_cuda_ok),
                arch: "sm_80",
                driver: "550.54.15",
                vram: 81_920,
                expected_msg: "GPU architecture mismatch",
            },
            RejectCase {
                label: "low-vram",
                bin: Some(&mock_cuda_ok),
                arch: "sm_90",
                driver: "550.54.15",
                vram: 24_576,
                expected_msg: "VRAM is insufficient",
            },
            RejectCase {
                label: "older-driver-minor",
                bin: Some(&mock_cuda_ok),
                arch: "sm_90",
                driver: "550.40.07",
                vram: 81_920,
                expected_msg: "older than checkpoint driver",
            },
            RejectCase {
                label: "driver-below-550",
                bin: Some(&mock_cuda_ok),
                arch: "sm_90",
                driver: "535.129.03",
                vram: 81_920,
                expected_msg: "GpuMemoryCheckpoint",
            },
            RejectCase {
                label: "no-cuda-checkpoint-bin",
                bin: None,
                arch: "sm_90",
                driver: "550.54.15",
                vram: 81_920,
                expected_msg: "GpuMemoryCheckpoint",
            },
        ];

        for case in &cases {
            let RejectCase {
                label,
                bin,
                arch,
                driver,
                vram,
                expected_msg,
            } = case;
            let mut cfg = GVisorRuntimeConfig::new(&mock_runsc, &root, root.join(label))
                .with_capacity(4, 8192)
                .with_gpus(1, vec!["gpu-0".to_owned()])
                .with_overlayfs(false)
                .with_storage(make_store(&format!("cas-{label}")));
            if let Some(cuda_bin) = bin {
                cfg = cfg.with_cuda_checkpoint(cuda_bin, *arch, *driver, *vram);
            } else {
                cfg.gpu_arch = Some((*arch).to_owned());
                cfg.cuda_driver_version = Some((*driver).to_owned());
                cfg.gpu_vram_mib = *vram;
            }
            let mut rt_dst = GVisorRuntime::new(cfg);
            let target_id = SandboxId::new(format!("sb-dst-{label}")).expect("target id");
            let err = rt_dst
                .restore_with_policy(&target_id, &cp, &gpu_policy)
                .expect_err("incompatible GPU node MUST fail closed");
            assert!(
                matches!(err, GVisorRuntimeError::GpuCompatMismatch(_)),
                "case {label}: expected GpuCompatMismatch, got {err:?}"
            );
            assert!(
                err.to_string().contains(expected_msg),
                "case {label}: expected error containing {expected_msg:?}, got {err}"
            );
            assert_eq!(
                rt_dst.available_gpus(),
                1,
                "case {label}: rejected restore MUST leak zero GPU slots"
            );
        }

        // Failure DURING `cuda-checkpoint --action restore` MUST tear down container & release GPU slot!
        let mut fail_cfg = GVisorRuntimeConfig::new(&mock_runsc, &root, root.join("dst-cuda-fail"))
            .with_capacity(4, 8192)
            .with_gpus(1, vec!["gpu-0".to_owned()])
            .with_cuda_checkpoint(&mock_cuda_fail_restore, "sm_90", "550.54.15", 81_920)
            .with_overlayfs(false)
            .with_storage(make_store("cas-dst-cuda-fail"));
        fail_cfg.default_rootfs_dir = Some(base_rootfs);
        let mut rt_fail = GVisorRuntime::new(fail_cfg);
        let fail_id = SandboxId::new("sb-cuda-restore-fail").expect("fail id");
        let err = rt_fail
            .restore_with_policy(&fail_id, &cp, &gpu_policy)
            .expect_err("cuda-checkpoint restore error must fail closed");
        assert!(matches!(err, GVisorRuntimeError::CudaCheckpoint(_)));
        assert_eq!(
            rt_fail.available_gpus(),
            1,
            "failed cuda-checkpoint restore MUST release newly allocated GPU slot immediately"
        );

        rt_src.destroy(&sb_src).expect("destroy evicted sb_src");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    #[test]
    fn gvisor_gpu_golden_snapshot_build_releases_gpu_and_fast_restores_replica() {
        let root = temp_dir("gv-gpu-golden");
        let runsc_log = root.join("runsc-golden.log");
        let cuda_log = root.join("cuda-golden.log");
        let mock_runsc = write_gpu_mock_runsc(&root, &runsc_log, None, 9404);
        let mock_cuda = write_mock_cuda_checkpoint(&root, "cuda-golden.sh", &cuda_log, None);

        let base_rootfs = root.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("opt/vllm")).expect("mkdir vllm");
        fs::write(base_rootfs.join("opt/vllm/model.cfg"), b"llama3-8b\n").expect("write cfg");

        let mut cfg = GVisorRuntimeConfig::new(&mock_runsc, &root, root.join("state"))
            .with_capacity(4, 8192)
            .with_gpus(1, vec!["gpu-h100-0".to_owned()])
            .with_cuda_checkpoint(&mock_cuda, "9.0", "550.54.15", 81_920)
            .with_overlayfs(false);
        cfg.default_rootfs_dir = Some(base_rootfs.clone());
        let mut rt = GVisorRuntime::new(cfg);

        let tmpl_spec = TemplateSpec {
            base_image: base_rootfs.display().to_string(),
            base_template_id: None,
            isolation_class: None,
            steps: vec![
                mabox_control::TemplateBuildStep::StartCmd {
                    args: vec![
                        "python".to_owned(),
                        "-m".to_owned(),
                        "vllm.entrypoints.openai.api_server".to_owned(),
                    ],
                    cwd: Some("/opt/vllm".to_owned()),
                },
                mabox_control::TemplateBuildStep::ReadyCmd {
                    cmd: "curl -sf http://127.0.0.1:8000/health".to_owned(),
                    timeout_ms: Some(30_000),
                },
            ],
            vcpu_count: 2,
            memory_mib: 4096,
            gpu_count: 1,
            dockerfile: None,
            disk_size_mib: None,
            arch: OciPlatform::host_linux().architecture,
            pool: "gpu-h100".to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: None,
            bake_snapshot: true,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
        };

        let outcome = rt
            .build_template("acme", "vllm-llama3", 1, &tmpl_spec)
            .expect("build GPU golden snapshot template");
        let golden_ref = outcome
            .golden_snapshot
            .as_ref()
            .expect("golden_snapshot published");
        assert!(outcome.compat_class_id.is_some());
        assert_eq!(outcome.golden_vcpu_count, Some(2));
        assert_eq!(outcome.golden_memory_mib, Some(4096));
        assert_eq!(outcome.golden_tap_enabled, Some(false));
        let golden_gpu = outcome
            .golden_gpu_compat
            .as_ref()
            .expect("golden_gpu_compat populated");
        assert_eq!(golden_gpu.gpu_arch, "sm_90");
        assert_eq!(golden_gpu.driver_major, 550);
        assert_eq!(golden_gpu.driver_minor, 54);
        assert_eq!(golden_gpu.vram_mib, 81_920);
        assert_eq!(golden_gpu.gpu_count, 1);

        // Build container's GPU slot MUST be completely released after baking!
        assert_eq!(
            rt.available_gpus(),
            1,
            "GPU golden snapshot build MUST release build GPU slot"
        );

        // Fast-restore a replica directly from the published GPU Golden Snapshot!
        let replica = SandboxId::new("sb-vllm-replica-1").expect("replica");
        let gpu_policy = SandboxPolicy {
            gpu_count: 1,
            ..SandboxPolicy::default()
        };
        rt.restore_with_policy(
            &replica,
            &CheckpointRef {
                id: golden_ref.checkpoint_id.clone(),
                source_sandbox: Some(golden_ref.source_sandbox.clone()),
                local_only: false,
                eager_handoff: false,
            },
            &gpu_policy,
        )
        .expect("fast-restore replica from GPU golden snapshot");
        assert_eq!(rt.available_gpus(), 0);
        let cfg_file = rt
            .exec_handle(&replica)
            .expect("handle replica")
            .read_file("/opt/vllm/model.cfg", None)
            .expect("read model cfg");
        assert_eq!(cfg_file.data, b"llama3-8b\n");
        rt.destroy(&replica).expect("destroy replica");
        assert_eq!(rt.available_gpus(), 1);

        let cuda_log_text = fs::read_to_string(&cuda_log).expect("read cuda golden log");
        assert!(cuda_log_text.contains("--action lock --pid 9404"));
        assert!(cuda_log_text.contains("--action checkpoint --pid 9404"));
        assert!(cuda_log_text.contains("--action restore --pid 9404"));
        assert!(cuda_log_text.contains("--action unlock --pid 9404"));

        // Building a GPU golden snapshot without `cuda-checkpoint` MUST fail closed!
        let no_cuda_cfg = GVisorRuntimeConfig::new(&mock_runsc, &root, root.join("state-no-cuda"))
            .with_capacity(4, 8192)
            .with_gpus(1, vec!["gpu-0".to_owned()])
            .with_overlayfs(false);
        let mut rt_no_cuda = GVisorRuntime::new(no_cuda_cfg);
        assert!(matches!(
            rt_no_cuda.build_template("acme", "vllm-no-cuda", 1, &tmpl_spec),
            Err(GVisorRuntimeError::GpuUnavailable { .. })
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn runsc_erofs_probe_parser_detects_supported_and_legacy_versions() {
        let modern = parse_runsc_erofs_probe(
            "runsc version release-20250115.0\nspec: 1.1.0-rc.1\n",
            "Usage: runsc [flags] command\n  -overlay2 string\n",
        );
        assert!(modern.supported);
        assert!(modern.overlay2_supported);
        assert_eq!(
            modern.runsc_version.as_deref(),
            Some("runsc version release-20250115.0")
        );

        let legacy = parse_runsc_erofs_probe(
            "runsc version release-20220101.0\n",
            "Usage: runsc [flags] command\n",
        );
        assert!(!legacy.supported);
        assert!(!legacy.overlay2_supported);

        let explicit = parse_runsc_erofs_probe("", "supports erofs rootfs annotations\n");
        assert!(explicit.supported);

        let disabled =
            parse_runsc_erofs_probe("runsc version release-20250115.0\n", "no-erofs mode\n");
        assert!(!disabled.supported);
    }

    #[test]
    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    fn gvisor_native_erofs_launches_with_nvproxy_overlay2_explicit_mounts_checkpoint_restore_and_lazy_chunk_backing()
     {
        use mabox_control::{MountKind, MountSpec, MountWriteMode};
        use mabox_storage::{
            ArtifactBackend, FilesystemObjectStore, LayerStoreConfig, ObjectArtifactBackend,
        };

        let dir = temp_dir("erofs-p0-e2e");
        let src_rootfs = dir.join("src-rootfs");
        fs::create_dir_all(src_rootfs.join("bin")).expect("mkdir bin");
        fs::create_dir_all(src_rootfs.join("usr/lib/python")).expect("mkdir py");
        fs::write(src_rootfs.join("bin/sh"), b"#!/bin/sh\n").expect("write sh");
        // Write >512 KiB so the `.erofs` image spans multiple 256 KiB zstd chunks.
        let weights: Vec<u8> = (0..540_000_u32).map(|i| ((i * 17) % 251) as u8).collect();
        fs::write(src_rootfs.join("usr/lib/python/torch_stub.bin"), &weights).expect("write");

        let erofs_img = dir.join("torch.erofs");
        let packed = pack_erofs_rootfs(&src_rootfs, &erofs_img, &ErofsPackOptions::default())
            .expect("pack erofs");

        // Publish `.erofs` + 256 KiB RootfsChunkIndex from Node 1 to shared remote OSS.
        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(dir.join("remote-oss")),
        ));
        let store_node1 = LayerStore::with_backend(
            dir.join("node1-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_rootfs_chunk_min_bytes(4096);
        let blob_ref = store_node1.put_file(&erofs_img).expect("put erofs CAS");
        assert_eq!(blob_ref.digest.as_str(), packed.sha256);
        let chunk_idx = store_node1
            .build_and_publish_rootfs_chunk_index(&blob_ref.digest)
            .expect("publish chunk index")
            .expect("chunk index created");
        assert!(chunk_idx.chunk_index.chunks.len() >= 2);

        // Mock modern `runsc` advertising release-20250115.0 + --overlay2 & recording invocations.
        let runsc_log = dir.join("runsc-modern.log");
        let mock_modern = dir.join("mock-runsc-modern.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_modern,
            format!(
                r#"#!/bin/sh
set -eu
for a in "$@"; do
  case "$a" in
    --version) echo "runsc version release-20250115.0"; exit 0 ;;
    --help) echo "Usage: runsc --overlay2=root:self (erofs supported)"; exit 0 ;;
  esac
done
echo "INVOCATION: $*" >> '{}'
for a in "$@"; do
  case "$a" in
    checkpoint)
      PREV=""
      for x in "$@"; do
        if [ "$PREV" = "--image-path" ]; then
          mkdir -p "$x"
          printf 'MOCK_CHECKPOINT_STATE' > "$x/checkpoint.img"
        fi
        PREV="$x"
      done
      exit 0
      ;;
  esac
done
exit 0
"#,
                runsc_log.display()
            ),
        );

        // Cold Node 2 has NO local copy of the `.erofs` blob — hydrates lazily via RootfsChunkIndex!
        let store_node2 = LayerStore::with_backend(
            dir.join("node2-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_rootfs_chunk_min_bytes(4096);
        assert!(store_node2.local_object_path(&blob_ref.digest).is_none());

        let mut cfg = GVisorRuntimeConfig::new(&mock_modern, &dir, dir.join("node2-state"))
            .with_gpus(1, vec!["0".to_owned()])
            .with_network_mode(GVisorNetworkMode::Sandbox)
            .with_network_backend(GVisorNetworkBackend::DryRun)
            .with_storage(store_node2);
        cfg.default_rootfs_dir = Some(src_rootfs.clone());
        let mut rt = GVisorRuntime::new(cfg);
        assert!(rt.erofs_capabilities().supported);
        assert!(rt.erofs_capabilities().overlay2_supported);

        let shadow_src = dir.join("user-repo");
        fs::create_dir_all(&shadow_src).expect("mkdir shadow");
        fs::write(shadow_src.join("train.py"), b"import torch\n").expect("write train.py");

        let mut policy = SandboxPolicy {
            gpu_count: 1,
            template_erofs_digest: Some(blob_ref.digest.as_str().to_owned()),
            ..SandboxPolicy::default()
        };
        policy.mounts.push(MountSpec {
            name: "repo".to_owned(),
            kind: MountKind::Shadow,
            source: shadow_src.display().to_string(),
            mount_path: "/workspace/repo".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadWrite,
            hide_paths: Vec::new(),
            object_store: None,
            oci_image: None,
            virtual_fs: None,
            volume: None,
        });

        let spec = SandboxSpec {
            image_ref: "pytorch:2.4".to_owned(),
            vcpu_count: 2,
            memory_mib: 2048,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let sb1 = SandboxId::new("sb-gv-erofs-gpu").expect("sb1");
        rt.launch_with_policy(&sb1, &spec, &policy)
            .expect("launch GPU sandbox with native EROFS");
        assert!(rt.sandbox_uses_erofs(&sb1));

        // Verify generated config.json has EROFS annotations, GPU env, DNS bind, and Shadow mount!
        let cfg_raw =
            fs::read_to_string(dir.join("node2-state/bundles/sb-gv-erofs-gpu/config.json"))
                .expect("read config.json");
        let cfg_json: Value = serde_json::from_str(&cfg_raw).expect("parse config.json");
        assert_eq!(
            cfg_json["annotations"][GVISOR_EROFS_TYPE_ANNOTATION].as_str(),
            Some("erofs")
        );
        // #292: modern runsc ignores --overlay2=root:self for EROFS rootfs annotations;
        // `dev.gvisor.spec.rootfs.overlay=memory` MUST be injected whenever writable.
        assert_eq!(
            cfg_json["annotations"][GVISOR_EROFS_OVERLAY_ANNOTATION].as_str(),
            Some("memory")
        );
        let erofs_src = cfg_json["annotations"][GVISOR_EROFS_SOURCE_ANNOTATION]
            .as_str()
            .expect("erofs source annotation");
        assert!(Path::new(erofs_src).is_file());
        assert!(is_erofs_image_file(Path::new(erofs_src)).expect("valid EROFS magic"));
        // Verify the handed-over EROFS image is COMPLETE (not a sparse unbacked prefix).
        let raw_erofs = fs::read(erofs_src).expect("read complete erofs");
        let parsed_erofs =
            mabox_oci::ErofsImageReader::from_bytes(&raw_erofs).expect("parse complete erofs");
        let root_inode = parsed_erofs
            .read_inode(u64::from(parsed_erofs.superblock().root_nid))
            .expect("read root inode");
        let root_entries = parsed_erofs
            .read_dir_entries(&root_inode)
            .expect("read root entries");
        assert!(
            root_entries.iter().any(|e| e.name == b"usr"),
            "complete EROFS image must have valid directory structure"
        );
        // Verify NVIDIA GPU + explicit Shadow bind mount + /etc/resolv.conf bind mount preserved!
        let envs = cfg_json["process"]["env"].as_array().expect("env array");
        assert!(
            envs.iter()
                .any(|v| v.as_str() == Some("NVIDIA_VISIBLE_DEVICES=0"))
        );
        let mounts = cfg_json["mounts"].as_array().expect("mounts array");
        assert!(
            mounts
                .iter()
                .any(|m| m["destination"].as_str() == Some("/workspace/repo"))
        );
        assert!(
            mounts
                .iter()
                .any(|m| m["destination"].as_str() == Some("/etc/resolv.conf"))
        );

        let log_text = fs::read_to_string(&runsc_log).expect("read runsc log");
        assert!(log_text.contains("--overlay2=root:self"));
        assert!(log_text.contains("--nvproxy"));

        // Checkpoint & restore MUST preserve EROFS annotations and --overlay2=root:self!
        let cp = CheckpointRef {
            id: "cp-erofs-1".to_owned(),
            source_sandbox: Some(sb1.as_str().to_owned()),
            local_only: true,
            eager_handoff: false,
        };
        rt.snapshot(&sb1, &cp).expect("snapshot EROFS sandbox");
        rt.destroy(&sb1).expect("destroy sb1");

        let sb2 = SandboxId::new("sb-gv-erofs-restored").expect("sb2");
        rt.restore_with_policy(&sb2, &cp, &SandboxPolicy::default())
            .expect("restore EROFS sandbox");
        assert!(rt.sandbox_uses_erofs(&sb2));
        let restored_cfg: Value = serde_json::from_str(
            &fs::read_to_string(dir.join("node2-state/bundles/sb-gv-erofs-restored/config.json"))
                .expect("read restored config"),
        )
        .expect("parse restored config");
        assert_eq!(
            restored_cfg["annotations"][GVISOR_EROFS_TYPE_ANNOTATION].as_str(),
            Some("erofs")
        );
        assert_eq!(
            restored_cfg["annotations"][GVISOR_EROFS_OVERLAY_ANNOTATION].as_str(),
            Some("memory")
        );
        rt.destroy(&sb2).expect("destroy sb2");

        // Graceful fallback when `runsc` is legacy (`release-20220101.0`, no EROFS support).
        let mock_legacy = dir.join("mock-runsc-legacy.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_legacy,
            "#!/bin/sh\nfor a in \"$@\"; do\n  case \"$a\" in\n    --version) echo \"runsc version release-20220101.0\"; exit 0 ;;\n    --help) echo \"Usage: runsc\"; exit 0 ;;\n  esac\ndone\nexit 0\n",
        );
        let mut legacy_cfg = GVisorRuntimeConfig::new(&mock_legacy, &dir, dir.join("legacy-state"))
            .with_overlayfs(false);
        legacy_cfg.default_rootfs_dir = Some(src_rootfs);
        let mut rt_legacy = GVisorRuntime::new(legacy_cfg);
        assert!(!rt_legacy.erofs_capabilities().supported);
        let sb3 = SandboxId::new("sb-gv-legacy").expect("sb3");
        rt_legacy
            .launch_with_policy(&sb3, &spec, &SandboxPolicy::default())
            .expect("legacy fallback launch succeeds");
        assert!(!rt_legacy.sandbox_uses_erofs(&sb3));
        let legacy_json: Value = serde_json::from_str(
            &fs::read_to_string(dir.join("legacy-state/bundles/sb-gv-legacy/config.json"))
                .expect("read legacy config"),
        )
        .expect("parse legacy config");
        assert!(legacy_json.get("annotations").is_none());
        rt_legacy.destroy(&sb3).expect("destroy sb3");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn measure_simulated_lisafs_gofer_reads(
        host_root: &Path,
        paths: &[String],
    ) -> (std::time::Duration, usize) {
        use std::io::{BufRead, BufReader, Write as _};
        use std::os::unix::net::UnixStream;
        use std::time::Instant;

        // Model the real Sentry <-> LISAFS IPC <-> Gofer <-> Host OS lifecycle per uncached file:
        // 1) WALK+STAT (metadata), 2) OPEN, 3) READ, 4) CLOSE — 4 UDS round-trips per module.
        let (mut client, server) = UnixStream::pair().expect("create gofer socketpair");
        let root_for_server = host_root.to_path_buf();
        let gofer_thread = std::thread::spawn(move || {
            let mut writer = server.try_clone().expect("clone stream");
            let mut lines = BufReader::new(server).lines();
            let mut open_file: Option<fs::File> = None;
            while let Some(Ok(line)) = lines.next() {
                if line == "QUIT" {
                    break;
                }
                if let Some(rel) = line.strip_prefix("WALK ") {
                    let meta = fs::metadata(root_for_server.join(rel.trim_start_matches('/')))
                        .expect("gofer host stat");
                    writer.write_all(&meta.len().to_le_bytes()).expect("stat");
                } else if let Some(rel) = line.strip_prefix("OPEN ") {
                    let file = fs::File::open(root_for_server.join(rel.trim_start_matches('/')))
                        .expect("gofer host open");
                    open_file = Some(file);
                    writer.write_all(&1_u32.to_le_bytes()).expect("open ack");
                } else if line == "READ" {
                    let mut payload = Vec::new();
                    open_file
                        .as_mut()
                        .expect("file opened")
                        .read_to_end(&mut payload)
                        .expect("gofer host read");
                    let len_hdr = u32::try_from(payload.len()).unwrap_or(0).to_le_bytes();
                    writer.write_all(&len_hdr).expect("write len");
                    writer.write_all(&payload).expect("write payload");
                } else if line == "CLOSE" {
                    open_file = None;
                    writer.write_all(&[1_u8]).expect("close ack");
                }
                writer.flush().expect("flush");
            }
        });

        let started = Instant::now();
        let mut total_bytes = 0_usize;
        for path in paths {
            client
                .write_all(format!("WALK {path}\n").as_bytes())
                .expect("send walk");
            client.flush().expect("flush walk");
            let mut stat_buf = [0_u8; 8];
            client.read_exact(&mut stat_buf).expect("read stat");

            client
                .write_all(format!("OPEN {path}\n").as_bytes())
                .expect("send open");
            client.flush().expect("flush open");
            let mut fd_buf = [0_u8; 4];
            client.read_exact(&mut fd_buf).expect("read open");

            client.write_all(b"READ\n").expect("send read");
            client.flush().expect("flush read");
            let mut hdr = [0_u8; 4];
            client.read_exact(&mut hdr).expect("read len");
            let len = usize::try_from(u32::from_le_bytes(hdr)).unwrap_or(0);
            let mut buf = vec![0_u8; len];
            client.read_exact(&mut buf).expect("read body");
            total_bytes += buf.len();

            client.write_all(b"CLOSE\n").expect("send close");
            client.flush().expect("flush close");
            let mut ack = [0_u8; 1];
            client.read_exact(&mut ack).expect("read close");
        }
        let elapsed = started.elapsed();
        let _ = client.write_all(b"QUIT\n");
        gofer_thread.join().expect("join gofer");
        (elapsed, total_bytes)
    }

    #[test]
    #[cfg(unix)]
    fn gvisor_erofs_direct_read_benchmark_beats_simulated_gofer_ipc_by_over_3x() {
        use mabox_oci::ErofsImageReader;
        use std::time::Instant;

        let dir = temp_dir("erofs-vs-gofer-bench");
        let rootfs = dir.join("py-rootfs");
        let mut paths = Vec::new();
        // Realistic Python `import torch`-style package hierarchy: 16 packages x 15 modules = 240 files.
        for pkg in 0..16_u32 {
            let pkg_dir = rootfs.join(format!("usr/lib/python3.12/site-packages/pkg_{pkg:02}"));
            fs::create_dir_all(&pkg_dir).expect("mkdir pkg");
            for m in 0..15_u32 {
                let rel = format!("/usr/lib/python3.12/site-packages/pkg_{pkg:02}/mod_{m:02}.py");
                fs::write(
                    pkg_dir.join(format!("mod_{m:02}.py")),
                    format!("PKG={pkg}\nMOD={m}\nDATA='{}'\n", "x".repeat(256)),
                )
                .expect("write py");
                paths.push(rel);
            }
        }
        let erofs_path = dir.join("py-rootfs.erofs");
        pack_erofs_rootfs(&rootfs, &erofs_path, &ErofsPackOptions::default()).expect("pack erofs");
        let erofs_bytes = fs::read(&erofs_path).expect("read erofs");

        // 1) Direct in-Sentry EROFS read path: zero IPC hops, memory-mapped slice lookup + read.
        let reader = ErofsImageReader::from_bytes(&erofs_bytes).expect("parse erofs");
        let t_erofs_start = Instant::now();
        let mut erofs_total_bytes = 0_usize;
        for path in &paths {
            let inode = reader
                .lookup_path(path)
                .expect("lookup")
                .expect("module exists");
            erofs_total_bytes += reader.read_inode_data(&inode).expect("read").len();
        }
        let erofs_elapsed = t_erofs_start.elapsed();

        // 2) Simulated Sentry <-> LISAFS IPC <-> Gofer <-> Host OS path over real Unix socketpair.
        let (gofer_elapsed, gofer_total_bytes) =
            measure_simulated_lisafs_gofer_reads(&rootfs, &paths);

        assert_eq!(erofs_total_bytes, gofer_total_bytes);
        let erofs_ns = erofs_elapsed.as_nanos().max(1);
        let gofer_ns = gofer_elapsed.as_nanos().max(1);
        assert!(
            gofer_ns >= erofs_ns.saturating_mul(3),
            "expected >= 3x speedup from in-Sentry EROFS vs Gofer IPC (erofs={}us, gofer={}us)",
            erofs_elapsed.as_micros(),
            gofer_elapsed.as_micros(),
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gvisor_oci_spec_wires_bounded_zram_memory_swap_max_and_omits_without_zram() {
        let dir = temp_dir("mabox-gvisor-zram-swap");
        let gib = 1024_u64 * 1024 * 1024;
        let mib = 1024_u64 * 1024;
        let spec = SandboxSpec {
            image_ref: "python:3.12".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };

        // 1. AgentDensity with 16 GiB zram pool -> 75% of 512 MiB = 384 MiB swap max.
        let hd_cfg = GVisorRuntimeConfig::new("/usr/bin/runsc", &dir, dir.join("hd-state"))
            .with_host_preset(HostPreset::AgentDensity)
            .with_zram_pool_disksize_bytes(16 * gib);
        let hd_rt = GVisorRuntime::new(hd_cfg);
        let hd_swap = hd_rt.platform.cgroup_memory_swap_max_bytes(512 * mib);
        let hd_high = hd_rt.platform.cgroup_memory_high_bytes(512 * mib);
        assert_eq!(hd_swap, Some(384 * mib));
        let hd_doc = build_gvisor_oci_spec_json_with_options(
            "sb-gv-zram-hd",
            &spec,
            &SandboxPolicy::default(),
            &[],
            GVisorNetworkMode::None,
            256,
            &GVisorSpecOverrides {
                memory_high_bytes: hd_high,
                memory_swap_max_bytes: hd_swap,
                ..GVisorSpecOverrides::default()
            },
        );
        assert_eq!(hd_doc["linux"]["resources"]["memory"]["limit"], 512 * mib);
        assert_eq!(
            hd_doc["linux"]["resources"]["memory"]["swap"],
            (512 + 384) * mib
        );
        assert_eq!(
            hd_doc["linux"]["resources"]["unified"]["memory.swap.max"],
            (384 * mib).to_string()
        );
        assert!(hd_doc["linux"]["resources"]["unified"]["memory.high"].is_string());

        // 2. Runaway sandbox cannot consume >25% of shared zram pool.
        let small_pool_cfg =
            GVisorRuntimeConfig::new("/usr/bin/runsc", &dir, dir.join("small-state"))
                .with_host_preset(HostPreset::AgentDensity)
                .with_zram_pool_disksize_bytes(4 * gib);
        let small_pool_rt = GVisorRuntime::new(small_pool_cfg);
        assert_eq!(
            small_pool_rt.platform.cgroup_memory_swap_max_bytes(4 * gib),
            Some(gib)
        );

        // 3. CiDedicated forces memory.swap.max = 0 when zram exists.
        let ci_cfg = GVisorRuntimeConfig::new("/usr/bin/runsc", &dir, dir.join("ci-state"))
            .with_host_preset(HostPreset::CiDedicated)
            .with_zram_pool_disksize_bytes(16 * gib);
        let ci_rt = GVisorRuntime::new(ci_cfg);
        assert_eq!(
            ci_rt.platform.cgroup_memory_swap_max_bytes(512 * mib),
            Some(0)
        );

        // 4. Host without zram omits memory.swap and memory.swap.max cleanly.
        let no_zram_cfg =
            GVisorRuntimeConfig::new("/usr/bin/runsc", &dir, dir.join("nozram-state"))
                .with_host_preset(HostPreset::AgentDensity)
                .with_zram_pool_disksize_bytes(0);
        let no_zram_rt = GVisorRuntime::new(no_zram_cfg);
        assert_eq!(
            no_zram_rt.platform.cgroup_memory_swap_max_bytes(512 * mib),
            None
        );
        let no_zram_doc = build_gvisor_oci_spec_json_with_options(
            "sb-gv-nozram",
            &spec,
            &SandboxPolicy::default(),
            &[],
            GVisorNetworkMode::None,
            256,
            &GVisorSpecOverrides::default(),
        );
        assert!(no_zram_doc["linux"]["resources"]["memory"]["swap"].is_null());
        assert!(no_zram_doc["linux"]["resources"]["unified"]["memory.swap.max"].is_null());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn stream_child_output_polls_large_interleaved_stdout_and_stderr_without_deadlock() {
        // Emit >128 KiB to both stdout and stderr (larger than OS pipe buffer)
        // to prove single-threaded poll(2) multiplexing drains both pipes
        // cleanly without spawning threads or deadlocking.
        let child = Command::new("sh")
            .args([
                "-c",
                "head -c 140000 /dev/zero | tr '\\0' 'O' >&1 & head -c 140000 /dev/zero | tr '\\0' 'E' >&2 & wait",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sh");
        let mut out_cb_bytes = 0_usize;
        let mut err_cb_bytes = 0_usize;
        let res = stream_child_output(child, &mut |stream, chunk| match stream {
            GuestOutputStream::Stdout => out_cb_bytes += chunk.len(),
            GuestOutputStream::Stderr => err_cb_bytes += chunk.len(),
        })
        .expect("stream_child_output");
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.stdout.len(), 140_000);
        assert_eq!(res.stderr.len(), 140_000);
        assert_eq!(out_cb_bytes, 140_000);
        assert_eq!(err_cb_bytes, 140_000);
        assert!(res.stdout.iter().all(|&b| b == b'O'));
        assert!(res.stderr.iter().all(|&b| b == b'E'));
    }

    #[cfg(unix)]
    #[test]
    fn drop_releases_live_sandboxes_and_shared_gpus_when_not_upgrading() {
        let dir =
            std::env::temp_dir().join(format!("mabox-gvisor-drop-cleanup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir dir");
        let base_rootfs = dir.join("base-rootfs");
        fs::create_dir_all(&base_rootfs).expect("mkdir rootfs");
        let log_file = dir.join("runsc.log");
        let mock_runsc = dir.join("mock-runsc.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_runsc,
            format!(
                r#"#!/bin/sh
echo "$@" >> "{}"
exit 0
"#,
                log_file.display()
            ),
        );

        let shared_gpus = Arc::new(Mutex::new(BTreeSet::new()));
        let mut cfg = GVisorRuntimeConfig::new(&mock_runsc, &dir, dir.join("state"))
            .with_capacity(4, 4096)
            .with_gpus(2, vec!["gpu0".to_owned(), "gpu1".to_owned()])
            .with_overlayfs(false)
            .with_network_mode(GVisorNetworkMode::None)
            .with_network_backend(GVisorNetworkBackend::DryRun);
        cfg.shared_allocated_gpus = Some(Arc::clone(&shared_gpus));
        cfg.default_rootfs_dir = Some(base_rootfs);

        let sb1 = SandboxId::new("sb-gv-drop-1").expect("sb1");
        let bundle_dir = dir.join("state/bundles/sb-gv-drop-1");
        {
            let mut rt = GVisorRuntime::new(cfg);
            let spec = SandboxSpec {
                image_ref: "python:3.12".to_owned(),
                vcpu_count: 1,
                memory_mib: 512,
                hard_ttl: None,
                lease_ttl: None,
                renewal_window: Duration::from_secs(30),
            };
            let policy = SandboxPolicy {
                gpu_count: 1,
                ..SandboxPolicy::default()
            };
            rt.launch_with_policy(&sb1, &spec, &policy)
                .expect("launch sb1");
            assert_eq!(shared_gpus.lock().expect("lock").len(), 1);
            assert!(bundle_dir.exists());
            // Drop `rt` without calling `destroy` or `prepare_for_upgrade`.
        }

        assert!(
            shared_gpus.lock().expect("lock").is_empty(),
            "dropping GVisorRuntime must release shared GPU allocations"
        );
        assert!(
            !bundle_dir.exists(),
            "dropping GVisorRuntime must clean up owned bundle directory"
        );
        let log = fs::read_to_string(&log_file).unwrap_or_default();
        assert!(
            log.contains("delete --force sb-gv-drop-1"),
            "dropping GVisorRuntime must invoke runsc delete --force, log={log}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn nvproxy_driver_match_resolves_exact_same_branch_and_unsupported() {
        let supported =
            "Supported drivers:\n\n535.104.05\n550.54.14\n550.90.12\n580.196.11\n595.112.07\n";
        assert_eq!(
            resolve_nvproxy_driver_match("", supported),
            NvproxyDriverMatch::Unsupported {
                host_driver: String::new(),
            }
        );
        assert_eq!(
            resolve_nvproxy_driver_match("550.90.12", supported),
            NvproxyDriverMatch::Exact("550.90.12".to_owned())
        );
        assert_eq!(
            resolve_nvproxy_driver_match("550.144.03", supported),
            NvproxyDriverMatch::SameBranchFallback {
                host_driver: "550.144.03".to_owned(),
                matched_driver: "550.90.12".to_owned(),
            }
        );
        assert_eq!(
            resolve_nvproxy_driver_match("560.28.03", supported),
            NvproxyDriverMatch::Unsupported {
                host_driver: "560.28.03".to_owned(),
            }
        );

        let cfg_set = GVisorRuntimeConfig::new(
            PathBuf::from("/usr/bin/runsc"),
            PathBuf::from("/tmp/gv-bundles"),
            PathBuf::from("/tmp/gv-state"),
        )
        .with_nvproxy_driver_override(" 550.90.12 ", true);
        assert_eq!(cfg_set.nvproxy_driver_version.as_deref(), Some("550.90.12"));
        assert!(cfg_set.nvproxy_allow_unsupported_driver);

        let cfg_blank = GVisorRuntimeConfig::new(
            PathBuf::from("/usr/bin/runsc"),
            PathBuf::from("/tmp/gv-bundles"),
            PathBuf::from("/tmp/gv-state"),
        )
        .with_nvproxy_driver_override("   ", true);
        assert_eq!(cfg_blank.nvproxy_driver_version, None);
        assert!(!cfg_blank.nvproxy_allow_unsupported_driver);

        let args = build_runsc_base_args_with_nvproxy_options(
            Path::new("/tmp/runsc-state"),
            GVisorPlatform::Systrap,
            GVisorNetworkMode::None,
            true,
            false,
            Some("550.90.12"),
            true,
        );
        assert!(args.iter().any(|a| a == "--nvproxy"));
        assert!(args.iter().any(|a| a == "--nvproxy-docker=false"));
        assert!(
            args.iter()
                .any(|a| a == "--nvproxy-driver-version=550.90.12")
        );
        assert!(
            args.iter()
                .any(|a| a == "--nvproxy-allow-unsupported-driver=true")
        );

        let args_blank_ver = build_runsc_base_args_with_nvproxy_options(
            Path::new("/tmp/runsc-state"),
            GVisorPlatform::Systrap,
            GVisorNetworkMode::None,
            true,
            false,
            Some("   "),
            false,
        );
        assert!(
            !args_blank_ver
                .iter()
                .any(|a| a.starts_with("--nvproxy-driver-version"))
        );
        assert!(
            !args_blank_ver
                .iter()
                .any(|a| a.starts_with("--nvproxy-allow-unsupported-driver"))
        );

        let args_no_nv = build_runsc_base_args_with_nvproxy_options(
            Path::new("/tmp/runsc-state"),
            GVisorPlatform::Systrap,
            GVisorNetworkMode::None,
            false,
            false,
            Some("550.90.12"),
            true,
        );
        assert!(!args_no_nv.iter().any(|a| a.starts_with("--nvproxy")));

        #[cfg(unix)]
        {
            let dir = temp_dir("mabox-gv-nvproxy-probe");
            let ok_runsc = dir.join("runsc-ok.sh");
            crate::test_script_util::write_executable_test_script(
                &ok_runsc,
                "#!/bin/sh\nprintf '550.54.14\\n550.90.12\\n'\n",
            );
            assert_eq!(
                probe_runsc_nvproxy_driver_match(&ok_runsc, "550.144.03"),
                Some(NvproxyDriverMatch::SameBranchFallback {
                    host_driver: "550.144.03".to_owned(),
                    matched_driver: "550.90.12".to_owned(),
                })
            );

            let fail_runsc = dir.join("runsc-fail.sh");
            crate::test_script_util::write_executable_test_script(
                &fail_runsc,
                "#!/bin/sh\nexit 1\n",
            );
            assert_eq!(
                probe_runsc_nvproxy_driver_match(&fail_runsc, "550.144.03"),
                None
            );
            assert_eq!(
                probe_runsc_nvproxy_driver_match(&dir.join("missing-runsc"), "550.144.03"),
                None
            );

            let mut cp_fail = Command::new("/bin/sh");
            cp_fail.args([
                "-c",
                "echo \"Cannot save pma with non-MemoryFile of type *nvproxy.frontendFDMemmapFile\" >&2; exit 128",
            ]);
            let cp_err = GVisorRuntime::run_command("checkpoint", cp_fail)
                .expect_err("checkpoint frontendFDMemmapFile must fail");
            assert!(
                cp_err.to_string().contains("Cooperative Drain/Sleep"),
                "unexpected checkpoint error: {cp_err}"
            );

            let mut other_op = Command::new("/bin/sh");
            other_op.args(["-c", "echo 'frontendFDMemmapFile' >&2; exit 1"]);
            let other_err = GVisorRuntime::run_command("pause", other_op).expect_err("pause fail");
            assert!(
                !other_err.to_string().contains("Cooperative Drain/Sleep"),
                "hint must only attach on checkpoint operation: {other_err}"
            );

            let mut other_msg = Command::new("/bin/sh");
            other_msg.args(["-c", "echo 'other checkpoint error' >&2; exit 1"]);
            let other_msg_err =
                GVisorRuntime::run_command("checkpoint", other_msg).expect_err("cp other fail");
            assert!(
                !other_msg_err
                    .to_string()
                    .contains("Cooperative Drain/Sleep"),
                "hint must only attach on frontendFDMemmapFile: {other_msg_err}"
            );

            let _ = fs::remove_dir_all(&dir);
        }

        let init_err = annotate_gvisor_cuda_checkpoint_error(CudaCheckpointError::CommandFailed {
            action: "lock",
            pid: 1577,
            status: Some(255),
            stderr: "Error toggling CUDA: \"initialization error\"".to_owned(),
        });
        assert!(init_err.to_string().contains("Cooperative Drain/Sleep"));

        let normal_err =
            annotate_gvisor_cuda_checkpoint_error(CudaCheckpointError::CommandFailed {
                action: "lock",
                pid: 1577,
                status: Some(1),
                stderr: "permission denied".to_owned(),
            });
        assert!(!normal_err.to_string().contains("Cooperative Drain/Sleep"));

        let passthrough = annotate_gvisor_cuda_checkpoint_error(CudaCheckpointError::InvalidPid);
        assert!(matches!(
            passthrough,
            GVisorRuntimeError::CudaCheckpoint(CudaCheckpointError::InvalidPid)
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn standalone_nvproxy_oci_spec_injects_devices_annotations_params_and_sys_initstate() {
        let patched = patch_nvidia_driver_params_no_modify(
            "ResmanDebugLevel: 4294967295\nModifyDeviceFiles: 1\nDeviceFileUID: 0\n",
        );
        assert_eq!(patched.matches("ModifyDeviceFiles: 0\n").count(), 1);
        assert!(!patched.contains("ModifyDeviceFiles: 1"));

        let appended = patch_nvidia_driver_params_no_modify("DeviceFileUID: 0\n");
        assert_eq!(appended, "DeviceFileUID: 0\nModifyDeviceFiles: 0\n");

        let host_dir = temp_dir("mabox-gv-nv-host");
        let fake_proc = host_dir.join("proc-nvidia");
        let bundle_dir = host_dir.join("bundle");
        fs::create_dir_all(&fake_proc).expect("mkdir proc");
        fs::create_dir_all(&bundle_dir).expect("mkdir bundle");

        assert!(
            prepare_nvproxy_host_spec_for_gpus(
                &[],
                &fake_proc,
                Path::new("/nonexistent-uvm"),
                &bundle_dir,
            )
            .is_none()
        );
        assert!(
            prepare_nvproxy_host_spec_for_gpus(
                &["0".to_owned()],
                &fake_proc,
                Path::new("/nonexistent-uvm"),
                &bundle_dir,
            )
            .is_none()
        );

        fs::write(fake_proc.join("params"), "ModifyDeviceFiles: 1\n").expect("write params");
        let fallback_spec = prepare_nvproxy_host_spec_for_gpus(
            &["0".to_owned()],
            &fake_proc,
            Path::new("/nonexistent-uvm"),
            &bundle_dir,
        )
        .expect("prepared host spec");
        assert_eq!(fallback_spec.nvidia_uvm_major, 236);
        assert_eq!(
            fs::read_to_string(
                fallback_spec
                    .patched_params_path
                    .as_ref()
                    .expect("patched params")
            )
            .expect("read patched"),
            "ModifyDeviceFiles: 0\n"
        );
        assert_eq!(
            fs::read_to_string(
                fallback_spec
                    .module_initstate_dir
                    .as_ref()
                    .expect("initstate dir")
                    .join("initstate")
            )
            .expect("read initstate"),
            "live\n"
        );
        #[cfg(target_os = "linux")]
        {
            let dev_null_spec = prepare_nvproxy_host_spec_for_gpus(
                &["0".to_owned()],
                &fake_proc,
                Path::new("/dev/null"),
                &bundle_dir,
            )
            .expect("dev null spec");
            assert_eq!(dev_null_spec.nvidia_uvm_major, 1);
        }
        let _ = fs::remove_dir_all(&host_dir);

        let spec = SandboxSpec {
            image_ref: "nvcr.io/nvidia/pytorch:24.04".to_owned(),
            vcpu_count: 4,
            memory_mib: 8192,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let policy = SandboxPolicy {
            gpu_count: 2,
            ..SandboxPolicy::default()
        };
        let overrides = GVisorSpecOverrides {
            nvproxy_host_spec: Some(GVisorNvproxyHostSpec {
                nvidia_uvm_major: 508,
                host_proc_nvidia_dir: Some(PathBuf::from("/proc/driver/nvidia")),
                patched_params_path: Some(PathBuf::from("/tmp/bundle/nv-params-nomod")),
                module_initstate_dir: Some(PathBuf::from("/tmp/bundle/nv-sys-initstate")),
                userspace_mounts: Vec::new(),
            }),
            ..GVisorSpecOverrides::default()
        };

        let doc = build_gvisor_oci_spec_json_with_options(
            "sb-gv-gpu-266",
            &spec,
            &policy,
            &[
                "gpu-2".to_owned(),
                "gpu1".to_owned(),
                "0".to_owned(),
                "gpu-2".to_owned(),
                "bad".to_owned(),
            ],
            GVisorNetworkMode::None,
            512,
            &overrides,
        );

        assert_eq!(doc["annotations"][GVISOR_NVPROXY_ANNOTATION], "true");

        let masked = doc["linux"]["maskedPaths"].as_array().expect("maskedPaths");
        assert!(
            masked
                .iter()
                .any(|p| p.as_str() == Some("/usr/bin/nvidia-modprobe"))
        );

        let devices = doc["linux"]["devices"].as_array().expect("linux.devices");
        assert!(
            devices
                .iter()
                .any(|d| d["path"] == "/dev/nvidiactl" && d["major"] == 195 && d["minor"] == 255)
        );
        assert!(
            devices
                .iter()
                .any(|d| d["path"] == "/dev/nvidia0" && d["major"] == 195 && d["minor"] == 0)
        );
        assert!(
            devices
                .iter()
                .any(|d| d["path"] == "/dev/nvidia1" && d["major"] == 195 && d["minor"] == 1)
        );
        assert!(
            devices
                .iter()
                .any(|d| d["path"] == "/dev/nvidia2" && d["major"] == 195 && d["minor"] == 2)
        );
        assert!(
            devices
                .iter()
                .any(|d| d["path"] == "/dev/nvidia4" && d["major"] == 195 && d["minor"] == 4)
        );
        assert!(
            devices
                .iter()
                .any(|d| d["path"] == "/dev/nvidia-uvm" && d["major"] == 508 && d["minor"] == 0)
        );

        let res_devs = doc["linux"]["resources"]["devices"]
            .as_array()
            .expect("resources.devices");
        assert!(
            res_devs
                .iter()
                .any(|d| d["allow"] == true && d["major"] == 508 && d["minor"] == 0)
        );

        let mounts = doc["mounts"].as_array().expect("mounts");
        assert!(
            mounts
                .iter()
                .any(|m| m["destination"] == "/proc/driver/nvidia")
        );
        assert!(mounts.iter().any(|m| {
            m["destination"] == "/proc/driver/nvidia/params"
                && m["source"] == "/tmp/bundle/nv-params-nomod"
        }));
        assert!(
            mounts
                .iter()
                .any(|m| m["destination"] == "/sys/module/nvidia")
        );
        assert!(
            mounts
                .iter()
                .any(|m| m["destination"] == "/sys/module/nvidia_uvm")
        );

        // Zero `nvidia_uvm_major` must fall back to default major `236`.
        let doc_default_uvm = build_gvisor_oci_spec_json_with_options(
            "sb-gv-gpu-266-def",
            &spec,
            &policy,
            &["0".to_owned()],
            GVisorNetworkMode::None,
            512,
            &GVisorSpecOverrides {
                nvproxy_host_spec: Some(GVisorNvproxyHostSpec::default()),
                ..GVisorSpecOverrides::default()
            },
        );
        let default_devs = doc_default_uvm["linux"]["devices"]
            .as_array()
            .expect("default linux.devices");
        assert!(
            default_devs
                .iter()
                .any(|d| d["path"] == "/dev/nvidia-uvm" && d["major"] == 236 && d["minor"] == 0)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn fractional_gpu_vram_colocation_and_cuda_mps_oci_spec_wiring() {
        let dir = std::env::temp_dir().join(format!("mabox-gvisor-mps-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let mut cfg = GVisorRuntimeConfig::new("runsc", dir.join("bundles"), dir.join("state"))
            .with_capacity(8, 16_384)
            .with_gpus(1, vec!["0".to_owned()])
            .with_cuda_mps_pipe_directory("/var/run/nvidia-mps");
        cfg.gpu_vram_mib = 80_000;

        let mut rt = GVisorRuntime::new(cfg);
        let spec = SandboxSpec {
            image_ref: "nvcr.io/nvidia/vllm:latest".to_owned(),
            vcpu_count: 2,
            memory_mib: 2_048,
            hard_ttl: Some(Duration::from_secs(60)),
            lease_ttl: Some(Duration::from_secs(30)),
            renewal_window: Duration::from_secs(5),
        };
        let frac_policy = SandboxPolicy {
            gpu_count: 1,
            gpu_vram_mib: Some(20_000),
            gpu_mps: true,
            ..SandboxPolicy::default()
        };

        // Two 20 GiB fractional workloads co-locate onto GPU 0 cleanly.
        let (c1, m1, g1) = rt.reserve_with_policy(&spec, &frac_policy).expect("frac 1");
        let (c2, m2, g2) = rt.reserve_with_policy(&spec, &frac_policy).expect("frac 2");
        assert_eq!(g1, vec!["0".to_owned()]);
        assert_eq!(g2, vec!["0".to_owned()]);

        // Whole-GPU reservation fails closed while fractional VRAM is allocated on GPU 0.
        let whole_policy = SandboxPolicy {
            gpu_count: 1,
            gpu_vram_mib: None,
            ..SandboxPolicy::default()
        };
        assert!(rt.reserve_with_policy(&spec, &whole_policy).is_err());

        // Oversized fractional reservation (50 GiB > 40 GiB remaining) and 0 MiB both fail closed.
        let zero_vram = SandboxPolicy {
            gpu_count: 1,
            gpu_vram_mib: Some(0),
            ..SandboxPolicy::default()
        };
        assert!(rt.reserve_with_policy(&spec, &zero_vram).is_err());
        let too_big = SandboxPolicy {
            gpu_count: 1,
            gpu_vram_mib: Some(50_000),
            ..SandboxPolicy::default()
        };
        assert!(rt.reserve_with_policy(&spec, &too_big).is_err());

        // Releasing both fractional workloads makes GPU 0 available for a whole-GPU workload again.
        rt.release_resources_with_vram(c1, m1, &g1, Some(20_000));
        rt.release_resources_with_vram(c2, m2, &g2, Some(20_000));
        let exact_80g = SandboxPolicy {
            gpu_count: 1,
            gpu_vram_mib: Some(80_000),
            ..SandboxPolicy::default()
        };
        let (ce, me, ge) = rt
            .reserve_with_policy(&spec, &exact_80g)
            .expect("exact 80 GiB fractional fits empty GPU");
        rt.release_resources_with_vram(ce, me, &ge, Some(80_000));

        let (c3, m3, g3) = rt
            .reserve_with_policy(&spec, &whole_policy)
            .expect("whole GPU fits once fractional VRAM released");
        assert_eq!(g3, vec!["0".to_owned()]);
        // Fractional reservation fails closed while GPU 0 is exclusively held by a whole-GPU sandbox.
        assert!(rt.reserve_with_policy(&spec, &frac_policy).is_err());
        rt.release_resources_with_vram(c3, m3, &g3, None);

        // 2-GPU pool stops after picking exactly 1 GPU for gpu_count=1.
        let mut cfg2 = GVisorRuntimeConfig::new("runsc", dir.join("work2"), dir.join("state2"))
            .with_gpus(2, vec!["0".to_owned(), "1".to_owned()]);
        cfg2.gpu_vram_mib = 80_000;
        let mut rt2 = GVisorRuntime::new(cfg2);
        let (c2a, m2a, g2a) = rt2
            .reserve_with_policy(&spec, &frac_policy)
            .expect("pick 1 of 2");
        assert_eq!(g2a.len(), 1);
        rt2.release_resources_with_vram(c2a, m2a, &g2a, Some(20_000));

        #[cfg(target_os = "linux")]
        assert_eq!(probe_char_device_major(Path::new("/dev/null")), Some(1));

        // Verify OCI spec injects CUDA_MPS_PIPE_DIRECTORY, proportional
        // CUDA_MPS_ACTIVE_THREAD_PERCENTAGE (20_000/80_000 = 25%), and bind mount.
        let doc = build_gvisor_oci_spec_json_with_options(
            "sb-gv-mps",
            &spec,
            &frac_policy,
            &["0".to_owned()],
            GVisorNetworkMode::None,
            512,
            &GVisorSpecOverrides {
                cuda_mps_pipe_directory: Some(PathBuf::from("/var/run/nvidia-mps")),
                host_gpu_vram_mib: 80_000,
                ..GVisorSpecOverrides::default()
            },
        );
        let envs = doc["process"]["env"].as_array().expect("env");
        assert!(
            envs.iter()
                .any(|v| v == "CUDA_MPS_PIPE_DIRECTORY=/var/run/nvidia-mps")
        );
        assert!(
            envs.iter()
                .any(|v| v == "CUDA_MPS_ACTIVE_THREAD_PERCENTAGE=25")
        );
        let mounts = doc["mounts"].as_array().expect("mounts");
        assert!(mounts.iter().any(|m| {
            m["destination"] == "/var/run/nvidia-mps" && m["source"] == "/var/run/nvidia-mps"
        }));

        // Policy gpu_mps=true without explicit host pipe directory falls back to /tmp/nvidia-mps.
        let doc_default_mps = build_gvisor_oci_spec_json_with_options(
            "sb-gv-mps-default",
            &spec,
            &frac_policy,
            &["0".to_owned()],
            GVisorNetworkMode::None,
            512,
            &GVisorSpecOverrides {
                cuda_mps_pipe_directory: None,
                host_gpu_vram_mib: 80_000,
                ..GVisorSpecOverrides::default()
            },
        );
        let default_envs = doc_default_mps["process"]["env"].as_array().expect("env");
        assert!(
            default_envs
                .iter()
                .any(|v| v == "CUDA_MPS_PIPE_DIRECTORY=/tmp/nvidia-mps")
        );
        let default_mounts = doc_default_mps["mounts"].as_array().expect("mounts");
        assert!(
            default_mounts
                .iter()
                .any(|m| m["destination"] == "/tmp/nvidia-mps")
        );

        // Env helper applies non-empty path and ignores empty/None values.
        let cfg_empty = GVisorRuntimeConfig::new("runsc", dir.join("w2"), dir.join("s2"))
            .with_cuda_mps_pipe_directory_env(Some(std::ffi::OsStr::new("")));
        assert!(cfg_empty.cuda_mps_pipe_directory.is_none());
        let cfg_set = GVisorRuntimeConfig::new("runsc", dir.join("w3"), dir.join("s3"))
            .with_cuda_mps_pipe_directory_env(Some(std::ffi::OsStr::new("/tmp/mps")));
        assert_eq!(
            cfg_set.cuda_mps_pipe_directory.as_deref(),
            Some(Path::new("/tmp/mps"))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn issue_292_template_build_preserves_symlinks_strips_filestore_and_survives_erofs_disable_and_eviction()
     {
        use mabox_storage::{LayerStoreConfig, ObjectArtifactBackend};
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = temp_dir("mabox-gv-issue-292");
        let base_rootfs = dir.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("usr/bin")).expect("mkdir usr/bin");
        fs::create_dir_all(base_rootfs.join("usr/local/bin")).expect("mkdir usr/local/bin");
        fs::create_dir_all(base_rootfs.join("dev")).expect("mkdir dev");
        fs::write(base_rootfs.join("usr/bin/dash"), b"#!/bin/sh\necho ok\n").expect("write dash");
        fs::set_permissions(
            base_rootfs.join("usr/bin/dash"),
            fs::Permissions::from_mode(0o755),
        )
        .expect("chmod dash");
        symlink("dash", base_rootfs.join("usr/bin/sh")).expect("symlink usr/bin/sh");
        symlink("usr/bin", base_rootfs.join("bin")).expect("symlink bin -> usr/bin");
        fs::write(
            base_rootfs.join("usr/local/bin/docker-entrypoint.sh"),
            b"#!/bin/sh\nexec \"$@\"\n",
        )
        .expect("write entrypoint");
        fs::set_permissions(
            base_rootfs.join("usr/local/bin/docker-entrypoint.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .expect("chmod entrypoint");
        // Simulate a leftover gVisor overlay2 filestore file in the rootfs.
        fs::write(base_rootfs.join(".gvisor.filestore.tmpl-gv-demo-v1"), b"")
            .expect("write filestore artifact");
        // Write > 1.5 MiB payload so EROFS spans multiple chunks past any 1 MiB prefix.
        fs::create_dir_all(base_rootfs.join("opt")).expect("mkdir opt");
        let payload = vec![0x5A_u8; 1_600_000];
        fs::write(base_rootfs.join("opt/big.bin"), &payload).expect("write big.bin");

        let runsc_invocations = dir.join("runsc-292.log");
        let mock_modern = dir.join("mock-runsc-modern.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_modern,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do\n  case \"$a\" in\n    --version) echo \"runsc version release-20261214.0\"; exit 0 ;;\n    --help) echo \"Usage: runsc --overlay2=root:self (erofs supported)\"; exit 0 ;;\n  esac\ndone\necho \"INVOCATION: $*\" >> '{}'\nexit 0\n",
                runsc_invocations.display()
            ),
        );

        let remote: Arc<dyn mabox_storage::ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            mabox_storage::FilesystemObjectStore::new(dir.join("storage/objects")),
        ));
        let storage = LayerStore::with_backend(
            dir.join("storage"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_rootfs_chunk_min_bytes(4096);

        let mut cfg = GVisorRuntimeConfig::new(&mock_modern, &dir, dir.join("gv-state"))
            .with_overlayfs(false)
            .with_storage(storage.clone());
        cfg.default_rootfs_dir = Some(base_rootfs.clone());
        let mut rt = GVisorRuntime::new(cfg);

        let tmpl_spec = TemplateSpec {
            base_image: base_rootfs.display().to_string(),
            base_template_id: None,
            isolation_class: None,
            steps: Vec::new(),
            vcpu_count: 1,
            memory_mib: 512,
            gpu_count: 0,
            dockerfile: None,
            disk_size_mib: None,
            arch: OciPlatform::host_linux().architecture,
            pool: "default".to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: None,
            bake_snapshot: false,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
        };
        let outcome = rt
            .build_template_with_parent("acme", "node-app", 1, &tmpl_spec, None)
            .expect("build gVisor template");
        let rootfs_digest = outcome.rootfs_digest.expect("rootfs tar digest");
        let erofs_digest = outcome.erofs_digest.expect("erofs digest");
        let erofs_d = Digest::parse(&erofs_digest).expect("parse erofs digest");

        // 1. Verify `.gvisor.filestore.*` was excluded from the packed `.erofs` image!
        let (_, erofs_path) = storage.ensure_blob_local(&erofs_d).expect("erofs local");
        let erofs_bytes = fs::read(&erofs_path).expect("read erofs");
        let erofs_reader =
            mabox_oci::ErofsImageReader::from_bytes(&erofs_bytes).expect("parse erofs");
        let root_inode = erofs_reader
            .read_inode(u64::from(erofs_reader.superblock().root_nid))
            .expect("root inode");
        let root_entries = erofs_reader
            .read_dir_entries(&root_inode)
            .expect("root dirents");
        assert!(
            !root_entries
                .iter()
                .any(|e| e.name.starts_with(b".gvisor.filestore")),
            "template EROFS must exclude .gvisor.filestore* artifacts"
        );

        // 2. Simulate warm-cache eviction removing `storage/objects/sha256/<prefix>/<rest>`
        //    (and cache/hot + cache/warm hardlinks) while `storage/objects/blobs/sha256/...`
        //    still holds the blob (AND chunk index exists).
        let canonical_obj = storage
            .local_object_path(&erofs_d)
            .expect("erofs blob initially present in objects/sha256");
        fs::remove_file(&canonical_obj).expect("evict objects/sha256 erofs");
        let _ = fs::remove_dir_all(dir.join("storage/cache/hot"));
        let _ = fs::remove_dir_all(dir.join("storage/cache/warm"));
        assert!(storage.local_object_path(&erofs_d).is_none());

        let launch_spec = SandboxSpec {
            image_ref: format!("cas://{rootfs_digest}"),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let erofs_policy = SandboxPolicy {
            template_erofs_digest: Some(erofs_digest.clone()),
            ..SandboxPolicy::default()
        };
        let sb_evicted = SandboxId::new("sb-gv-evicted-erofs").expect("sb");
        rt.launch_with_policy(&sb_evicted, &launch_spec, &erofs_policy)
            .expect("launch after warm-cache eviction");
        let cfg_evicted: Value = serde_json::from_str(
            &fs::read_to_string(dir.join("gv-state/bundles/sb-gv-evicted-erofs/config.json"))
                .expect("read config"),
        )
        .expect("parse config");
        assert_eq!(
            cfg_evicted["annotations"][GVISOR_EROFS_OVERLAY_ANNOTATION].as_str(),
            Some("memory")
        );
        let handed_path = PathBuf::from(
            cfg_evicted["annotations"][GVISOR_EROFS_SOURCE_ANNOTATION]
                .as_str()
                .expect("erofs source"),
        );
        // The file handed to runsc MUST match the full original EROFS bytes (zero sparse holes!).
        assert_eq!(
            fs::read(&handed_path).expect("read handed erofs"),
            erofs_bytes,
            "runsc must receive a complete non-sparse EROFS image, never a sparse prefix"
        );
        rt.destroy(&sb_evicted).expect("destroy sb_evicted");

        // 2b. Non-EROFS launch on modern runsc (such as template build containers) MUST pass
        //     `--overlay2=none` so `runsc`'s default `root:self` filestore does not swallow
        //     writes to `bundle_dir/rootfs` or leak `/.gvisor.filestore.*`.
        let sb_dir_rootfs = SandboxId::new("sb-gv-dir-rootfs").expect("sb_dir");
        let dir_spec = SandboxSpec {
            image_ref: base_rootfs.display().to_string(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        rt.launch_with_policy(&sb_dir_rootfs, &dir_spec, &SandboxPolicy::default())
            .expect("launch non-EROFS directory bundle");
        let invocations = fs::read_to_string(&runsc_invocations).expect("read runsc log");
        assert!(
            invocations
                .lines()
                .any(|l| l.contains("sb-gv-dir-rootfs") && l.contains("--overlay2=none")),
            "non-EROFS launch on modern runsc must pass --overlay2=none: {invocations}"
        );
        assert!(
            !invocations
                .lines()
                .any(|l| l.contains("sb-gv-dir-rootfs") && l.contains("--nvproxy")),
            "launch without nvproxy or GPUs must not pass --nvproxy: {invocations}"
        );
        rt.snapshot(
            &sb_dir_rootfs,
            &CheckpointRef {
                id: "cp-nv-1".to_owned(),
                source_sandbox: None,
                local_only: false,
                eager_handoff: false,
            },
        )
        .expect("snapshot sb_dir_rootfs");
        rt.destroy(&sb_dir_rootfs).expect("destroy sb_dir_rootfs");

        // Restore with nvproxy=false and 0 GPUs must NOT pass `--nvproxy`.
        let sb_restore_off = SandboxId::new("sb-gv-restore-nv-off").expect("sb_restore_off");
        rt.restore(
            &sb_restore_off,
            &CheckpointRef {
                id: "cp-nv-1".to_owned(),
                source_sandbox: Some(sb_dir_rootfs.as_str().to_owned()),
                local_only: false,
                eager_handoff: false,
            },
        )
        .expect("restore without nvproxy");
        let restore_off_log = fs::read_to_string(&runsc_invocations).expect("read runsc log");
        assert!(
            !restore_off_log
                .lines()
                .any(|l| l.contains("sb-gv-restore-nv-off") && l.contains("--nvproxy")),
            "restore without nvproxy or GPUs must not pass --nvproxy: {restore_off_log}"
        );
        rt.destroy(&sb_restore_off).expect("destroy sb_restore_off");

        // 2c. Explicit `config.nvproxy = true` with zero allocated GPUs must pass `--nvproxy`
        //     on both launch AND restore.
        let mut nvproxy_cfg =
            GVisorRuntimeConfig::new(&mock_modern, &dir, dir.join("gv-state-nvproxy"))
                .with_overlayfs(false)
                .with_storage(storage.clone());
        nvproxy_cfg.default_rootfs_dir = Some(base_rootfs.clone());
        nvproxy_cfg.nvproxy = true;
        let mut rt_nvproxy = GVisorRuntime::new(nvproxy_cfg);
        let sb_nvproxy = SandboxId::new("sb-gv-nvproxy-on").expect("sb_nvproxy");
        rt_nvproxy
            .launch_with_policy(&sb_nvproxy, &dir_spec, &SandboxPolicy::default())
            .expect("launch with nvproxy enabled");
        let nv_invocations = fs::read_to_string(&runsc_invocations).expect("read runsc log");
        assert!(
            nv_invocations
                .lines()
                .any(|l| l.contains("sb-gv-nvproxy-on") && l.contains("--nvproxy")),
            "config.nvproxy=true must pass --nvproxy even with zero allocated GPUs: {nv_invocations}"
        );
        rt_nvproxy
            .snapshot(
                &sb_nvproxy,
                &CheckpointRef {
                    id: "cp-nv-on".to_owned(),
                    source_sandbox: None,
                    local_only: false,
                    eager_handoff: false,
                },
            )
            .expect("snapshot sb_nvproxy");
        rt_nvproxy.destroy(&sb_nvproxy).expect("destroy sb_nvproxy");

        let sb_restore_on = SandboxId::new("sb-gv-restore-nv-on").expect("sb_restore_on");
        rt_nvproxy
            .restore(
                &sb_restore_on,
                &CheckpointRef {
                    id: "cp-nv-on".to_owned(),
                    source_sandbox: Some(sb_nvproxy.as_str().to_owned()),
                    local_only: false,
                    eager_handoff: false,
                },
            )
            .expect("restore with nvproxy enabled");
        let restore_on_log = fs::read_to_string(&runsc_invocations).expect("read runsc log");
        assert!(
            restore_on_log
                .lines()
                .any(|l| l.contains("sb-gv-restore-nv-on") && l.contains("--nvproxy")),
            "restore with config.nvproxy=true must pass --nvproxy even with 0 GPUs: {restore_on_log}"
        );
        rt_nvproxy
            .destroy(&sb_restore_on)
            .expect("destroy sb_restore_on");

        // 3. Even if the monolithic blob is removed remotely and ONLY the chunk index remains,
        //    `prepare_complete_host_backing` must hydrate EVERY byte before handing to runsc!
        let chunk_only_store = LayerStore::with_backend(
            dir.join("chunk-only-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_rootfs_chunk_min_bytes(4096);
        let lazy_backing = crate::engine_kit::resolve_cas_erofs_backing(
            &chunk_only_store,
            &dir.join("chunk-sparse"),
            &erofs_d,
        )
        .expect("resolve lazy")
        .expect("some lazy backing");
        assert!(lazy_backing.is_lazy_chunked());
        let hydrated = lazy_backing
            .prepare_complete_host_backing()
            .expect("hydrate complete erofs");
        assert_eq!(
            fs::read(&hydrated).expect("read hydrated"),
            erofs_bytes,
            "prepare_complete_host_backing must hydrate all chunks past 1 MiB prefix"
        );

        // 4. Fallback when EROFS is disabled (legacy runsc / MABOX_GVISOR_EROFS_DISABLE=1):
        //    must unpack `rootfs_digest` tar with symlinks (`/bin -> usr/bin`, `/bin/sh`) intact
        //    and without `.gvisor.filestore.*`.
        let mock_legacy = dir.join("mock-runsc-no-erofs.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_legacy,
            "#!/bin/sh\nfor a in \"$@\"; do\n  case \"$a\" in\n    --version) echo \"runsc version release-20220101.0\"; exit 0 ;;\n    --help) echo \"Usage: runsc\"; exit 0 ;;\n  esac\ndone\nexit 0\n",
        );
        let legacy_cfg = GVisorRuntimeConfig::new(&mock_legacy, &dir, dir.join("gv-fallback"))
            .with_overlayfs(false)
            .with_storage(storage);
        let mut rt_fallback = GVisorRuntime::new(legacy_cfg);
        assert!(!rt_fallback.erofs_capabilities().supported);
        let sb_fb = SandboxId::new("sb-gv-erofs-disabled").expect("sb_fb");
        rt_fallback
            .launch_with_policy(&sb_fb, &launch_spec, &erofs_policy)
            .expect("launch with EROFS disabled");
        let unpacked_root = dir.join("gv-fallback/bundles/sb-gv-erofs-disabled/rootfs");
        assert!(
            unpacked_root
                .join("usr/local/bin/docker-entrypoint.sh")
                .is_file(),
            "fallback bundle rootfs must contain docker-entrypoint.sh"
        );
        let bin_meta =
            fs::symlink_metadata(unpacked_root.join("bin")).expect("bin symlink must exist");
        assert!(
            bin_meta.file_type().is_symlink(),
            "/bin symlink must be preserved in template rootfs tar"
        );
        assert!(
            unpacked_root.join("bin/sh").exists(),
            "/bin/sh must resolve through preserved symlinks"
        );
        assert!(
            !unpacked_root
                .join(".gvisor.filestore.tmpl-gv-demo-v1")
                .exists(),
            "tar fallback must exclude .gvisor.filestore* artifacts"
        );
        rt_fallback.destroy(&sb_fb).expect("destroy sb_fb");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gvisor_accessors_and_oci_spec_limits_cover_runsc_bin_contains_sandbox_and_rlimits() {
        let dir =
            std::env::temp_dir().join(format!("mabox-gvisor-accessors-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let custom_runsc = dir.join("custom-runsc");
        let mut cfg = GVisorRuntimeConfig::new(&custom_runsc, &dir, dir.join("state"));
        cfg.network_backend = GVisorNetworkBackend::DryRun;
        let rt = GVisorRuntime::new(cfg);
        assert_eq!(rt.runsc_bin(), custom_runsc.as_path());

        let missing = SandboxId::new("sb-gv-missing").expect("id");
        assert!(!rt.contains_sandbox(&missing));

        let policy = SandboxPolicy {
            shm_size_bytes: Some(134_217_728),
            pids_limit: Some(512),
            rlimit_nofile: Some(65_536),
            ..SandboxPolicy::default()
        };
        let spec = SandboxSpec {
            image_ref: "alpine:latest".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(5),
        };
        let doc = build_gvisor_oci_spec_json_with_options(
            "sb-gv-spec",
            &spec,
            &policy,
            &[],
            GVisorNetworkMode::Sandbox,
            1024,
            &GVisorSpecOverrides::default(),
        );
        assert_eq!(doc["linux"]["resources"]["pids"]["limit"], json!(512));
        assert_eq!(doc["process"]["rlimits"][0]["type"], json!("RLIMIT_NOFILE"));
        assert_eq!(doc["process"]["rlimits"][0]["hard"], json!(65_536));
        assert_eq!(doc["process"]["rlimits"][0]["soft"], json!(65_536));
        let shm_mount = doc["mounts"]
            .as_array()
            .expect("mounts")
            .iter()
            .find(|m| m["destination"] == json!("/dev/shm"))
            .expect("/dev/shm mount");
        assert!(
            shm_mount["options"]
                .as_array()
                .expect("shm options")
                .iter()
                .any(|o| o == &json!("size=134217728"))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn gvisor_contains_sandbox_tracks_launched_and_destroyed_sandboxes() {
        let dir =
            std::env::temp_dir().join(format!("mabox-gvisor-contains-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let mock_runsc = dir.join("mock-runsc.sh");
        crate::test_script_util::write_executable_test_script(&mock_runsc, "#!/bin/sh\nexit 0\n");

        let mut cfg =
            GVisorRuntimeConfig::new(&mock_runsc, &dir, dir.join("state")).with_overlayfs(false);
        cfg.network_backend = GVisorNetworkBackend::DryRun;
        let mut rt = GVisorRuntime::new(cfg);

        let sb = SandboxId::new("sb-gv-contains").expect("id");
        assert!(!rt.contains_sandbox(&sb));
        let rootfs = dir.join("rootfs");
        fs::create_dir_all(&rootfs).expect("mkdir rootfs");
        let spec = SandboxSpec {
            image_ref: rootfs.display().to_string(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(5),
        };
        rt.launch_with_policy(&sb, &spec, &SandboxPolicy::default())
            .expect("launch");
        assert!(rt.contains_sandbox(&sb));
        rt.destroy(&sb).expect("destroy");
        assert!(!rt.contains_sandbox(&sb));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn gvisor_drop_cleans_up_null_netns_unless_detached_for_upgrade() {
        let dir =
            std::env::temp_dir().join(format!("mabox-gvisor-null-netns-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let normal_state = dir.join("normal-state");
        let upgrade_state = dir.join("upgrade-state");
        let rootfs = dir.join("rootfs");
        fs::create_dir_all(&normal_state).expect("mkdir normal");
        fs::create_dir_all(&upgrade_state).expect("mkdir upgrade");
        fs::create_dir_all(&rootfs).expect("mkdir rootfs");
        let mock_runsc = dir.join("mock-runsc.sh");
        crate::test_script_util::write_executable_test_script(&mock_runsc, "#!/bin/sh\nexit 0\n");
        let spec = SandboxSpec {
            image_ref: rootfs.display().to_string(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(5),
        };

        let normal_marker = normal_state.join("null-netns");
        fs::write(&normal_marker, b"").expect("create normal null-netns");
        // Non-.json temp file in reattach dir must not block clean null-netns teardown.
        let normal_reattach_dir = normal_state.join("reattach");
        fs::create_dir_all(&normal_reattach_dir).expect("mkdir reattach");
        fs::write(normal_reattach_dir.join(".stale.tmp"), b"").expect("write tmp");
        assert!(!has_detached_reattach_records(&normal_reattach_dir));
        {
            let mut cfg =
                GVisorRuntimeConfig::new(&mock_runsc, &dir, &normal_state).with_overlayfs(false);
            cfg.network_backend = GVisorNetworkBackend::DryRun;
            let mut rt = GVisorRuntime::new(cfg);
            let sb = SandboxId::new("sb-normal-drop").expect("id");
            rt.launch_with_policy(&sb, &spec, &SandboxPolicy::default())
                .expect("launch normal");
        }
        assert!(
            !normal_marker.exists(),
            "clean GVisorRuntime drop must remove null-netns marker/mount"
        );

        let upgrade_marker = upgrade_state.join("null-netns");
        fs::write(&upgrade_marker, b"").expect("create upgrade null-netns");
        {
            let mut cfg =
                GVisorRuntimeConfig::new(&mock_runsc, &dir, &upgrade_state).with_overlayfs(false);
            cfg.network_backend = GVisorNetworkBackend::DryRun;
            let mut rt = GVisorRuntime::new(cfg);
            let sb = SandboxId::new("sb-upgrade-drop").expect("id");
            rt.launch_with_policy(&sb, &spec, &SandboxPolicy::default())
                .expect("launch upgrade");
            let drain = rt.prepare_for_upgrade();
            assert_eq!(drain.detached_for_reattach, vec!["sb-upgrade-drop"]);
        }
        assert!(
            upgrade_marker.exists(),
            "prepare_for_upgrade drop must preserve null-netns while detached containers remain"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gvisor_shared_platform_and_cgroup_dir_cache_issue_145() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-gvisor-shared-platform-cg-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let mut cfg1 = GVisorRuntimeConfig::new(dir.join("missing-runsc"), &dir, dir.join("s1"))
            .with_overlayfs(false);
        cfg1.network_backend = GVisorNetworkBackend::DryRun;
        let rt1 = GVisorRuntime::new(cfg1);
        let shared = rt1.shared_platform();

        let mut cfg2 = GVisorRuntimeConfig::new(dir.join("missing-runsc"), &dir, dir.join("s2"))
            .with_overlayfs(false)
            .with_shared_platform(Arc::clone(&shared));
        cfg2.network_backend = GVisorNetworkBackend::DryRun;
        let rt2 = GVisorRuntime::new(cfg2);
        assert!(
            Arc::ptr_eq(&shared, &rt2.shared_platform()),
            "sibling gVisor shards must share one EnginePlatform"
        );

        let cg_dir = dir.join("cg-gv1");
        fs::create_dir_all(&cg_dir).expect("mkdir cg");
        let sb = SandboxId::new("sb-gv-cg-cache").expect("id");
        assert_eq!(rt2.get_cached_cgroup_dir(sb.as_str()), None);
        rt2.cache_cgroup_dir(sb.as_str(), cg_dir.clone());
        assert_eq!(rt2.get_cached_cgroup_dir(sb.as_str()), Some(cg_dir.clone()));
        assert_eq!(rt2.resolve_container_cgroup_dir(&sb), Some(cg_dir.clone()));

        fs::remove_dir_all(&cg_dir).expect("rmdir cg");
        assert_eq!(rt2.get_cached_cgroup_dir(sb.as_str()), None);
        assert_eq!(rt2.resolve_container_cgroup_dir(&sb), None);

        assert_eq!(
            GVisorRuntime::parse_cgroup_v2_rel_path("0::/mabox/sb1\n"),
            Some("mabox/sb1")
        );
        assert_eq!(GVisorRuntime::parse_cgroup_v2_rel_path("0::/\n"), None);
        assert_eq!(
            GVisorRuntime::parse_cgroup_v2_rel_path("1:cpu:/legacy\n"),
            None
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gvisor_vfs_transport_probe_annotations_and_direct_lisafs_auto_promotion_issue_101() {
        // 1) Pure transport capability parser covers all 3 Pareto tiers.
        assert_eq!(
            parse_runsc_vfs_transport_probe("  --lisafs-mounts string\n  --directfs\n"),
            GVisorVfsTransportMode::DirectLisafsUds
        );
        assert_eq!(
            parse_runsc_vfs_transport_probe("  -lisafs-mounts string\n"),
            GVisorVfsTransportMode::DirectLisafsUds
        );
        assert_eq!(
            parse_runsc_vfs_transport_probe("  --directfs (default true)\n  --overlay2\n"),
            GVisorVfsTransportMode::DirectFsHostFuse
        );
        assert_eq!(
            parse_runsc_vfs_transport_probe("  -directfs\n"),
            GVisorVfsTransportMode::DirectFsHostFuse
        );
        assert_eq!(
            parse_runsc_vfs_transport_probe("  --platform=systrap\n"),
            GVisorVfsTransportMode::GoferHostFuse
        );
        assert_eq!(
            resolve_runsc_vfs_transport_mode("  --lisafs-mounts\n  --directfs\n", true),
            GVisorVfsTransportMode::DirectFsHostFuse
        );
        assert_eq!(
            resolve_runsc_vfs_transport_mode("  --lisafs-mounts\n", true),
            GVisorVfsTransportMode::GoferHostFuse
        );
        assert_eq!(
            resolve_runsc_vfs_transport_mode("  --directfs\n", true),
            GVisorVfsTransportMode::DirectFsHostFuse
        );

        // 2) Mount-hint name sanitizer strips dots (required by runsc PodMountHints) and deduplicates.
        let mut used = HashSet::new();
        assert_eq!(
            sanitize_gvisor_mount_hint_name("my-bucket_1.v2/x", &mut used),
            "my-bucket_1_v2_x"
        );
        assert_eq!(
            sanitize_gvisor_mount_hint_name("my-bucket_1.v2/x", &mut used),
            "my-bucket_1_v2_x_2"
        );
        assert_eq!(sanitize_gvisor_mount_hint_name("", &mut used), "vfs");

        // 3) `--lisafs-mounts` formatter returns None on empty and deterministic CSV on populated mounts.
        assert_eq!(format_runsc_lisafs_mounts_arg(&[]), None);
        let lisafs_mounts = vec![
            PreparedLisafsMount {
                mount_name: "model.ro".to_owned(),
                guest_mount_path: "/mnt/model".to_owned(),
                socket_path: PathBuf::from("/run/mabox/lisafs-model.sock"),
                read_only: true,
            },
            PreparedLisafsMount {
                mount_name: "out".to_owned(),
                guest_mount_path: "/mnt/out".to_owned(),
                socket_path: PathBuf::from("/run/mabox/lisafs-out.sock"),
                read_only: false,
            },
        ];
        assert_eq!(
            format_runsc_lisafs_mounts_arg(&lisafs_mounts),
            Some(
                "/mnt/model=/run/mabox/lisafs-model.sock(ro),/mnt/out=/run/mabox/lisafs-out.sock(rw)"
                    .to_owned()
            )
        );

        // 4) OCI config.json emits valid upstream `dev.gvisor.spec.mount.<name>.*` PodMountHints
        //    for host FUSE bind-mounts AND `dev.mabox.vfs.lisafs.<name>.*` for direct lisafs mounts.
        let spec = SandboxSpec {
            image_ref: "alpine:3.20".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(5),
        };
        let policy = SandboxPolicy::default();
        let doc = build_gvisor_oci_spec_json_with_options(
            "sb-vfs-101",
            &spec,
            &policy,
            &[],
            GVisorNetworkMode::None,
            DEFAULT_PIDS_LIMIT,
            &GVisorSpecOverrides {
                extra_vfs_binds: vec![
                    PreparedHostVfsBind {
                        mount_name: "data.bucket".to_owned(),
                        host_dir: PathBuf::from("/var/lib/mabox/mnt/data"),
                        guest_mount_path: "/mnt/data".to_owned(),
                        read_only: true,
                    },
                    PreparedHostVfsBind {
                        mount_name: "work".to_owned(),
                        host_dir: PathBuf::from("/var/lib/mabox/mnt/work"),
                        guest_mount_path: "/mnt/work".to_owned(),
                        read_only: false,
                    },
                ],
                extra_lisafs_mounts: lisafs_mounts,
                ..GVisorSpecOverrides::default()
            },
        );
        let ann = doc["annotations"].as_object().expect("annotations object");
        assert_eq!(
            ann.get("dev.gvisor.spec.mount.data_bucket.source"),
            Some(&json!("/var/lib/mabox/mnt/data"))
        );
        assert_eq!(
            ann.get("dev.gvisor.spec.mount.data_bucket.type"),
            Some(&json!("bind"))
        );
        assert_eq!(
            ann.get("dev.gvisor.spec.mount.data_bucket.share"),
            Some(&json!("shared"))
        );
        assert_eq!(
            ann.get("dev.gvisor.spec.mount.data_bucket.options"),
            Some(&json!("ro,nosuid,nodev"))
        );
        assert_eq!(
            ann.get("dev.gvisor.spec.mount.work.options"),
            Some(&json!("rw,nosuid,nodev"))
        );
        assert_eq!(
            ann.get("dev.mabox.vfs.lisafs.model_ro.socket"),
            Some(&json!("/run/mabox/lisafs-model.sock"))
        );
        assert_eq!(
            ann.get("dev.mabox.vfs.lisafs.model_ro.destination"),
            Some(&json!("/mnt/model"))
        );
        assert_eq!(
            ann.get("dev.mabox.vfs.lisafs.model_ro.mode"),
            Some(&json!("ro"))
        );
        assert_eq!(ann.get("dev.mabox.vfs.lisafs.out.mode"), Some(&json!("rw")));

        // 5) End-to-end mock-`runsc` launch verifies DirectLisafsUds auto-promotion + live UDS
        //    socket round-trip + clean fallback when `runsc` only advertises `--directfs`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            use std::os::unix::net::UnixStream;

            // Keep Unix socket path short (<104 bytes macOS SUN_LEN / <108 bytes Linux).
            let dir = PathBuf::from(format!("/tmp/mbx-gv101-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let rootfs_src = dir.join("img");
            fs::create_dir_all(rootfs_src.join("bin")).unwrap();
            fs::write(rootfs_src.join("bin/sh"), b"#!/bin/sh\n").unwrap();

            let args_log = dir.join("args.log");
            let mock_lisafs_runsc = dir.join("runsc-l.sh");
            fs::write(
                &mock_lisafs_runsc,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = \"--help\" ]; then\n  echo '  --directfs'\n  echo '  --lisafs-mounts string'\n  exit 0\nfi\nif [ \"$1\" = \"--version\" ]; then\n  echo 'runsc version release-20260101.0'\n  exit 0\nfi\necho \"$*\" >> '{}'\nexit 0\n",
                    args_log.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&mock_lisafs_runsc, fs::Permissions::from_mode(0o755)).unwrap();

            let vfs_mgr = Arc::new(
                SandboxVfsManager::new(
                    dir.join("vfs"),
                    mabox_vfs::OutboundEndpointPolicy::default(),
                )
                .unwrap(),
            );
            let mut cfg = GVisorRuntimeConfig::new(&mock_lisafs_runsc, &dir, dir.join("st"))
                .with_overlayfs(false)
                .with_vfs_manager(Arc::clone(&vfs_mgr));
            cfg.network_mode = GVisorNetworkMode::None;
            cfg.network_backend = GVisorNetworkBackend::DryRun;
            let mut rt = GVisorRuntime::new(cfg);
            assert_eq!(
                rt.vfs_transport_mode(),
                GVisorVfsTransportMode::DirectLisafsUds
            );

            let sb_id = SandboxId::new("sb-l101").unwrap();
            let sb_spec = SandboxSpec {
                image_ref: rootfs_src.display().to_string(),
                vcpu_count: 1,
                memory_mib: 256,
                hard_ttl: None,
                lease_ttl: None,
                renewal_window: Duration::from_secs(5),
            };
            let mut sb_policy = SandboxPolicy::default();
            let mut vfs_opts = BTreeMap::new();
            vfs_opts.insert("seed.hello.txt".to_owned(), "from-lisafs".to_owned());
            sb_policy.mounts.push(mabox_control::MountSpec {
                name: "memvfs".to_owned(),
                mount_path: "/mnt/memvfs".to_owned(),
                kind: MountKind::VirtualFs,
                read_only: false,
                virtual_fs: Some(mabox_control::VirtualFsMountConfig {
                    plugin_name: "memory".to_owned(),
                    endpoint: None,
                    options: vfs_opts,
                }),
                ..mabox_control::MountSpec::default()
            });
            rt.launch_with_policy(&sb_id, &sb_spec, &sb_policy).unwrap();
            assert_eq!(
                rt.sandbox_vfs_transport(&sb_id),
                Some(GVisorVfsTransportMode::DirectLisafsUds)
            );
            let recorded_args = fs::read_to_string(&args_log).unwrap();
            let expected_sock = dir.join("st/bundles/sb-l101/lisafs/lisafs-memvfs.sock");
            assert!(
                recorded_args.contains(&format!(
                    "--lisafs-mounts=/mnt/memvfs={}(rw)",
                    expected_sock.display()
                )),
                "expected --lisafs-mounts flag in runsc args, got: {recorded_args}"
            );
            assert!(expected_sock.exists(), "lisafs UDS socket must be live");

            // Connect directly to the live bound lisafs UDS and perform a real MOUNT RPC.
            let mut stream = UnixStream::connect(&expected_sock).unwrap();
            mabox_vfs::write_lisafs_message(&mut stream, mabox_vfs::lisafs_msg_id::MOUNT, &[])
                .unwrap();
            let reply = mabox_vfs::read_lisafs_message_opt(&mut stream)
                .unwrap()
                .unwrap();
            assert_eq!(reply.msg_id, mabox_vfs::lisafs_msg_id::MOUNT);
            drop(stream);

            rt.destroy(&sb_id).unwrap();
            assert!(!expected_sock.exists(), "destroy must tear down lisafs UDS");

            // Fallback check: stock `runsc` with `--directfs` only (no `--lisafs-mounts`)
            // selects DirectFsHostFuse and does NOT spawn orphaned lisafs sockets.
            let mock_directfs_runsc = dir.join("runsc-df.sh");
            fs::write(
                &mock_directfs_runsc,
                "#!/bin/sh\nif [ \"$1\" = \"--help\" ]; then\n  echo '  --directfs'\n  exit 0\nfi\nexit 0\n",
            )
            .unwrap();
            fs::set_permissions(&mock_directfs_runsc, fs::Permissions::from_mode(0o755)).unwrap();
            let mut cfg_fb =
                GVisorRuntimeConfig::new(&mock_directfs_runsc, &dir, dir.join("st-df"))
                    .with_overlayfs(false)
                    .with_vfs_manager(Arc::clone(&vfs_mgr));
            cfg_fb.network_mode = GVisorNetworkMode::None;
            cfg_fb.network_backend = GVisorNetworkBackend::DryRun;
            let mut rt_fb = GVisorRuntime::new(cfg_fb);
            assert_eq!(
                rt_fb.vfs_transport_mode(),
                GVisorVfsTransportMode::DirectFsHostFuse
            );
            let sb_fb = SandboxId::new("sb-df101").unwrap();
            let empty_policy = SandboxPolicy::default();
            rt_fb
                .launch_with_policy(&sb_fb, &sb_spec, &empty_policy)
                .unwrap();
            assert_eq!(
                rt_fb.sandbox_vfs_transport(&sb_fb),
                Some(GVisorVfsTransportMode::DirectFsHostFuse)
            );
            assert!(!dir.join("st-df/bundles/sb-df101/lisafs").exists());
            rt_fb.destroy(&sb_fb).unwrap();

            // Non-DirectLisafsUds with a VFS mount enters the host-FUSE bind fallback path
            // (attaching into vfs_mgr without spawning orphaned lisafs sockets).
            let sb_fb_vfs = SandboxId::new("sb-dfvfs").unwrap();
            match rt_fb.launch_with_policy(&sb_fb_vfs, &sb_spec, &sb_policy) {
                Ok(()) => {
                    assert!(vfs_mgr.get_engine(sb_fb_vfs.as_str(), "memvfs").is_ok());
                    assert!(!dir.join("st-df/bundles/sb-dfvfs/lisafs").exists());
                    rt_fb.destroy(&sb_fb_vfs).unwrap();
                }
                Err(err) => {
                    assert!(
                        err.to_string().contains("failed to attach VFS mount"),
                        "unexpected DirectFsHostFuse VFS fallback error: {err}"
                    );
                }
            }

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[cfg(unix)]
    #[test]
    fn probe_runsc_erofs_support_reads_runsc_flags_for_2026_releases() {
        let dir = temp_dir("runsc-flags-2026");
        let fake_runsc = dir.join("fake-runsc-2026.sh");
        // Emulates `runsc release-20261214.0`: `--help` lists only subcommands
        // (no `--overlay2`), while `runsc flags` prints top-level flags including
        // `-overlay2` (even when exiting non-zero like Go's flag usage), and
        // `runsc version` prints the release date after `--version` exits 1 with
        // an error message on stderr.
        let script = r#"#!/bin/sh
case "$1" in
  --version)
    echo "unknown flag: --version" >&2
    exit 1
    ;;
  version)
    echo "runsc version release-20261214.0"
    echo "spec: 1.1.0-rc.1"
    ;;
  --help)
    echo "Usage: runsc [flags] <subcommand>"
    echo "Subcommands: boot, checkpoint, create, delete, do, events, exec, flags, kill, list, ps, restore, run, spec, start, state, wait"
    ;;
  flags)
    echo "  -overlay2 string"
    echo "        wrap mount with overlay (default \"root:self\")"
    echo "  -nvproxy"
    exit 2
    ;;
esac
"#;
        crate::test_script_util::write_executable_test_script(&fake_runsc, script);

        let caps = probe_runsc_erofs_support(&fake_runsc);
        assert!(caps.supported, "expected EROFS supported: {caps:?}");
        assert!(
            caps.overlay2_supported,
            "expected overlay2 detected via `runsc flags`: {caps:?}"
        );
        assert_eq!(
            caps.runsc_version.as_deref(),
            Some("runsc version release-20261214.0")
        );

        // Even without a parseable `release-` date, `runsc flags` advertising
        // `-overlay2` + `erofs` must detect `overlay2_supported=true`.
        let fake_custom = dir.join("fake-runsc-custom.sh");
        let custom_script = r#"#!/bin/sh
case "$1" in
  --version)
    echo "runsc dev build"
    ;;
  --help)
    echo "Usage: runsc [flags] <subcommand>"
    ;;
  flags)
    echo "  -overlay2 string"
    echo "  erofs rootfs support"
    ;;
esac
"#;
        crate::test_script_util::write_executable_test_script(&fake_custom, custom_script);
        let custom_caps = probe_runsc_erofs_support(&fake_custom);
        assert!(custom_caps.supported);
        assert!(custom_caps.overlay2_supported);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn gvisor_checkpoint_skips_filestore_and_populates_host_resolv_conf() {
        assert!(is_gvisor_filestore_entry(std::ffi::OsStr::new(
            ".gvisor.filestore.rlvr-slim"
        )));
        assert!(!is_gvisor_filestore_entry(std::ffi::OsStr::new(
            "weights.safetensors"
        )));
        assert!(!is_gvisor_filestore_entry(std::ffi::OsStr::new(
            ".gvisor.other"
        )));

        // Verify `render_gvisor_host_resolv_conf` preserves usable host nameservers
        // and falls back to public resolvers for loopback stubs / empty files.
        let stub_rendered = render_gvisor_host_resolv_conf(Some(
            "# systemd-resolved stub\nnameserver 127.0.0.53\nnameserver ::1\noptions edns0\n",
        ));
        assert!(stub_rendered.contains("nameserver 1.1.1.1"));
        assert!(stub_rendered.contains("nameserver 8.8.8.8"));
        assert!(!stub_rendered.contains("127.0.0.53"));

        let empty_rendered = render_gvisor_host_resolv_conf(None);
        assert!(empty_rendered.contains("nameserver 1.1.1.1"));

        let real_rendered = render_gvisor_host_resolv_conf(Some(
            "# host dns\n; semicolon comment\n\nsearch prod.internal\ndomain corp.local\noptions edns0\nnameserver 127.0.0.53\nnameserver 10.0.0.2\n",
        ));
        assert!(real_rendered.contains("nameserver 10.0.0.2"));
        assert!(real_rendered.contains("search prod.internal"));
        assert!(real_rendered.contains("domain corp.local"));
        assert!(real_rendered.contains("options edns0"));
        assert!(!real_rendered.contains("127.0.0.53"));
        assert!(!real_rendered.contains("# host dns"));
        assert!(!real_rendered.contains("; semicolon"));

        // Direct unit coverage for pure #279 policy/staging/allocation helpers.
        let deny_net = NetworkPolicy {
            default_egress: NetworkAction::Deny,
            ..NetworkPolicy::default()
        };
        assert!(!host_network_egress_allowed(&deny_net));
        let allow_net = NetworkPolicy {
            default_egress: NetworkAction::Allow,
            ..NetworkPolicy::default()
        };
        assert!(host_network_egress_allowed(&allow_net));
        let host_allow_net = NetworkPolicy {
            default_egress: NetworkAction::Deny,
            allowed_hosts: vec!["example.com".to_owned()],
            ..NetworkPolicy::default()
        };
        assert!(host_network_egress_allowed(&host_allow_net));
        let ingress_rule_net = NetworkPolicy {
            default_egress: NetworkAction::Deny,
            rules: vec![mabox_control::NetworkRule {
                direction: NetworkDirection::Ingress,
                action: NetworkAction::Allow,
                protocol: "tcp".to_owned(),
                cidr: "0.0.0.0/0".to_owned(),
                port_start: 80,
                port_end: 80,
            }],
            ..NetworkPolicy::default()
        };
        assert!(!host_network_egress_allowed(&ingress_rule_net));
        let egress_rule_net = NetworkPolicy {
            default_egress: NetworkAction::Deny,
            rules: vec![mabox_control::NetworkRule {
                direction: NetworkDirection::Egress,
                action: NetworkAction::Allow,
                protocol: "tcp".to_owned(),
                cidr: "0.0.0.0/0".to_owned(),
                port_start: 443,
                port_end: 443,
            }],
            ..NetworkPolicy::default()
        };
        assert!(host_network_egress_allowed(&egress_rule_net));
        let egress_deny_rule_net = NetworkPolicy {
            default_egress: NetworkAction::Deny,
            rules: vec![mabox_control::NetworkRule {
                direction: NetworkDirection::Egress,
                action: NetworkAction::Deny,
                protocol: "tcp".to_owned(),
                cidr: "0.0.0.0/0".to_owned(),
                port_start: 443,
                port_end: 443,
            }],
            ..NetworkPolicy::default()
        };
        assert!(!host_network_egress_allowed(&egress_deny_rule_net));

        let caps_unsupported_with_overlay2 = RunscErofsCapabilities {
            supported: false,
            overlay2_supported: true,
            runsc_version: None,
            detail: None,
        };
        assert_eq!(
            resolve_gvisor_erofs_overlay2_self(&caps_unsupported_with_overlay2, false),
            None
        );
        assert_eq!(
            resolve_gvisor_erofs_overlay2_self(&caps_unsupported_with_overlay2, true),
            None
        );
        let caps_supported_no_overlay2 = RunscErofsCapabilities {
            supported: true,
            overlay2_supported: false,
            runsc_version: None,
            detail: None,
        };
        assert_eq!(
            resolve_gvisor_erofs_overlay2_self(&caps_supported_no_overlay2, false),
            None
        );
        assert_eq!(
            resolve_gvisor_erofs_overlay2_self(&caps_supported_no_overlay2, true),
            Some(false)
        );
        let caps_supported_with_overlay2 = RunscErofsCapabilities {
            supported: true,
            overlay2_supported: true,
            runsc_version: None,
            detail: None,
        };
        assert_eq!(
            resolve_gvisor_erofs_overlay2_self(&caps_supported_with_overlay2, false),
            Some(true)
        );
        assert_eq!(
            resolve_gvisor_erofs_overlay2_self(&caps_supported_with_overlay2, true),
            Some(false)
        );

        let cp_probe_dir = temp_dir("gv-stage-and-alloc");
        assert_eq!(gvisor_snapshot_stage_dir(&cp_probe_dir, true), None);
        assert_eq!(
            gvisor_snapshot_stage_dir(&cp_probe_dir, false),
            Some(cp_probe_dir.join(".live-stage"))
        );
        let upper_probe = cp_probe_dir.join("upper");
        let rootfs_probe = cp_probe_dir.join("rootfs");
        fs::create_dir_all(&upper_probe).expect("mkdir upper");
        fs::create_dir_all(&rootfs_probe).expect("mkdir rootfs");
        assert_eq!(
            select_gvisor_snapshot_archive_source(
                true,
                upper_probe.clone(),
                rootfs_probe.clone(),
                "ubuntu:24.04",
            ),
            (upper_probe.clone(), true, Some("ubuntu:24.04".to_owned()))
        );
        assert_eq!(
            select_gvisor_snapshot_archive_source(
                true,
                upper_probe.clone(),
                rootfs_probe.clone(),
                "   ",
            ),
            (rootfs_probe.clone(), false, None)
        );
        assert_eq!(
            select_gvisor_snapshot_archive_source(
                false,
                upper_probe.clone(),
                rootfs_probe.clone(),
                "ubuntu:24.04",
            ),
            (rootfs_probe.clone(), false, None)
        );
        assert_eq!(
            select_gvisor_snapshot_archive_source(
                true,
                cp_probe_dir.join("missing-upper"),
                rootfs_probe.clone(),
                "ubuntu:24.04",
            ),
            (rootfs_probe.clone(), false, None)
        );
        let nested_alloc = cp_probe_dir.join("alloc/sub");
        fs::create_dir_all(&nested_alloc).expect("mkdir nested");
        fs::write(nested_alloc.join("app.bin"), vec![0x11_u8; 16 * 1024]).expect("write app");
        fs::write(
            cp_probe_dir.join("alloc/.gvisor.filestore.sb1"),
            vec![0x22_u8; 64 * 1024],
        )
        .expect("write filestore");
        let (est_normal, est_filestore) =
            estimate_gvisor_dir_allocated_bytes(&cp_probe_dir.join("alloc"));
        assert!(
            (4096..=16 * 1024).contains(&est_normal),
            "expected non-filestore physical bytes in [4KiB, 16KiB], got {est_normal}"
        );
        assert!(
            (32 * 1024..=64 * 1024).contains(&est_filestore),
            "expected filestore physical bytes in [32KiB, 64KiB], got {est_filestore}"
        );
        assert!(est_filestore > est_normal);
        let _ = fs::remove_dir_all(&cp_probe_dir);

        // Verify symlink replacement in `write_gvisor_host_resolv_conf`.
        let dir = temp_dir("gv-filestore-dns");
        let sym_root = dir.join("sym-root");
        fs::create_dir_all(sym_root.join("etc")).expect("mkdir etc");
        std::os::unix::fs::symlink(
            "/nonexistent/stub-resolv.conf",
            sym_root.join("etc/resolv.conf"),
        )
        .expect("dangling symlink");
        let host_resolv = dir.join("host-resolv.conf");
        fs::write(&host_resolv, "nameserver 9.9.9.9\n").expect("write host resolv");
        write_gvisor_host_resolv_conf(&sym_root, &host_resolv).expect("overwrite dangling symlink");
        assert_eq!(
            fs::read_to_string(sym_root.join("etc/resolv.conf")).expect("read resolv"),
            "nameserver 9.9.9.9\n"
        );

        // End-to-end mock runsc: launch with `GVisorNetworkMode::Host`, plant a
        // 4 MiB `.gvisor.filestore.sb-gv-dedup` alongside a 16-byte app file,
        // then pause + snapshot and assert `rootfs.tar` excludes the filestore.
        let fake_runsc = dir.join("fake-runsc.sh");
        let script = r#"#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    --root) shift 2 ;;
    --platform=*|--network=*|--nvproxy|--nvproxy-docker=*|--overlay2=*) shift ;;
    *) break ;;
  esac
done
cmd="$1"; shift
case "$cmd" in
  --version) echo "runsc version release-20261214.0" ;;
  flags) echo "  -overlay2 string" ;;
  --help) echo "Usage: runsc" ;;
  checkpoint)
    img=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --image-path) img="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    mkdir -p "$img"
    printf 'mock-pages' > "$img/pages.img"
    ;;
  run|pause|resume|kill|delete|exec|restore) exit 0 ;;
esac
"#;
        crate::test_script_util::write_executable_test_script(&fake_runsc, script);

        let base_rootfs = dir.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("etc")).expect("mkdir base etc");
        fs::write(base_rootfs.join("etc/resolv.conf"), "").expect("empty base resolv");

        let mut cfg = GVisorRuntimeConfig::new(&fake_runsc, dir.join("bundles"), dir.join("state"))
            .with_network_mode(GVisorNetworkMode::Host)
            .with_overlayfs(false)
            .with_pull_remote_oci_images(false);
        cfg.default_rootfs_dir = Some(base_rootfs.clone());
        let mut rt = GVisorRuntime::new(cfg);

        let sb = SandboxId::new("sb-gv-dedup").expect("id");
        let spec = SandboxSpec {
            image_ref: base_rootfs.display().to_string(),
            vcpu_count: 2,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let policy = SandboxPolicy {
            network: NetworkPolicy {
                default_egress: NetworkAction::Allow,
                ..NetworkPolicy::default()
            },
            ..SandboxPolicy::default()
        };
        rt.launch_with_policy(&sb, &spec, &policy)
            .expect("launch host-network gvisor sandbox");

        // Confirm `/etc/resolv.conf` was populated automatically under `network=host`.
        let bundle_rootfs = dir.join("state/bundles/sb-gv-dedup/rootfs");
        let resolv_after =
            fs::read_to_string(bundle_rootfs.join("etc/resolv.conf")).expect("read resolv.conf");
        assert!(
            resolv_after.contains("nameserver "),
            "expected populated /etc/resolv.conf under network=host, got: {resolv_after:?}"
        );

        // Plant a 4 MiB `.gvisor.filestore.sb-gv-dedup` and a small real file.
        fs::write(
            bundle_rootfs.join(".gvisor.filestore.sb-gv-dedup"),
            vec![0xAB_u8; 4 * 1024 * 1024],
        )
        .expect("write filestore");
        fs::write(bundle_rootfs.join("hello.txt"), b"keep-me-in-tar\n").expect("write hello");

        rt.pause(&sb).expect("pause");
        let cp = CheckpointRef::new("cp-dedup").with_local_only(true);
        rt.snapshot(&sb, &cp).expect("snapshot");

        let tar_path = dir.join("state/checkpoints/sb-gv-dedup/cp-dedup/rootfs.tar");
        let tar_len = fs::metadata(&tar_path).expect("stat rootfs.tar").len();
        assert!(
            tar_len < 1024 * 1024,
            "rootfs.tar must skip 4 MiB .gvisor.filestore.* (got {tar_len} bytes)"
        );
        let tar_file = fs::File::open(&tar_path).expect("open tar");
        let mut archive = tar::Archive::new(tar_file);
        let entry_names: Vec<String> = archive
            .entries()
            .expect("entries")
            .flatten()
            .filter_map(|e| e.path().ok().map(|p| p.display().to_string()))
            .collect();
        assert!(
            entry_names.iter().any(|n| n.ends_with("hello.txt")),
            "expected hello.txt in rootfs.tar: {entry_names:?}"
        );
        assert!(
            !entry_names.iter().any(|n| n.contains(".gvisor.filestore.")),
            "rootfs.tar must not contain .gvisor.filestore.*: {entry_names:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn gvisor_nvproxy_discovers_and_mounts_host_nvidia_userspace_libs() {
        let dir = temp_dir("gv-nv-userspace");
        let lib_dir = dir.join("usr/lib/x86_64-linux-gnu");
        let bin_dir = dir.join("usr/bin");
        fs::create_dir_all(&lib_dir).expect("mkdir lib");
        fs::create_dir_all(&bin_dir).expect("mkdir bin");

        let real_cuda = lib_dir.join("libcuda.so.580.196.07");
        fs::write(&real_cuda, b"fake-libcuda").expect("write libcuda");
        std::os::unix::fs::symlink(&real_cuda, lib_dir.join("libcuda.so.1")).expect("sym libcuda");
        fs::write(lib_dir.join("libnvidia-ml.so.1"), b"fake-nvml").expect("write nvml");
        fs::write(
            lib_dir.join("libnvidia-ptxjitcompiler.so.1"),
            b"fake-ptxjit",
        )
        .expect("write ptxjit");
        fs::write(
            lib_dir.join("libnvidia-gpucomp.so.580.196.07"),
            b"fake-gpucomp",
        )
        .expect("write gpucomp");
        fs::write(lib_dir.join("libc.so.6"), b"unrelated").expect("write libc");
        fs::write(bin_dir.join("nvidia-smi"), b"fake-smi").expect("write smi");

        let discovered =
            discover_host_nvidia_userspace_mounts_in(&[lib_dir.as_path()], &[bin_dir.as_path()]);
        let dests: Vec<&str> = discovered.iter().map(|m| m.destination.as_str()).collect();
        assert!(
            dests.iter().any(|d| d.ends_with("/libcuda.so.1")),
            "expected libcuda.so.1: {dests:?}"
        );
        assert!(
            dests.iter().any(|d| d.ends_with("/libcuda.so.580.196.07")),
            "expected versioned libcuda: {dests:?}"
        );
        assert!(
            dests.iter().any(|d| d.ends_with("/libnvidia-ml.so.1")),
            "expected libnvidia-ml.so.1: {dests:?}"
        );
        assert!(
            dests
                .iter()
                .any(|d| d.ends_with("/libnvidia-ptxjitcompiler.so.1")),
            "expected libnvidia-ptxjitcompiler.so.1: {dests:?}"
        );
        assert!(
            dests
                .iter()
                .any(|d| d.ends_with("/libnvidia-gpucomp.so.580.196.07")),
            "expected libnvidia-gpucomp: {dests:?}"
        );
        assert!(
            dests.contains(&"/usr/bin/nvidia-smi"),
            "expected /usr/bin/nvidia-smi: {dests:?}"
        );
        assert!(
            !dests.iter().any(|d| d.ends_with("/libc.so.6")),
            "must not mount unrelated host libc: {dests:?}"
        );

        let spec = SandboxSpec {
            image_ref: "ubuntu:24.04".to_owned(),
            vcpu_count: 4,
            memory_mib: 4096,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let policy = SandboxPolicy {
            gpu_count: 1,
            ..SandboxPolicy::default()
        };
        let doc = build_gvisor_oci_spec_json_with_options(
            "sb-gv-nvlibs",
            &spec,
            &policy,
            &["0".to_owned()],
            GVisorNetworkMode::Host,
            512,
            &GVisorSpecOverrides {
                nvproxy_host_spec: Some(GVisorNvproxyHostSpec {
                    nvidia_uvm_major: 236,
                    userspace_mounts: discovered.clone(),
                    ..GVisorNvproxyHostSpec::default()
                }),
                ..GVisorSpecOverrides::default()
            },
        );
        let mounts = doc["mounts"].as_array().expect("mounts");
        let smi_mount = mounts
            .iter()
            .find(|m| m["destination"] == "/usr/bin/nvidia-smi")
            .expect("nvidia-smi bind mount");
        let opts: Vec<&str> = smi_mount["options"]
            .as_array()
            .expect("opts")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(opts.contains(&"ro") && opts.contains(&"nosuid") && opts.contains(&"nodev"));

        let envs = doc["process"]["env"].as_array().expect("env");
        let ld_path = envs
            .iter()
            .filter_map(Value::as_str)
            .find(|e| e.starts_with("LD_LIBRARY_PATH="))
            .expect("LD_LIBRARY_PATH env");
        let expected_lib_dir = lib_dir.display().to_string();
        assert_eq!(
            ld_path,
            format!("LD_LIBRARY_PATH={expected_lib_dir}"),
            "LD_LIBRARY_PATH must equal host NVIDIA lib dir without a leading colon"
        );

        // When `LD_LIBRARY_PATH` is already populated in policy/OCI env, append with `:`
        // and never duplicate an already-present directory.
        let mut policy_with_ld = policy.clone();
        policy_with_ld
            .template_env
            .insert("LD_LIBRARY_PATH".to_owned(), "/opt/custom/lib".to_owned());
        let doc_appended = build_gvisor_oci_spec_json_with_options(
            "sb-gv-nvlibs-append",
            &spec,
            &policy_with_ld,
            &["0".to_owned()],
            GVisorNetworkMode::Host,
            512,
            &GVisorSpecOverrides {
                nvproxy_host_spec: Some(GVisorNvproxyHostSpec {
                    nvidia_uvm_major: 236,
                    userspace_mounts: discovered.clone(),
                    ..GVisorNvproxyHostSpec::default()
                }),
                ..GVisorSpecOverrides::default()
            },
        );
        let ld_appended = doc_appended["process"]["env"]
            .as_array()
            .expect("env")
            .iter()
            .filter_map(Value::as_str)
            .find(|e| e.starts_with("LD_LIBRARY_PATH="))
            .expect("appended LD_LIBRARY_PATH");
        assert_eq!(
            ld_appended,
            format!("LD_LIBRARY_PATH=/opt/custom/lib:{expected_lib_dir}")
        );

        policy_with_ld
            .template_env
            .insert("LD_LIBRARY_PATH".to_owned(), expected_lib_dir.clone());
        let doc_deduped = build_gvisor_oci_spec_json_with_options(
            "sb-gv-nvlibs-dedup",
            &spec,
            &policy_with_ld,
            &["0".to_owned()],
            GVisorNetworkMode::Host,
            512,
            &GVisorSpecOverrides {
                nvproxy_host_spec: Some(GVisorNvproxyHostSpec {
                    nvidia_uvm_major: 236,
                    userspace_mounts: discovered,
                    ..GVisorNvproxyHostSpec::default()
                }),
                ..GVisorSpecOverrides::default()
            },
        );
        let ld_deduped = doc_deduped["process"]["env"]
            .as_array()
            .expect("env")
            .iter()
            .filter_map(Value::as_str)
            .find(|e| e.starts_with("LD_LIBRARY_PATH="))
            .expect("deduped LD_LIBRARY_PATH");
        assert_eq!(ld_deduped, format!("LD_LIBRARY_PATH={expected_lib_dir}"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gvisor_oci_spec_applies_surplus_cpuset_and_cgroup_weights_issue_235() {
        let spec = SandboxSpec {
            image_ref: "alpine:latest".to_owned(),
            vcpu_count: 2,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let policy = SandboxPolicy::default();
        let doc = build_gvisor_oci_spec_json_with_options(
            "sb-gv-surplus",
            &spec,
            &policy,
            &[],
            GVisorNetworkMode::None,
            512,
            &GVisorSpecOverrides {
                cpuset_cpus: Some("24-191".to_owned()),
                cpu_weight: Some(100),
                io_weight: Some(50),
                ..GVisorSpecOverrides::default()
            },
        );
        assert_eq!(doc["linux"]["resources"]["cpu"]["cpus"], "24-191");
        assert_eq!(doc["linux"]["resources"]["unified"]["cpu.weight"], "100");
        assert_eq!(
            doc["linux"]["resources"]["unified"]["io.weight"],
            "default 50"
        );

        let partition = mabox_core::fsm::node::derive_host_resource_partition(
            8, 16_384, 4_096, 512, None, None, None,
        )
        .expect("partition");
        assert_eq!(
            resolve_surplus_spec_overrides(Some(&partition), true, Some("0-1".to_owned())),
            (Some("2-7".to_owned()), Some(100), Some(50))
        );
        assert_eq!(
            resolve_surplus_spec_overrides(Some(&partition), false, Some("0-1".to_owned())),
            (Some("0-1".to_owned()), None, None)
        );
        assert_eq!(
            resolve_surplus_spec_overrides(None, true, Some("0-1".to_owned())),
            (Some("0-1".to_owned()), None, None)
        );
        assert_eq!(
            resolve_surplus_spec_overrides(None, true, None),
            (None, None, None)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gvisor_package_cache_mounts_overlay_injects_env_and_rejects_cross_tenant() {
        use mabox_control::{
            PackageCacheEcosystem, PackageCacheScope, ResolvedPackageCacheLayer,
            build_package_cache_env,
        };

        let dir =
            std::env::temp_dir().join(format!("mabox-gvisor-pkg-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cache_src = dir.join("pnpm-store");
        let bundle_a = dir.join("bundles/sb-a");
        let bundle_b = dir.join("bundles/sb-b");
        fs::create_dir_all(&cache_src).expect("cache src");
        fs::create_dir_all(&bundle_a).expect("bundle a");
        fs::create_dir_all(&bundle_b).expect("bundle b");
        fs::write(cache_src.join("pkg.tgz"), b"immutable-tarball").expect("tgz");
        let dir_sha = crate::package_cache::compute_dir_sha256(&cache_src).expect("sha");

        let cfg = GVisorRuntimeConfig::new("runsc", dir.join("bundles"), dir.join("state"))
            .with_overlayfs(false);
        let rt = GVisorRuntime::new(cfg);

        let pub_pnpm = ResolvedPackageCacheLayer {
            cache_ref: "pnpm-store@1.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Pnpm,
            scope: PackageCacheScope::PublicImmutable,
            artifact_ref: cache_src.display().to_string(),
            sha256: Some(dir_sha),
            mount_path: "/.mabox/pkg-cache/pnpm".to_owned(),
            env_defaults: build_package_cache_env(
                PackageCacheEcosystem::Pnpm,
                "/.mabox/pkg-cache/pnpm",
                &BTreeMap::new(),
            ),
        };
        let mut pol = SandboxPolicy::default();
        pol.labels
            .insert("mabox.tenant".to_owned(), "tenant-a".to_owned());
        pol.resolved_package_caches = vec![pub_pnpm];

        let mounts = rt
            .prepare_policy_mounts(&bundle_a, &pol)
            .expect("prepare gvisor pkg cache");
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0]["destination"], "/.mabox/pkg-cache/pnpm");
        let merged = PathBuf::from(mounts[0]["source"].as_str().expect("source str"));
        assert_eq!(
            fs::read(merged.join("pkg.tgz")).expect("read"),
            b"immutable-tarball"
        );
        fs::write(merged.join("pkg.tgz"), b"mutated-in-gvisor").expect("mutate");
        assert_eq!(
            fs::read(cache_src.join("pkg.tgz")).expect("lower intact"),
            b"immutable-tarball"
        );

        let spec = SandboxSpec {
            image_ref: "oci://example/node:22".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            lease_ttl: None,
            hard_ttl: None,
            renewal_window: std::time::Duration::from_secs(30),
        };
        let oci = build_gvisor_oci_spec_json_with_options(
            "sb-gv-a",
            &spec,
            &pol,
            &["0".to_owned()],
            GVisorNetworkMode::None,
            256,
            &GVisorSpecOverrides {
                extra_mounts: mounts,
                ..GVisorSpecOverrides::default()
            },
        );
        let envs = oci["process"]["env"].as_array().expect("env array");
        assert!(
            envs.iter()
                .any(|v| v.as_str() == Some("PNPM_STORE_DIR=/.mabox/pkg-cache/pnpm"))
        );

        let mut cross = SandboxPolicy::default();
        cross
            .labels
            .insert("mabox.tenant".to_owned(), "tenant-b".to_owned());
        cross.resolved_package_caches = vec![ResolvedPackageCacheLayer {
            cache_ref: "acme-go@1.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Go,
            scope: PackageCacheScope::TenantPrivate {
                owner_tenant: "tenant-a".to_owned(),
            },
            artifact_ref: cache_src.display().to_string(),
            sha256: None,
            mount_path: "/.mabox/pkg-cache/go".to_owned(),
            env_defaults: BTreeMap::new(),
        }];
        assert!(rt.prepare_policy_mounts(&bundle_b, &cross).is_err());

        // Orphan cleanup reaps unskipped gVisor bundles (including package cache overlays).
        let state_bundles = dir.join("state/bundles");
        let orphan_a = state_bundles.join("sb-gv-orphan");
        let orphan_keep = state_bundles.join("sb-gv-keep");
        fs::create_dir_all(orphan_a.join("pkg-cache/0/merged")).expect("mkdir orphan a");
        fs::create_dir_all(&orphan_keep).expect("mkdir orphan keep");
        let skip = HashSet::from(["sb-gv-keep".to_owned()]);
        let cleaned = rt
            .cleanup_orphaned_sandboxes_skipping(&skip)
            .expect("cleanup gvisor orphans");
        assert_eq!(cleaned, 1);
        assert!(!orphan_a.exists());
        assert!(orphan_keep.exists());
        assert_eq!(
            rt.cleanup_orphaned_sandboxes_skipping(&HashSet::new())
                .expect("cleanup remaining gvisor orphan"),
            1
        );
        assert!(!orphan_keep.exists());

        crate::package_cache::cleanup_sandbox_package_cache_overlays(&bundle_a);
        assert!(!bundle_a.join("pkg-cache").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn gvisor_shared_posix_workspace_emits_shared_bind_hint_forks_and_rejects_block_volumes() {
        let dir = std::env::temp_dir().join(format!("mabox-gvisor-sp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = GVisorRuntimeConfig::new("runsc", dir.join("bundles"), dir.join("state"))
            .with_overlayfs(false);
        let mgr = Arc::new(
            crate::shared_posix::SharedPosixVolumeManager::new(
                dir.join("shared-posix"),
                "gvisor-test",
            )
            .with_kernel_mounts_enabled(false),
        );
        let rt = GVisorRuntime::new(cfg).with_shared_posix_volumes(Arc::clone(&mgr));
        assert_eq!(rt.shared_posix_volumes().root_dir(), mgr.root_dir());

        let mut pol = SandboxPolicy::default();
        pol.labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        pol.mounts.push(mabox_control::MountSpec {
            name: "ws".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/workspace".to_owned(),
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "ws-gv-1".to_owned(),
                driver: mabox_control::VolumeDriverKind::SharedPosix,
                size_mib: 64,
                epoch: 2,
                durable_lsn: 0,
                shared_posix: Some(mabox_control::SharedPosixVolumeConfig::default()),
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        let bundle = dir.join("state/bundles/sb-gv-sp");
        fs::create_dir_all(&bundle).expect("mkdir bundle");
        let mut extra_vfs_binds = Vec::new();
        let mounts = rt
            .prepare_policy_mounts_for_sandbox("sb-gv-sp", &bundle, &pol, &mut extra_vfs_binds)
            .expect("shared_posix gvisor bind");
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0]["destination"], "/workspace");
        assert_eq!(extra_vfs_binds.len(), 1);
        assert_eq!(extra_vfs_binds[0].guest_mount_path, "/workspace");
        assert!(!extra_vfs_binds[0].read_only);
        assert_eq!(mgr.attached_sandbox_count("acme", "ws-gv-1"), 1);

        // Verify `build_gvisor_oci_spec_json_with_options` emits `share=shared` annotation!
        let spec = SandboxSpec {
            image_ref: "rootfs://default".to_owned(),
            vcpu_count: 1,
            memory_mib: 512,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let oci = build_gvisor_oci_spec_json_with_options(
            "sb-gv-sp",
            &spec,
            &pol,
            &[],
            GVisorNetworkMode::None,
            512,
            &GVisorSpecOverrides {
                extra_mounts: mounts,
                extra_vfs_binds,
                ..GVisorSpecOverrides::default()
            },
        );
        assert_eq!(
            oci["annotations"]["dev.gvisor.spec.mount.ws.share"],
            "shared"
        );

        let report = rt
            .fork_volume("acme", "ws-gv-1", "ws-gv-branch", 64)
            .expect("fork");
        assert_eq!(report.target_volume_id, "ws-gv-branch");
        assert!(rt.remove_volume("acme", "ws-gv-1").is_err());

        // Exercise both `read_only: true` and `write_mode: ReadOnly` independently (kills `||`/`==` mutants).
        let mut ro_flag_pol = pol.clone();
        ro_flag_pol.mounts[0].read_only = true;
        ro_flag_pol.mounts[0].write_mode = MountWriteMode::ReadWrite;
        let mut ro_flag_binds = Vec::new();
        rt.prepare_policy_mounts_for_sandbox(
            "sb-gv-ro1",
            &bundle,
            &ro_flag_pol,
            &mut ro_flag_binds,
        )
        .expect("ro flag");
        assert!(ro_flag_binds[0].read_only);

        let mut ro_mode_pol = pol.clone();
        ro_mode_pol.mounts[0].read_only = false;
        ro_mode_pol.mounts[0].write_mode = MountWriteMode::ReadOnly;
        let mut ro_mode_binds = Vec::new();
        rt.prepare_policy_mounts_for_sandbox(
            "sb-gv-ro2",
            &bundle,
            &ro_mode_pol,
            &mut ro_mode_binds,
        )
        .expect("ro mode");
        assert!(ro_mode_binds[0].read_only);

        // Missing volume config fails closed.
        let mut bad_pol = pol.clone();
        bad_pol.mounts[0].volume = None;
        let mut bad_binds = Vec::new();
        assert!(
            rt.prepare_policy_mounts_for_sandbox("sb-gv-none", &bundle, &bad_pol, &mut bad_binds)
                .is_err()
        );

        mgr.release_sandbox("sb-gv-sp");
        mgr.release_sandbox("sb-gv-ro1");
        mgr.release_sandbox("sb-gv-ro2");
        assert!(!rt.remove_volume("acme", "ws-gv-missing").expect("missing"));
        assert!(rt.remove_volume("acme", "ws-gv-1").expect("remove"));
        assert!(
            rt.remove_volume("acme", "ws-gv-branch")
                .expect("remove branch")
        );

        pol.mounts[0].volume.as_mut().unwrap().driver = mabox_control::VolumeDriverKind::BlockUblk;
        let mut ignored = Vec::new();
        assert!(
            rt.prepare_policy_mounts_for_sandbox("sb-gv-blk", &bundle, &pol, &mut ignored)
                .is_err()
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
