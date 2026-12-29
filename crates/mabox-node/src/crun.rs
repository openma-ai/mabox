//! Production daemonless hardened Linux OCI container runtime (`CrunRuntime`,
//! `IsolationClass::Container`, ADR-014 §2.2B & ADR-016).
//!
//! Designed strictly for single-tenant dedicated Cloud VMs (`trusted_tenant_scope`)
//! and BYOC internal clusters with **zero Docker / Podman / containerd daemon**:
//!
//! - **Arbitrary OCI image ingestion**: pulls and unpacks remote OCI images
//!   (`python:3.12-slim`, `ghcr.io/...`), local `oci-layout://` directories,
//!   and `cas://` tar rootfs templates via `mabox-oci` into a shared
//!   content-addressed local cache, preserving OCI `ENTRYPOINT`, `CMD`, `ENV`,
//!   `WORKDIR`, and `USER`.
//! - **Fast `overlayfs` writable layers (with `CoW` fallback)**: mounts an
//!   immutable cached OCI `lowerdir` beneath a per-sandbox `upperdir`/`workdir`
//!   so general OCI services and CI builds can write `/var`, `/etc`, and
//!   `$HOME/.cache` with millisecond startup while keeping the base image clean.
//! - **Both CI/Sandbox and HTTP Serverless Services**:
//!   - Serverless Services (`mabox.service_id` / `run_oci_entrypoint`) execute
//!     the image's real `ENTRYPOINT`/`CMD` (or explicit `StartCmd`) and expose
//!     `SandboxIngressTarget::DirectTcp` directly to `mabox-edge-proxy`.
//!   - Sandbox/CI workloads support `scratch`/`distroless`-safe PID 1 keepalive
//!     via an optional static pause binary (`/.mabox/pause`), `policy.mounts`
//!     mounts (`MountKind::Shadow`/`Memory`/`ObjectStore`), and lock-free
//!     `crun exec` + symlink-confined host `fs/*` RPCs.
//! - **Zero-trust networking & mandatory IMDS blocking**: `VethNftables` mode
//!   allocates an isolated `/30` point-to-point `veth` + Linux `netns` per
//!   container, applies an atomic `nftables` ruleset that unconditionally drops
//!   cloud metadata `169.254.169.254` / `169.254.0.0/16` (preventing host VM
//!   IAM credential theft), and wires `mabox-proxy` for L7 allowlisting and
//!   placeholder secret injection (zero plaintext secrets enter the container).
//! - **Fail-closed tenant admission**: cloud nodes MUST either pin a single
//!   `trusted_tenant_scope` or explicitly enable
//!   `allow_trusted_internal_cluster`; unauthorized tenants are rejected before
//!   spawning any container process.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::{
    MountKind, MountWriteMode, NetworkAction, NetworkDirection, NetworkPolicy, SandboxPolicy,
    TemplateOciMetadata, TemplateSpec, validate_network_rule,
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
use mabox_storage::{Digest, LayerStore, StorageError, parse_cas_ref};
use mabox_vfs::{PreparedHostVfsBind, SandboxVfsManager, VfsError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[cfg(target_os = "linux")]
use crate::engine_kit::probe_docker_forward_posture_with_bin;
use crate::engine_kit::{
    ChunkedTarWriter, CrunRootfsStorageMode, DetachedSandboxRecord, DockerForwardPosture,
    EnginePlatform, EnginePlatformConfig, ErofsBackingSource, ErofsFscacheCapabilities,
    ErofsFscacheReadiness, ErofsMountMode, PinnedEngineCpus, SharedErofsMountManager,
    SharedErofsMountStats, UpperdirSnapshotManifest, VethPoolBackend, VethPoolConfig,
    VethSlotAttachment, VethSlotPoolStats, attach_erofs_fscache_lowerdir,
    attach_lazy_oci_vfs_lowerdir, clone_tree_cow, copy_tree_cow_with_hides,
    discover_static_pause_bin, extract_private_ipv4_dns_servers, materialize_overlay_or_cow,
    probe_erofs_fscache, read_cgroup_v2_frozen, resolve_cas_erofs_backing,
    resolve_complete_cas_erofs_backing, resolve_host_container_dns_servers,
    restore_overlay_upperdir, set_cgroup_v2_frozen, snapshot_overlay_upperdir_with_metadata,
    trigger_cgroup_v2_memory_reclaim,
};
pub(crate) use crate::engine_kit::{is_dynamically_linked_linux_elf, unmount_overlay_if_mounted};
use crate::gvisor::{resolve_confined_rootfs_path, stream_child_output};
use crate::package_cache::cleanup_sandbox_package_cache_overlays as cleanup_pkg_caches;
use crate::template_builder::{self, TemplateBuildOutcome};
use crate::{
    ActiveExecProcess, CheckpointRef, ExecRequest, ExecSignal, GuestArchiveStats, GuestDirEntry,
    GuestExecResult, GuestExecSignalResult, GuestFileData, GuestOutputStream, GuestPathStat,
    RuntimeControl,
};
use crate::{
    HostPreset, ReattachReport, ReattachedSandboxInfo, RuntimeBackendKind, UpgradeDrainReport,
};

const CFS_PERIOD_US: u64 = 100_000;
const DEFAULT_PIDS_LIMIT: i64 = 512;
const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CRUN_NET_SLOTS: u32 = 16_382;
const CRUN_PROXY_CA_REL: &str = "etc/mabox/proxy-ca.pem";
const CRUN_PROXY_CA_PATH: &str = "/etc/mabox/proxy-ca.pem";
const CRUN_PAUSE_GUEST_PATH: &str = "/.mabox/pause";
/// Default root-owned traversable state directory auto-selected when
/// `sudo mabox dev --runtime crun` is invoked with an implicit `--state-dir`
/// under a `0700` `$HOME` (#304).
pub const DEFAULT_ROOT_CRUN_STATE_DIR: &str = "/var/lib/mabox/state";

/// Describes an ancestor directory that lacks the `o+x` (`0o001`) execute bit
/// required for mapped unprivileged `crun` user-namespace UIDs to traverse
/// bundle paths (`#304`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UsernsTraverseIssue {
    pub ancestor: PathBuf,
    pub mode: u32,
    pub owner_uid: u32,
}

/// Returns `true` when `mode` grants world traverse (`o+x`, `0o001`) so a
/// mapped unprivileged `crun` user-namespace UID can traverse this directory (#304).
#[must_use]
pub const fn is_mode_traversable_by_userns(mode: u32) -> bool {
    (mode & 0o001) != 0
}

/// Walks existing ancestor directories of `path` (excluding `/`) and returns
/// the first ancestor lacking `o+x` (`0o001`) traverse permission (#304).
/// Always returns `None` on non-Unix platforms.
#[must_use]
pub fn find_non_traversable_userns_ancestor(path: &Path) -> Option<UsernsTraverseIssue> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
        };
        let mut cursor: Option<&Path> = Some(abs.as_path());
        while let Some(dir) = cursor {
            if dir == Path::new("/") {
                break;
            }
            if let Ok(meta) = fs::metadata(dir) {
                let perms = meta.mode() & 0o7777;
                if !is_mode_traversable_by_userns(perms) {
                    return Some(UsernsTraverseIssue {
                        ancestor: dir.to_path_buf(),
                        mode: perms,
                        owner_uid: meta.uid(),
                    });
                }
            }
            cursor = dir.parent();
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Formats an actionable error explaining why `state_dir` cannot be traversed
/// inside a `crun` user namespace and how to fix it (#304).
#[must_use]
pub fn format_userns_traverse_error(state_dir: &Path, issue: &UsernsTraverseIssue) -> String {
    format!(
        "crun user-namespace preflight failed for state-dir {}: ancestor {} has mode {:04o} (missing o+x traverse bit for mapped userns UID); pass --state-dir {DEFAULT_ROOT_CRUN_STATE_DIR} (0755) or run `chmod o+x {}`",
        state_dir.display(),
        issue.ancestor.display(),
        issue.mode,
        issue.ancestor.display(),
    )
}

/// Pure policy resolver for `mabox dev --runtime crun` state directory (#304):
/// - If `traverse_issue` is `None`, keeps `state_dir`.
/// - If `traverse_issue` is `Some` and `!state_dir_explicit && is_root`,
///   auto-selects [`DEFAULT_ROOT_CRUN_STATE_DIR`] (`/var/lib/mabox/state`).
/// - Otherwise fails closed with [`format_userns_traverse_error`].
///
/// # Errors
///
/// Returns an actionable error string when `state_dir` cannot be traversed by a
/// `crun` user namespace and cannot be auto-redirected.
pub fn resolve_crun_dev_state_dir_with_probe(
    state_dir: &Path,
    state_dir_explicit: bool,
    is_root: bool,
    traverse_issue: Option<&UsernsTraverseIssue>,
) -> Result<PathBuf, String> {
    let Some(issue) = traverse_issue else {
        return Ok(state_dir.to_path_buf());
    };
    if !state_dir_explicit && is_root {
        return Ok(PathBuf::from(DEFAULT_ROOT_CRUN_STATE_DIR));
    }
    Err(format_userns_traverse_error(state_dir, issue))
}

/// Parses Linux `/proc/self/status` `Uid:` line (`real effective saved fs`) and
/// returns `true` iff the effective UID is `0` (safe Rust, zero `unsafe`).
#[must_use]
pub fn parse_proc_status_effective_uid_is_root(proc_status: &str) -> bool {
    for line in proc_status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut cols = rest.split_whitespace();
            let _real = cols.next();
            if let Some(eff) = cols.next() {
                return eff == "0";
            }
        }
    }
    false
}

/// Resolves the effective `mabox dev --runtime crun` state directory on the
/// current host, checking ancestor `o+x` traversal permissions (#304).
///
/// # Errors
///
/// Returns an actionable error when `state_dir` lies beneath a `0700` (or
/// otherwise non-traversable) ancestor directory and cannot be auto-redirected.
pub fn resolve_crun_dev_state_dir(
    state_dir: &Path,
    state_dir_explicit: bool,
) -> Result<PathBuf, String> {
    #[cfg(target_os = "linux")]
    {
        let is_root = fs::read_to_string("/proc/self/status")
            .is_ok_and(|raw| parse_proc_status_effective_uid_is_root(&raw));
        let issue = find_non_traversable_userns_ancestor(state_dir);
        resolve_crun_dev_state_dir_with_probe(
            state_dir,
            state_dir_explicit,
            is_root,
            issue.as_ref(),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = state_dir_explicit;
        Ok(state_dir.to_path_buf())
    }
}

#[cfg(any(target_os = "linux", test))]
fn home_state_dir_from_value(home: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    home.filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".mabox/state"))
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

/// High-risk Linux syscalls blocked by default via OCI `seccomp-bpf`
/// (`SCMP_ACT_ERRNO`, `EPERM = 1`) in [`build_hardened_crun_oci_spec_json`].
pub const DEFAULT_DENIED_SYSCALLS: &[&str] = &[
    "acct",
    "add_key",
    "bpf",
    "clock_settime",
    "delete_module",
    "finit_module",
    "init_module",
    "kexec_file_load",
    "kexec_load",
    "keyctl",
    "mount",
    "open_by_handle_at",
    "perf_event_open",
    "pivot_root",
    "ptrace",
    "reboot",
    "request_key",
    "setns",
    "settimeofday",
    "swapoff",
    "swapon",
    "umount2",
    "unshare",
    "userfaultfd",
];

/// Container network wiring mode for [`CrunRuntime`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrunNetworkMode {
    /// Fail-closed empty network namespace with zero interfaces (default for unit tests).
    #[default]
    Airgapped,
    /// Per-sandbox Linux `netns` + `/30` `veth` pair + atomic `nftables` ruleset
    /// with unconditional cloud IMDS (`169.254.169.254`) blocking, `mabox-proxy`
    /// L7 egress, and `DirectTcp` ingress for Serverless Services.
    VethNftables,
    /// Shares the host network namespace (trusted single-tenant / local dev only).
    Host,
}

impl CrunNetworkMode {
    /// Canonical lowercase mode identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Airgapped => "airgapped",
            Self::VethNftables => "veth",
            Self::Host => "host",
        }
    }

    /// Parses `MABOX_CRUN_NETWORK_MODE` (`airgapped`, `veth` / `veth_nftables`, or `host`).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error on unrecognized mode names.
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(Self::Airgapped);
        };
        match value.to_ascii_lowercase().as_str() {
            "airgapped" | "none" => Ok(Self::Airgapped),
            "veth" | "veth_nftables" | "veth-nftables" | "netns" | "tap" => Ok(Self::VethNftables),
            "host" => Ok(Self::Host),
            other => Err(format!(
                "unsupported crun network mode {other:?}; use airgapped, veth, or host"
            )),
        }
    }
}

/// Host execution backend for `crun` container networking (`ip` + `nft`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrunNetworkBackend {
    /// Invokes native Linux `ip` and `nft` commands with rollback on failure.
    #[default]
    LinuxSystem,
    /// Deterministic dry-run backend allocating `/30` subnets and rendering full
    /// `nftables` rulesets without privileged host syscalls (portable to macOS/CI).
    DryRun,
}

/// Live per-sandbox `veth` + `netns` + `nftables` attachment for a `crun` container.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CrunNetworkAttachment {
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

impl From<&VethSlotAttachment> for CrunNetworkAttachment {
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
/// for a `crun` network slot (`1..=16_382`) inside `10.200.0.0/16`.
///
/// # Errors
///
/// Returns an error if `slot` is zero or exceeds `MAX_CRUN_NET_SLOTS`.
pub fn allocate_crun_slot_ips(slot: u32) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    if slot == 0 || slot > MAX_CRUN_NET_SLOTS {
        return Err(format!(
            "crun network slot {slot} out of range 1..={MAX_CRUN_NET_SLOTS}"
        ));
    }
    let base = slot * 4;
    let third = u8::try_from((base >> 8) & 0xff).unwrap_or(0);
    let fourth = u8::try_from(base & 0xff).unwrap_or(0);
    Ok((
        Ipv4Addr::new(10, 200, third, fourth.saturating_add(1)),
        Ipv4Addr::new(10, 200, third, fourth.saturating_add(2)),
    ))
}

/// Renders an atomic `nftables` `inet` firewall ruleset for one `crun` container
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
pub fn render_crun_nftables_ruleset(
    att: &CrunNetworkAttachment,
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

    // 1. Host INPUT chain: isolate host services from the container, allowing only
    //    established traffic and the sandbox's dedicated mabox-proxy listener.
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

    // 2. FORWARD chain: anti-spoofing, unconditional IMDS block, anti-SSRF,
    //    explicit L3 rules, and controlled egress/ingress.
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
    // Allow host-originated / edge-mux ingress into the container IP.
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

    // 3. NAT postrouting masquerade when direct egress is allowed.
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

/// Linux InfiniBand / RoCE RDMA character device descriptor discovered from sysfs (#233).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RdmaCharDevice {
    pub path: String,
    pub major: u32,
    pub minor: u32,
}

fn parse_sysfs_char_dev_numbers(raw: &str) -> Option<(u32, u32)> {
    let (major_raw, minor_raw) = raw.trim().split_once(':')?;
    let major = major_raw.trim().parse::<u32>().ok()?;
    let minor = minor_raw.trim().parse::<u32>().ok()?;
    Some((major, minor))
}

/// Probes InfiniBand / RoCE character devices (`/dev/infiniband/uverbs*` and
/// `/dev/infiniband/rdma_cm`) from a Linux sysfs root (`/sys`).
#[must_use]
pub fn probe_rdma_devices_from_sysfs(sysfs_root: &Path) -> Vec<RdmaCharDevice> {
    let mut devices = Vec::new();
    let verbs_dir = sysfs_root.join("class/infiniband_verbs");
    if let Ok(entries) = fs::read_dir(verbs_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.starts_with("uverbs") {
                continue;
            }
            if let Ok(raw_dev) = fs::read_to_string(entry.path().join("dev"))
                && let Some((major, minor)) = parse_sysfs_char_dev_numbers(&raw_dev)
            {
                devices.push(RdmaCharDevice {
                    path: format!("/dev/infiniband/{name_str}"),
                    major,
                    minor,
                });
            }
        }
    }
    let rdma_cm_dev = sysfs_root.join("class/misc/rdma_cm/dev");
    if let Ok(raw_dev) = fs::read_to_string(rdma_cm_dev)
        && let Some((major, minor)) = parse_sysfs_char_dev_numbers(&raw_dev)
    {
        devices.push(RdmaCharDevice {
            path: "/dev/infiniband/rdma_cm".to_owned(),
            major,
            minor,
        });
    }
    devices.sort_by(|a, b| a.path.cmp(&b.path));
    devices
}

/// Pinned static `crun` release version (kept in lockstep with `runtime-deps.toml`).
pub const PINNED_CRUN_VERSION: &str = "1.32";
/// Minimum supported host `crun` version (kept in lockstep with `runtime-deps.toml`).
pub const PINNED_CRUN_MIN_SUPPORTED: &str = "1.8.0";
/// Verified SHA-256 of official static `crun-1.32-linux-amd64` (lockstep with `runtime-deps.toml`).
pub const PINNED_CRUN_SHA256_X86_64: &str =
    "5774caf8c8829ddd80581b8cb43b49ead741bc07d647c80b857d66674764bae7";
/// Verified SHA-256 of official static `crun-1.32-linux-arm64` (lockstep with `runtime-deps.toml`).
pub const PINNED_CRUN_SHA256_AARCH64: &str =
    "728faf5ff2bea4c2c87f9e34f4b885f7b73325dd2670651df6711348d6f05a74";

/// Returns the official static Linux `crun` GitHub release download URL for `arch`.
#[must_use]
pub fn pinned_crun_download_url(arch: &str) -> Option<String> {
    let suffix = match arch {
        "x86_64" | "amd64" => "amd64",
        "aarch64" | "arm64" => "arm64",
        _ => return None,
    };
    Some(format!(
        "https://github.com/containers/crun/releases/download/{PINNED_CRUN_VERSION}/crun-{PINNED_CRUN_VERSION}-linux-{suffix}"
    ))
}

/// Returns the pinned SHA-256 digest for the official static Linux `crun` binary for `arch`.
#[must_use]
pub fn pinned_crun_sha256(arch: &str) -> Option<&'static str> {
    match arch {
        "x86_64" | "amd64" => Some(PINNED_CRUN_SHA256_X86_64),
        "aarch64" | "arm64" => Some(PINNED_CRUN_SHA256_AARCH64),
        _ => None,
    }
}

fn find_exe_on_path(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Resolves the invoking user's home directory when running under `sudo`
/// (reading `/etc/passwd` for `SUDO_USER` without `unsafe`), so `sudo mabox ...`
/// can still locate binaries installed via `mabox init --runtime crun` under
/// `~user/.mabox/artifacts/crun`.
#[cfg(unix)]
fn sudo_user_home_dir() -> Option<PathBuf> {
    let sudo_user = env::var("SUDO_USER").ok()?;
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    resolve_sudo_user_home(Some(sudo_user.as_str()), &passwd)
}

#[cfg(unix)]
fn resolve_sudo_user_home(sudo_user: Option<&str>, passwd_contents: &str) -> Option<PathBuf> {
    let sudo_user = sudo_user.map(str::trim)?;
    if sudo_user.is_empty() || sudo_user == "root" {
        return None;
    }
    parse_passwd_home_dir(passwd_contents, sudo_user)
}

#[cfg(unix)]
fn parse_passwd_home_dir(passwd_contents: &str, username: &str) -> Option<PathBuf> {
    for line in passwd_contents.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next() else {
            continue;
        };
        if name != username {
            continue;
        }
        // passwd format: name:passwd:uid:gid:gecos:home:shell
        let home = fields.nth(4)?;
        if home.starts_with('/') {
            return Some(PathBuf::from(home));
        }
    }
    None
}

/// Discovers a usable `crun` binary in deterministic priority order:
/// 1. `MABOX_CRUN_BIN` environment variable,
/// 2. `crun` on `PATH`,
/// 3. `~/.mabox/artifacts/crun` (installed by `mabox init --runtime crun`),
/// 4. `~/.mabox/bin/crun`,
/// 5. Under `sudo`, `~$SUDO_USER/.mabox/artifacts/crun` and `~$SUDO_USER/.mabox/bin/crun`,
/// 6. Sibling `crun` or `../artifacts/crun` next to the current `mabox` binary
///    (unified Linux release bundle layout).
#[must_use]
pub fn discover_crun_binary() -> Option<PathBuf> {
    if let Some(raw) = env::var_os("MABOX_CRUN_BIN").filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(raw);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Some(path_bin) = find_exe_on_path("crun") {
        return Some(path_bin);
    }
    let artifacts_crun = crate::default_local_artifacts_dir().join("crun");
    if artifacts_crun.is_file() {
        return Some(artifacts_crun);
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        let home_bin = PathBuf::from(home).join(".mabox/bin/crun");
        if home_bin.is_file() {
            return Some(home_bin);
        }
    }
    #[cfg(unix)]
    if let Some(sudo_home) = sudo_user_home_dir() {
        let sudo_artifacts = sudo_home.join(".mabox/artifacts/crun");
        if sudo_artifacts.is_file() {
            return Some(sudo_artifacts);
        }
        let sudo_bin = sudo_home.join(".mabox/bin/crun");
        if sudo_bin.is_file() {
            return Some(sudo_bin);
        }
    }
    if let Ok(exe) = env::current_exe()
        && let Some(bin_dir) = exe.parent()
    {
        let sibling = bin_dir.join("crun");
        if sibling.is_file() {
            return Some(sibling);
        }
        if let Some(bundle_root) = bin_dir.parent() {
            let bundled = bundle_root.join("artifacts/crun");
            if bundled.is_file() {
                return Some(bundled);
            }
        }
    }
    None
}

/// Observational probe of host daemonless `crun` + `cgroup v2` readiness.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CrunCapabilities {
    pub supported: bool,
    pub cgroup_v2: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<PathBuf>,
    pub crun_version: Option<String>,
    #[serde(default)]
    pub erofs_fscache: ErofsFscacheCapabilities,
    #[serde(default)]
    pub mkfs_erofs_available: bool,
    #[serde(default)]
    pub nvidia_gpu_available: bool,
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
    #[serde(default)]
    pub rdma_available: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rdma_devices: Vec<RdmaCharDevice>,
    #[serde(default)]
    pub docker_forward_posture: DockerForwardPosture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userns_default_state_dir_warning: Option<String>,
    pub detail: Option<String>,
}

impl CrunCapabilities {
    /// Returns the active rootfs storage mode (`erofs+fscache`,
    /// `erofs-loopback+overlayfs`, or `overlayfs`) on this host.
    #[must_use]
    pub const fn storage_mode(&self) -> CrunRootfsStorageMode {
        self.erofs_fscache.crun_storage_mode(true)
    }
}

/// Probes whether `crun` and Linux `cgroup v2` are available on the current host.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn probe_crun_capabilities() -> CrunCapabilities {
    let erofs_fscache = probe_erofs_fscache();
    let mkfs_erofs_available = find_exe_on_path("mkfs.erofs").is_some();
    #[cfg(not(target_os = "linux"))]
    {
        CrunCapabilities {
            supported: false,
            cgroup_v2: false,
            binary: None,
            crun_version: None,
            erofs_fscache,
            mkfs_erofs_available,
            nvidia_gpu_available: false,
            gpu_arch: None,
            cuda_driver_version: None,
            gpu_vram_mib: 0,
            cuda_checkpoint_available: false,
            cuda_checkpoint_binary: None,
            rdma_available: false,
            rdma_devices: Vec::new(),
            docker_forward_posture: DockerForwardPosture::AllowOrAbsent,
            userns_default_state_dir_warning: None,
            detail: Some("daemonless crun container runtime requires Linux".to_owned()),
        }
    }

    #[cfg(target_os = "linux")]
    {
        let cgroup_v2 = Path::new("/sys/fs/cgroup/cgroup.controllers").is_file();
        let nvidia_gpu_available = Path::new("/dev/nvidiactl").exists();
        let rdma_devices = probe_rdma_devices_from_sysfs(Path::new("/sys"));
        let rdma_available = !rdma_devices.is_empty();
        let gpu_probe = if nvidia_gpu_available || env::var_os("MABOX_NVIDIA_SMI_BIN").is_some() {
            crate::engine_kit::probe_host_nvidia_gpu_capabilities()
        } else {
            crate::engine_kit::NvidiaGpuProbeInfo::default()
        };
        let docker_forward_posture = probe_docker_forward_posture_with_bin("nft", "mbxc");
        let userns_default_state_dir_warning =
            home_state_dir_from_value(env::var_os("HOME").as_deref()).and_then(|dir| {
                find_non_traversable_userns_ancestor(&dir)
                    .map(|issue| format_userns_traverse_error(&dir, &issue))
            });
        let Some(crun_bin) = discover_crun_binary() else {
            return CrunCapabilities {
                supported: false,
                cgroup_v2,
                binary: None,
                crun_version: None,
                erofs_fscache,
                mkfs_erofs_available,
                nvidia_gpu_available,
                gpu_arch: gpu_probe.gpu_arch,
                cuda_driver_version: gpu_probe.driver_version,
                gpu_vram_mib: gpu_probe.gpu_vram_mib,
                cuda_checkpoint_available: gpu_probe.cuda_checkpoint_available,
                cuda_checkpoint_binary: gpu_probe.cuda_checkpoint_bin,
                rdma_available,
                rdma_devices,
                docker_forward_posture,
                userns_default_state_dir_warning,
                detail: Some(
                    "crun binary not found in MABOX_CRUN_BIN, PATH, or ~/.mabox/artifacts/crun (run `mabox init --runtime crun`)"
                        .to_owned(),
                ),
            };
        };
        let output = Command::new(&crun_bin)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output();
        match output {
            Ok(out) if out.status.success() => {
                let first_line = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .next()
                    .unwrap_or("crun")
                    .trim()
                    .to_owned();
                let storage_mode = erofs_fscache.crun_storage_mode(true);
                CrunCapabilities {
                    supported: true,
                    cgroup_v2,
                    binary: Some(crun_bin),
                    crun_version: Some(first_line),
                    erofs_fscache,
                    mkfs_erofs_available,
                    nvidia_gpu_available,
                    gpu_arch: gpu_probe.gpu_arch,
                    cuda_driver_version: gpu_probe.driver_version,
                    gpu_vram_mib: gpu_probe.gpu_vram_mib,
                    cuda_checkpoint_available: gpu_probe.cuda_checkpoint_available,
                    cuda_checkpoint_binary: gpu_probe.cuda_checkpoint_bin,
                    rdma_available,
                    rdma_devices,
                    docker_forward_posture,
                    userns_default_state_dir_warning,
                    detail: Some(if cgroup_v2 {
                        format!("daemonless crun + cgroup v2 ready (storage={storage_mode})")
                    } else {
                        format!(
                            "crun found, but cgroup v2 controllers are not mounted (storage={storage_mode})"
                        )
                    }),
                }
            }
            _ => CrunCapabilities {
                supported: false,
                cgroup_v2,
                binary: Some(crun_bin),
                crun_version: None,
                erofs_fscache,
                mkfs_erofs_available,
                nvidia_gpu_available,
                gpu_arch: gpu_probe.gpu_arch,
                cuda_driver_version: gpu_probe.driver_version,
                gpu_vram_mib: gpu_probe.gpu_vram_mib,
                cuda_checkpoint_available: gpu_probe.cuda_checkpoint_available,
                cuda_checkpoint_binary: gpu_probe.cuda_checkpoint_bin,
                rdma_available,
                rdma_devices,
                docker_forward_posture,
                userns_default_state_dir_warning,
                detail: Some("discovered crun binary failed `--version` health check".to_owned()),
            },
        }
    }
}

/// Configuration for [`CrunRuntime`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug)]
pub struct CrunRuntimeConfig {
    /// Path to `crun` executable (defaults to `"crun"`).
    pub crun_bin: PathBuf,
    /// Per-sandbox bundle & state working directory.
    pub work_dir: PathBuf,
    /// Default extracted Linux rootfs directory used when `spec.image_ref` is
    /// empty or remote OCI pulling is disabled.
    pub default_rootfs_dir: PathBuf,
    /// Mount sandbox rootfs read-only with writable `/tmp` & `/workspace`
    /// (default `true` in `CrunRuntimeConfig::new`; `false` for general OCI/CI
    /// overlayfs mode in production `mabox-node-agent`).
    pub read_only_rootfs: bool,
    /// Use Linux `overlayfs` (`lowerdir` cached OCI image + per-sandbox `upperdir`)
    /// when supported, falling back to `CoW` directory cloning otherwise.
    pub use_overlayfs: bool,
    /// Allow executing binaries inside `/tmp` (important for CI compilers/tests).
    pub allow_tmp_exec: bool,
    /// Automatically pull and cache remote OCI registry references (`python:3.12-slim`,
    /// `ghcr.io/...`) via `mabox-oci`. Local `oci-layout://` and `cas://` tar
    /// artifacts are always unpacked regardless of this flag.
    pub pull_remote_oci_images: bool,
    /// When `true`, launches the OCI image's `ENTRYPOINT`/`CMD` as PID 1 by
    /// default even without `mabox.service_id`.
    pub run_oci_entrypoint: bool,
    /// Optional static Linux pause binary bind-mounted at `/.mabox/pause` for
    /// `scratch`/`distroless`-safe Sandbox/CI keepalive without `/bin/sh`.
    pub pause_bin: Option<PathBuf>,
    /// Container networking mode (`Airgapped`, `VethNftables`, or `Host`).
    pub network_mode: CrunNetworkMode,
    /// Execution backend for `VethNftables` (`LinuxSystem` or `DryRun`).
    pub network_backend: CrunNetworkBackend,
    /// Enforce default `seccomp-bpf` syscall deny-list (default `true`).
    pub enable_seccomp: bool,
    /// Enable isolated `user` namespace mapping (default `true`).
    pub enable_user_namespace: bool,
    /// Hard `cgroup v2` PIDs limit per container (default `512`).
    pub pids_limit: i64,
    /// Optional single-tenant exclusive lock (`Some("acme")` rejects all other tenants).
    pub trusted_tenant_scope: Option<String>,
    /// Explicitly authorizes cross-tenant trusted internal clusters (ADR-014).
    pub allow_trusted_internal_cluster: bool,
    /// Local development mode relaxes the cloud single-tenant scope lock and
    /// permits `MountKind::HostPath`.
    pub local_dev: bool,
    /// Explicitly permits guest-side `/dev/fuse` inside isolated single-tenant
    /// `user` namespaces (`MABOX_CRUN_ALLOW_USERNS_FUSE=true`; default `false`
    /// fail-closed, ADR-015 §5.2).
    pub allow_userns_fuse: bool,
    /// Optional host-managed VFS manager for zero-credential `ObjectStore` mounts.
    pub vfs_manager: Option<Arc<SandboxVfsManager>>,
    /// Optional secret values keyed by `secret_ref` (used by `mabox-proxy` for
    /// zero-trust placeholder substitution without touching real host env/vaults).
    pub secret_overrides: BTreeMap<String, String>,
    /// Optional extra upstream CA PEM trusted by `mabox-proxy` (tests / internal PKI).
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
    /// Schedulable NVIDIA GPU slots exposed under `crun`'s trusted-tenant boundary (Issue #273).
    pub capacity_gpus: u32,
    /// Explicit NVIDIA GPU device identifiers (`["0", "1"]` or UUIDs).
    pub gpu_devices: Vec<String>,
    /// Per-GPU VRAM capacity on this host in MiB (`0` = unreported).
    pub gpu_vram_mib: u32,
    /// Optional host CUDA MPS pipe directory bind-mounted for co-located GPU sandboxes.
    pub cuda_mps_pipe_directory: Option<PathBuf>,
    /// Optional shared GPU device allocator across worker shards.
    pub shared_allocated_gpus: Option<Arc<Mutex<BTreeSet<String>>>>,
    /// Optional shared node-wide [`EnginePlatform`] (sharing one `VethSlotPool`
    /// and `EngineCpuPinPool` across `crun` worker shards, Issue #145).
    pub shared_platform: Option<Arc<EnginePlatform>>,
    /// Opts a trusted bare-metal `crun` node into InfiniBand / RoCE RDMA
    /// passthrough (`RuntimeCapability::RdmaPassthrough`, #233).
    pub enable_rdma: bool,
    /// Discovered or configured host RDMA char devices (`/dev/infiniband/uverbs*`, `rdma_cm`).
    pub rdma_devices: Vec<RdmaCharDevice>,
    /// Optional default `/dev/shm` tmpfs size in bytes for NCCL/PyTorch/vLLM IPC (#233).
    pub default_shm_size_bytes: Option<u64>,
    /// Optional default `RLIMIT_NOFILE` cap for HPC/inference workloads (#233).
    pub default_rlimit_nofile: Option<u64>,
    /// When `true` on a dedicated/trusted `crun` node, omits Linux CFS
    /// `cpu.quota` throttling while keeping `cpuset.cpus` + `cpuset.mems` pinning (#233).
    pub omit_cfs_cpu_quota: bool,
    /// Optional NVIDIA CDI device spec identifiers (e.g. `["nvidia.com/gpu=all"]`, #233).
    pub nvidia_cdi_device_specs: Vec<String>,
    /// Unified CAS `LayerStore`.
    pub storage: LayerStore,
}

impl CrunRuntimeConfig {
    /// Creates a hardened default [`CrunRuntimeConfig`] rooted at `work_dir`.
    #[must_use]
    pub fn new(work_dir: impl Into<PathBuf>, default_rootfs_dir: impl Into<PathBuf>) -> Self {
        let work_dir = work_dir.into();
        let storage = LayerStore::new(work_dir.join("cas"));
        Self {
            crun_bin: discover_crun_binary().unwrap_or_else(|| PathBuf::from("crun")),
            work_dir,
            default_rootfs_dir: default_rootfs_dir.into(),
            read_only_rootfs: true,
            use_overlayfs: true,
            allow_tmp_exec: false,
            pull_remote_oci_images: false,
            run_oci_entrypoint: false,
            pause_bin: discover_pause_bin(),
            network_mode: CrunNetworkMode::Airgapped,
            network_backend: CrunNetworkBackend::LinuxSystem,
            enable_seccomp: true,
            enable_user_namespace: true,
            pids_limit: DEFAULT_PIDS_LIMIT,
            trusted_tenant_scope: None,
            allow_trusted_internal_cluster: false,
            local_dev: false,
            allow_userns_fuse: false,
            vfs_manager: None,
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
            capacity_gpus: 0,
            gpu_devices: Vec::new(),
            gpu_vram_mib: 0,
            cuda_mps_pipe_directory: None,
            shared_allocated_gpus: None,
            shared_platform: None,
            enable_rdma: false,
            rdma_devices: Vec::new(),
            default_shm_size_bytes: None,
            default_rlimit_nofile: None,
            omit_cfs_cpu_quota: false,
            nvidia_cdi_device_specs: Vec::new(),
            storage,
        }
    }

    /// Opts a trusted single-tenant `crun` node into isolated `userns` `/dev/fuse`
    /// (`RuntimeCapability::GuestFuse`, ADR-015 §5.2).
    #[must_use]
    pub const fn with_allow_userns_fuse(mut self, enabled: bool) -> Self {
        self.allow_userns_fuse = enabled;
        self
    }

    /// Attaches a node-wide [`SandboxVfsManager`] for host-managed VFS bind mounts.
    #[must_use]
    pub fn with_vfs_manager(mut self, manager: Arc<SandboxVfsManager>) -> Self {
        self.vfs_manager = Some(manager);
        self
    }

    /// Returns `true` when this `crun` node is authorized to expose isolated
    /// `userns` `/dev/fuse` (`RuntimeCapability::GuestFuse`).
    #[must_use]
    pub const fn permits_userns_guest_fuse(&self) -> bool {
        self.allow_userns_fuse
            && self.enable_user_namespace
            && (self.trusted_tenant_scope.is_some() || self.local_dev)
    }

    /// Configures host NVIDIA GPU passthrough slots for `crun` under its
    /// fail-closed trusted-tenant boundary (Issue #273).
    #[must_use]
    pub fn with_gpus(mut self, gpu_count: u32, devices: Vec<String>) -> Self {
        self.capacity_gpus = gpu_count;
        self.gpu_devices = devices;
        self
    }

    /// Sets per-GPU VRAM capacity in MiB for fractional VRAM & MPS proportioning.
    #[must_use]
    pub const fn with_gpu_vram_mib(mut self, vram_mib: u32) -> Self {
        self.gpu_vram_mib = vram_mib;
        self
    }

    /// Configures the host CUDA MPS pipe directory for optional `CUDA_MPS` co-location.
    #[must_use]
    pub fn with_cuda_mps_pipe_directory(mut self, pipe_dir: impl Into<PathBuf>) -> Self {
        self.cuda_mps_pipe_directory = Some(pipe_dir.into());
        self
    }

    /// Applies GPU capacity, device list, per-GPU VRAM, CUDA MPS pipe directory,
    /// and shared allocator overrides parsed from node-agent environment values.
    #[must_use]
    pub fn with_gpu_env_overrides(
        mut self,
        capacity_gpus_raw: Option<&str>,
        gpu_devices_raw: Option<&str>,
        gpu_vram_mib_raw: Option<&str>,
        host_gpu_vram_mib: u32,
        mps_dir_raw: Option<&std::ffi::OsStr>,
        shared_gpu_allocator: Option<Arc<Mutex<BTreeSet<String>>>>,
    ) -> Self {
        let capacity_gpus = capacity_gpus_raw
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let gpu_devices: Vec<String> = gpu_devices_raw.map_or_default(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        });
        let gpu_vram_mib = gpu_vram_mib_raw
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&v| v != 0)
            .unwrap_or(host_gpu_vram_mib);
        if capacity_gpus != 0 {
            self = self
                .with_gpus(capacity_gpus, gpu_devices)
                .with_gpu_vram_mib(gpu_vram_mib);
        }
        if let Some(dir) = mps_dir_raw.filter(|v| !v.is_empty()) {
            self = self.with_cuda_mps_pipe_directory(PathBuf::from(dir));
        }
        if let Some(gpu_alloc) = shared_gpu_allocator {
            self = self.with_shared_gpu_allocator(gpu_alloc);
        }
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

    /// Attaches a node-wide shared [`EnginePlatform`] across `crun` shards so
    /// all shards share one `VethSlotPool` and `EngineCpuPinPool` (Issue #145).
    #[must_use]
    pub fn with_shared_platform(mut self, platform: Arc<EnginePlatform>) -> Self {
        self.shared_platform = Some(platform);
        self
    }

    /// Returns `true` when this `crun` node satisfies the fail-closed trusted-tenant
    /// posture required to pass through host NVIDIA GPU devices (Issue #273).
    #[must_use]
    pub const fn permits_gpu_passthrough(&self) -> bool {
        self.capacity_gpus > 0
            && (self.trusted_tenant_scope.is_some()
                || self.allow_trusted_internal_cluster
                || self.local_dev)
    }

    /// Configures host InfiniBand / RoCE RDMA passthrough devices (Issue #233).
    #[must_use]
    pub fn with_rdma_devices(mut self, devices: Vec<RdmaCharDevice>) -> Self {
        self.enable_rdma = !devices.is_empty();
        self.rdma_devices = devices;
        self
    }

    /// Returns `true` when this `crun` node satisfies the fail-closed trusted-tenant
    /// posture required to pass through host InfiniBand / RoCE RDMA devices (Issue #233).
    #[must_use]
    pub fn permits_rdma_passthrough(&self) -> bool {
        self.enable_rdma
            && !self.rdma_devices.is_empty()
            && (self.trusted_tenant_scope.is_some()
                || self.allow_trusted_internal_cluster
                || self.local_dev)
    }

    /// Applies bare-metal HPC/RDMA/CDI overrides parsed from node-agent
    /// environment variables (Issue #233).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn with_hpc_env_overrides(
        mut self,
        enable_rdma_raw: Option<&str>,
        host_rdma_devices: &[RdmaCharDevice],
        shm_size_bytes_raw: Option<&str>,
        rlimit_nofile_raw: Option<&str>,
        pids_limit_raw: Option<&str>,
        allow_tmp_exec_raw: Option<&str>,
        omit_cfs_cpu_quota_raw: Option<&str>,
        cdi_specs_raw: Option<&str>,
    ) -> Self {
        let parse_bool = |raw: Option<&str>| -> Option<bool> {
            let trimmed = raw?.trim().to_ascii_lowercase();
            match trimmed.as_str() {
                "1" | "true" | "yes" | "on" => Some(true),
                "0" | "false" | "no" | "off" => Some(false),
                _ => None,
            }
        };
        if parse_bool(enable_rdma_raw).unwrap_or(!host_rdma_devices.is_empty())
            && !host_rdma_devices.is_empty()
        {
            self = self.with_rdma_devices(host_rdma_devices.to_vec());
        }
        if let Some(shm) = shm_size_bytes_raw
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v != 0)
        {
            self.default_shm_size_bytes = Some(shm);
        }
        if let Some(nofile) = rlimit_nofile_raw
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v != 0)
        {
            self.default_rlimit_nofile = Some(nofile);
        }
        if let Some(pids) = pids_limit_raw
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|&v| v >= 32)
        {
            self.pids_limit = pids;
        }
        if let Some(tmp_exec) = parse_bool(allow_tmp_exec_raw) {
            self.allow_tmp_exec = tmp_exec;
        }
        if let Some(omit_quota) = parse_bool(omit_cfs_cpu_quota_raw) {
            self.omit_cfs_cpu_quota = omit_quota;
        }
        if let Some(raw_cdi) = cdi_specs_raw {
            self.nvidia_cdi_device_specs = raw_cdi
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
        }
        self
    }

    /// Effective list of schedulable GPU device indices/identifiers on this node.
    #[must_use]
    pub fn effective_gpu_devices(&self) -> Vec<String> {
        if !self.gpu_devices.is_empty() {
            return self.gpu_devices.clone();
        }
        (0..self.capacity_gpus).map(|idx| idx.to_string()).collect()
    }

    /// Creates a production general-OCI / CI / HTTP Serverless configuration
    /// suitable for per-tenant dedicated Cloud VMs (`overlayfs` writable upperdir,
    /// remote OCI image pull, `/tmp` exec enabled for CI, and `VethNftables`
    /// networking with unconditional cloud IMDS blocking).
    #[must_use]
    pub fn for_per_tenant_cloud_oci(
        work_dir: impl Into<PathBuf>,
        default_rootfs_dir: impl Into<PathBuf>,
        tenant_scope: impl Into<String>,
    ) -> Self {
        Self::new(work_dir, default_rootfs_dir)
            .with_trusted_tenant_scope(tenant_scope)
            .with_read_only_rootfs(false)
            .with_overlayfs(true)
            .with_allow_tmp_exec(true)
            .with_pull_remote_oci_images(true)
            .with_network_mode(CrunNetworkMode::VethNftables)
    }

    /// Pins this node's `crun` runtime exclusively to a single `tenant`.
    #[must_use]
    pub fn with_trusted_tenant_scope(mut self, tenant: impl Into<String>) -> Self {
        self.trusted_tenant_scope = Some(tenant.into());
        self
    }

    /// Explicitly marks this cluster as a trusted single-organization internal cluster.
    #[must_use]
    pub const fn with_trusted_internal_cluster(mut self, enabled: bool) -> Self {
        self.allow_trusted_internal_cluster = enabled;
        self
    }

    /// Overrides the `crun` binary path (used for custom installs or mock tests).
    #[must_use]
    pub fn with_crun_bin(mut self, bin: impl Into<PathBuf>) -> Self {
        self.crun_bin = bin.into();
        self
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

    /// Configures whether `/tmp` allows executing compiled/staged binaries (CI workloads).
    #[must_use]
    pub const fn with_allow_tmp_exec(mut self, allow: bool) -> Self {
        self.allow_tmp_exec = allow;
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

    /// Selects the container network wiring mode (`Airgapped`, `VethNftables`, or `Host`).
    #[must_use]
    pub const fn with_network_mode(mut self, mode: CrunNetworkMode) -> Self {
        self.network_mode = mode;
        self
    }

    /// Selects the network execution backend (`LinuxSystem` or `DryRun`).
    #[must_use]
    pub const fn with_network_backend(mut self, backend: CrunNetworkBackend) -> Self {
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

    /// Enables or disables SMT/NUMA physical CPU core pinning (`cpuset.cpus` / `cpuset.mems`).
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
}

pub(crate) fn discover_pause_bin() -> Option<PathBuf> {
    discover_static_pause_bin(None)
}

/// Errors produced by [`CrunRuntime`].
#[derive(Debug)]
pub enum CrunRuntimeError {
    TenantScopeDenied(String),
    Config(String),
    Io(io::Error),
    Storage(StorageError),
    Proxy(ProxyError),
    CommandFailed {
        subcommand: String,
        exit_code: Option<i32>,
        stderr: String,
    },
    SandboxNotFound(String),
    SandboxAlreadyExists(String),
    UnsupportedOperation(String),
}

impl fmt::Display for CrunRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TenantScopeDenied(msg) => write!(formatter, "crun tenant scope denied: {msg}"),
            Self::Config(msg) => write!(formatter, "crun config error: {msg}"),
            Self::Io(err) => write!(formatter, "crun I/O error: {err}"),
            Self::Storage(err) => write!(formatter, "crun storage error: {err}"),
            Self::Proxy(err) => write!(formatter, "crun proxy error: {err}"),
            Self::CommandFailed {
                subcommand,
                exit_code,
                stderr,
            } => write!(
                formatter,
                "crun {subcommand} failed (exit {exit_code:?}): {}",
                stderr.trim()
            ),
            Self::SandboxNotFound(id) => write!(formatter, "crun sandbox {id:?} not found"),
            Self::SandboxAlreadyExists(id) => {
                write!(formatter, "crun sandbox {id:?} already exists")
            }
            Self::UnsupportedOperation(msg) => write!(formatter, "crun unsupported: {msg}"),
        }
    }
}

impl std::error::Error for CrunRuntimeError {}

impl From<io::Error> for CrunRuntimeError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<StorageError> for CrunRuntimeError {
    fn from(err: StorageError) -> Self {
        Self::Storage(err)
    }
}

impl From<ProxyError> for CrunRuntimeError {
    fn from(err: ProxyError) -> Self {
        Self::Proxy(err)
    }
}

/// Extra runtime-resolved OCI overrides fed into [`build_crun_oci_spec_json_with_options`].
#[derive(Clone, Debug, Default)]
pub struct CrunSpecOverrides {
    /// OCI image metadata (`ENTRYPOINT`, `CMD`, `ENV`, `WORKDIR`, `USER`).
    pub oci_metadata: TemplateOciMetadata,
    /// Optional host rootfs directory (used to detect `/bin/sh` and resolve `/etc/passwd` users).
    pub rootfs_dir: Option<PathBuf>,
    /// Additional OCI mount entries (`Volume`, `Memory`, `Shadow`, pause helper, etc.).
    pub extra_mounts: Vec<Value>,
    /// Additional environment variables (e.g. `mabox-proxy` `HTTP_PROXY`/`SSL_CERT_FILE`).
    pub extra_env: BTreeMap<String, String>,
    /// Optional pre-created Linux network namespace path (for `VethNftables`).
    pub netns_path: Option<PathBuf>,
    /// When `true`, omits the `network` namespace to share the host stack (`CrunNetworkMode::Host`).
    pub share_host_network: bool,
    /// Host-managed VFS bind mounts (`nosuid,nodev,rslave`, ADR-015 §5).
    pub extra_vfs_binds: Vec<PreparedHostVfsBind>,
    /// Optional SMT/NUMA pinned logical CPU list (`linux.resources.cpu.cpus`).
    pub cpuset_cpus: Option<String>,
    /// Optional NUMA memory node list (`linux.resources.cpu.mems`).
    pub cpuset_mems: Option<String>,
    /// Optional `cgroup v2` soft memory high watermark (`linux.resources.unified["memory.high"]`).
    pub memory_high_bytes: Option<u64>,
    /// Optional bounded `cgroup v2` `memory.swap.max` limit (`linux.resources.memory.swap`
    /// and `linux.resources.unified["memory.swap.max"]`) when host `zram` is active.
    pub memory_swap_max_bytes: Option<u64>,
    /// Allocated NVIDIA GPU device indices/UUIDs passed through into `crun` (Issue #273).
    pub allocated_gpus: Vec<String>,
    /// Linux char device major number for host `/dev/nvidia-uvm` (`0` defaults to `236`).
    pub nvidia_uvm_major: u32,
    /// Host InfiniBand / RoCE RDMA char devices passed through when `RdmaPassthrough`
    /// is requested and permitted (Issue #233).
    pub rdma_devices: Vec<RdmaCharDevice>,
}

/// Builds a hardened OCI Runtime Spec v1.0.2 `config.json` tailored for
/// daemonless `crun` with `cgroup v2`, dropped `CAP_ALL`, `noNewPrivileges`,
/// masked kernel paths, and `seccomp-bpf` syscall filtering.
#[must_use]
pub fn build_hardened_crun_oci_spec_json(
    sandbox_id: &str,
    spec: &SandboxSpec,
    policy: &SandboxPolicy,
    cfg: &CrunRuntimeConfig,
    workspace_host_dir: Option<&Path>,
) -> Value {
    build_crun_oci_spec_json_with_options(
        sandbox_id,
        spec,
        policy,
        cfg,
        workspace_host_dir,
        &CrunSpecOverrides::default(),
    )
}

/// Builds a hardened OCI Runtime Spec v1.0.2 `config.json` for `crun` including
/// host-managed VFS bind mounts (`nosuid,nodev,rslave`) and optional trusted
/// single-tenant `userns` `/dev/fuse` exposure (ADR-015 §5).
#[must_use]
pub fn build_hardened_crun_oci_spec_json_with_mounts(
    sandbox_id: &str,
    spec: &SandboxSpec,
    policy: &SandboxPolicy,
    cfg: &CrunRuntimeConfig,
    workspace_host_dir: Option<&Path>,
    extra_vfs_binds: &[PreparedHostVfsBind],
) -> Value {
    let overrides = CrunSpecOverrides {
        extra_vfs_binds: extra_vfs_binds.to_vec(),
        ..CrunSpecOverrides::default()
    };
    build_crun_oci_spec_json_with_options(
        sandbox_id,
        spec,
        policy,
        cfg,
        workspace_host_dir,
        &overrides,
    )
}

/// Builds a full OCI Runtime Spec v1.0.2 `config.json` for `crun` incorporating
/// parsed OCI image metadata (`ENTRYPOINT`/`CMD`/`ENV`/`WORKDIR`/`USER`),
/// `scratch`/`distroless`-safe PID 1 keepalive, `policy.mounts`, host-managed
/// VFS binds (ADR-015), `mabox-proxy` environment variables, and optional
/// `veth` `netns` attachment.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build_crun_oci_spec_json_with_options(
    sandbox_id: &str,
    spec: &SandboxSpec,
    policy: &SandboxPolicy,
    cfg: &CrunRuntimeConfig,
    workspace_host_dir: Option<&Path>,
    overrides: &CrunSpecOverrides,
) -> Value {
    let millicores = effective_cpu_millicores(spec.vcpu_count, policy.cpu_millicores);
    let cpu_quota = u64::from(millicores).saturating_mul(100);
    let mem_bytes = u64::from(spec.memory_mib).saturating_mul(1024 * 1024);

    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    env_map.insert(
        "PATH".to_owned(),
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
    );
    // 1) Base OCI image ENV
    for (k, v) in &overrides.oci_metadata.env {
        env_map.insert(k.clone(), v.clone());
    }
    env_map.insert("MABOX_SANDBOX_ID".to_owned(), sandbox_id.to_owned());
    env_map.insert("MABOX_ISOLATION_CLASS".to_owned(), "container".to_owned());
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
    // 3) Proxy ENV (HTTP_PROXY/HTTPS_PROXY/SSL_CERT_FILE/...)
    for (k, v) in &overrides.extra_env {
        env_map.insert(k.clone(), v.clone());
    }
    // 4) Zero-trust: inject ONLY secret placeholders (real secret values remain in mabox-proxy).
    for secret in &policy.secrets {
        env_map.insert(secret.env_name.clone(), secret.placeholder.clone());
    }
    let gpu_passthrough_active =
        !overrides.allocated_gpus.is_empty() && cfg.permits_gpu_passthrough();
    if gpu_passthrough_active {
        env_map.insert(
            "NVIDIA_VISIBLE_DEVICES".to_owned(),
            overrides.allocated_gpus.join(","),
        );
        env_map
            .entry("NVIDIA_DRIVER_CAPABILITIES".to_owned())
            .or_insert_with(|| "compute,utility".to_owned());
        if !cfg.nvidia_cdi_device_specs.is_empty() {
            env_map.insert(
                "NVIDIA_CDI_DEVICE_SPECS".to_owned(),
                cfg.nvidia_cdi_device_specs.join(","),
            );
        }
        if policy.gpu_mps || cfg.cuda_mps_pipe_directory.is_some() {
            let mps_dir = cfg
                .cuda_mps_pipe_directory
                .as_deref()
                .unwrap_or_else(|| Path::new("/tmp/nvidia-mps"));
            env_map.insert(
                "CUDA_MPS_PIPE_DIRECTORY".to_owned(),
                mps_dir.display().to_string(),
            );
            let thread_pct = mabox_core::fsm::node::compute_mps_active_thread_percentage(
                policy.gpu_vram_mib,
                cfg.gpu_vram_mib,
            );
            env_map.insert(
                "CUDA_MPS_ACTIVE_THREAD_PERCENTAGE".to_owned(),
                thread_pct.to_string(),
            );
        }
    }
    let env_vec: Vec<String> = env_map
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();

    let cwd = policy
        .template_workdir
        .clone()
        .or_else(|| overrides.oci_metadata.working_dir.clone())
        .filter(|dir| dir.starts_with('/'))
        .unwrap_or_else(|| "/workspace".to_owned());

    let tmp_opts: Vec<&str> = if cfg.allow_tmp_exec || policy.allow_tmp_exec {
        vec!["nosuid", "nodev", "mode=1777", "size=524288k"]
    } else {
        vec!["nosuid", "nodev", "noexec", "mode=1777", "size=262144k"]
    };

    let mut mounts = vec![
        json!({
            "destination": "/proc",
            "type": "proc",
            "source": "proc",
            "options": ["nosuid", "noexec", "nodev"]
        }),
        json!({
            "destination": "/dev",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]
        }),
        json!({
            "destination": "/tmp",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": tmp_opts
        }),
    ];
    if let Some(shm_bytes) = policy
        .shm_size_bytes
        .or(cfg.default_shm_size_bytes)
        .filter(|&b| b != 0)
    {
        mounts.push(json!({
            "destination": "/dev/shm",
            "type": "tmpfs",
            "source": "tmpfs",
            "options": [
                "nosuid",
                "nodev",
                "noexec",
                "mode=1777",
                format!("size={shm_bytes}")
            ]
        }));
    }
    if let Some(ws_dir) = workspace_host_dir {
        mounts.push(json!({
            "destination": "/workspace",
            "type": "bind",
            "source": ws_dir.display().to_string(),
            "options": ["rbind", "rw", "nosuid", "nodev"]
        }));
    }
    for vfs_bind in &overrides.extra_vfs_binds {
        let rw_flag = if vfs_bind.read_only { "ro" } else { "rw" };
        mounts.push(json!({
            "destination": vfs_bind.guest_mount_path,
            "type": "bind",
            "source": vfs_bind.host_dir.display().to_string(),
            "options": ["rbind", rw_flag, "nosuid", "nodev", "rslave"]
        }));
    }

    let (process_args, pause_mount) = resolve_crun_process_args(
        policy,
        cfg,
        &overrides.oci_metadata,
        overrides.rootfs_dir.as_deref(),
    );
    if let Some(pm) = pause_mount {
        mounts.push(pm);
    }
    if gpu_passthrough_active && (policy.gpu_mps || cfg.cuda_mps_pipe_directory.is_some()) {
        let mps_dir = cfg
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
    mounts.extend(overrides.extra_mounts.iter().cloned());

    let (uid, gid) = resolve_oci_user_uid_gid(
        overrides.oci_metadata.user.as_deref(),
        overrides.rootfs_dir.as_deref(),
    );

    let rdma_passthrough_active = !overrides.rdma_devices.is_empty()
        && cfg.permits_rdma_passthrough()
        && policy
            .isolation
            .required_capabilities
            .contains(&RuntimeCapability::RdmaPassthrough);
    let effective_share_host_network =
        overrides.share_host_network || (rdma_passthrough_active && overrides.netns_path.is_none());

    let mut namespaces = vec![
        json!({ "type": "pid" }),
        json!({ "type": "ipc" }),
        json!({ "type": "uts" }),
        json!({ "type": "mount" }),
    ];
    if !effective_share_host_network {
        if let Some(netns_path) = &overrides.netns_path {
            namespaces.push(json!({
                "type": "network",
                "path": netns_path.display().to_string()
            }));
        } else {
            namespaces.push(json!({ "type": "network" }));
        }
    }
    if cfg.enable_user_namespace {
        namespaces.push(json!({ "type": "user" }));
    }

    let trusted_posture =
        cfg.trusted_tenant_scope.is_some() || cfg.allow_trusted_internal_cluster || cfg.local_dev;
    let omit_cfs_quota = (cfg.omit_cfs_cpu_quota || policy.omit_cfs_cpu_quota) && trusted_posture;
    let mut cpu_resources = if omit_cfs_quota {
        json!({})
    } else {
        json!({
            "quota": cpu_quota,
            "period": CFS_PERIOD_US
        })
    };
    if let Some(cpus) = &overrides.cpuset_cpus {
        cpu_resources["cpus"] = json!(cpus);
    }
    if let Some(mems) = &overrides.cpuset_mems {
        cpu_resources["mems"] = json!(mems);
    }

    let mut memory_resources = json!({
        "limit": mem_bytes
    });
    if let Some(swap_max_bytes) = overrides.memory_swap_max_bytes {
        // OCI Runtime Spec defines `linux.resources.memory.swap` as total memory+swap.
        memory_resources["swap"] = json!(mem_bytes.saturating_add(swap_max_bytes));
    }

    let effective_pids_limit = policy
        .pids_limit
        .and_then(|v| i64::try_from(v).ok())
        .unwrap_or(cfg.pids_limit)
        .max(32);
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
    if !unified.is_empty() {
        resources["unified"] = Value::Object(unified);
    }

    let mut linux = json!({
        "namespaces": namespaces,
        "resources": resources,
        "maskedPaths": [
            "/proc/acpi",
            "/proc/asound",
            "/proc/kcore",
            "/proc/keys",
            "/proc/latency_stats",
            "/proc/timer_list",
            "/proc/timer_stats",
            "/proc/sched_debug",
            "/sys/firmware",
            "/proc/scsi"
        ],
        "readonlyPaths": [
            "/proc/bus",
            "/proc/fs",
            "/proc/irq",
            "/proc/sys",
            "/proc/sysrq-trigger"
        ]
    });

    let grant_userns_fuse = cfg.permits_userns_guest_fuse()
        && policy
            .isolation
            .required_capabilities
            .contains(&RuntimeCapability::GuestFuse);
    let mut oci_devices: Vec<Value> = Vec::new();
    let mut resource_devices: Vec<Value> = Vec::new();
    if grant_userns_fuse {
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
    if gpu_passthrough_active {
        let uvm_major = if overrides.nvidia_uvm_major > 0 {
            overrides.nvidia_uvm_major
        } else {
            236
        };
        let mut gpu_minors: Vec<u32> = overrides
            .allocated_gpus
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
        resource_devices.push(json!({
            "allow": true, "type": "c", "major": 195, "minor": 254, "access": "rwm"
        }));
        oci_devices.push(json!({
            "path": "/dev/nvidia-modeset",
            "type": "c",
            "major": 195,
            "minor": 254,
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
        resource_devices.push(json!({
            "allow": true, "type": "c", "major": uvm_major, "minor": 1, "access": "rwm"
        }));
        oci_devices.push(json!({
            "path": "/dev/nvidia-uvm-tools",
            "type": "c",
            "major": uvm_major,
            "minor": 1,
            "fileMode": 0o666,
            "uid": 0,
            "gid": 0
        }));
    }
    if rdma_passthrough_active {
        if resource_devices.is_empty() {
            resource_devices.push(json!({ "allow": false, "access": "rwm" }));
        }
        for rdma_dev in &overrides.rdma_devices {
            resource_devices.push(json!({
                "allow": true,
                "type": "c",
                "major": rdma_dev.major,
                "minor": rdma_dev.minor,
                "access": "rwm"
            }));
            oci_devices.push(json!({
                "path": rdma_dev.path,
                "type": "c",
                "major": rdma_dev.major,
                "minor": rdma_dev.minor,
                "fileMode": 0o666,
                "uid": 0,
                "gid": 0
            }));
        }
    }
    if !resource_devices.is_empty() {
        linux["resources"]["devices"] = Value::Array(resource_devices);
    }
    if !oci_devices.is_empty() {
        linux["devices"] = Value::Array(oci_devices);
    }

    if cfg.enable_seccomp {
        let denied: Vec<&str> = if grant_userns_fuse {
            DEFAULT_DENIED_SYSCALLS
                .iter()
                .copied()
                .filter(|&sc| sc != "mount" && sc != "umount2")
                .collect()
        } else {
            DEFAULT_DENIED_SYSCALLS.to_vec()
        };
        linux["seccomp"] = json!({
            "defaultAction": "SCMP_ACT_ALLOW",
            "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
            "syscalls": [
                {
                    "names": denied,
                    "action": "SCMP_ACT_ERRNO",
                    "errnoRet": 1
                }
            ]
        });
    }

    let process_caps: Vec<&str> = if rdma_passthrough_active {
        vec!["CAP_IPC_LOCK"]
    } else {
        Vec::new()
    };
    let effective_nofile = policy
        .rlimit_nofile
        .or(cfg.default_rlimit_nofile)
        .filter(|&v| v != 0)
        .unwrap_or(4096);
    let mut rlimits = vec![json!({
        "type": "RLIMIT_NOFILE",
        "hard": effective_nofile,
        "soft": effective_nofile
    })];
    if rdma_passthrough_active {
        rlimits.push(json!({
            "type": "RLIMIT_MEMLOCK",
            "hard": u64::MAX,
            "soft": u64::MAX
        }));
    }

    json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": { "uid": uid, "gid": gid },
            "args": process_args,
            "env": env_vec,
            "cwd": cwd,
            "noNewPrivileges": true,
            "capabilities": {
                "bounding": process_caps,
                "effective": process_caps,
                "inheritable": [],
                "permitted": process_caps,
                "ambient": process_caps
            },
            "rlimits": rlimits
        },
        "root": {
            "path": "rootfs",
            "readonly": cfg.read_only_rootfs
        },
        "hostname": sandbox_id,
        "mounts": mounts,
        "linux": linux
    })
}

fn resolve_crun_process_args(
    policy: &SandboxPolicy,
    cfg: &CrunRuntimeConfig,
    oci_meta: &TemplateOciMetadata,
    rootfs_dir: Option<&Path>,
) -> (Vec<String>, Option<Value>) {
    // 1. Explicit service command override label (JSON array of strings).
    if let Some(raw_cmd) = policy.labels.get("mabox.service_cmd_json")
        && let Ok(parsed) = serde_json::from_str::<Vec<String>>(raw_cmd)
        && !parsed.is_empty()
    {
        return (parsed, None);
    }

    let mut oci_argv = Vec::new();
    oci_argv.extend(oci_meta.entrypoint.iter().cloned());
    oci_argv.extend(oci_meta.cmd.iter().cloned());

    let wants_service_entrypoint = cfg.run_oci_entrypoint
        || policy.labels.contains_key("mabox.service_id")
        || policy
            .labels
            .get("mabox.run_oci_entrypoint")
            .is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            });

    // 2. Serverless Service / explicit OCI entrypoint execution.
    if wants_service_entrypoint && !oci_argv.is_empty() {
        return (oci_argv, None);
    }

    // 3. Sandbox / CI keepalive: prefer a static pause binary when configured so
    //    `scratch` / `distroless` / `alpine` images without `/bin/sh` launch cleanly.
    //    Skip dynamically-linked host Linux ELF binaries (`PT_INTERP` present)
    //    when mounting into arbitrary guest rootfs images (e.g. musl Alpine or
    //    scratch lacks `/lib64/ld-linux-x86-64.so.2`).
    if let Some(pause_bin) = cfg.pause_bin.as_deref()
        && pause_bin.is_file()
        && !is_dynamically_linked_linux_elf(pause_bin)
    {
        let mount = json!({
            "destination": CRUN_PAUSE_GUEST_PATH,
            "type": "bind",
            "source": pause_bin.display().to_string(),
            "options": ["bind", "ro", "nosuid", "nodev"]
        });
        return (vec![CRUN_PAUSE_GUEST_PATH.to_owned()], Some(mount));
    }

    // 4. If rootfs lacks `/bin/sh` (e.g. distroless/scratch) and OCI specifies an
    //    ENTRYPOINT/CMD, run the OCI argv instead of failing on missing `/bin/sh`.
    let has_shell = rootfs_dir.is_none_or(|dir| dir.join("bin/sh").exists());
    if !has_shell && !oci_argv.is_empty() {
        return (oci_argv, None);
    }

    (
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "trap 'exit 0' TERM INT; while :; do sleep 60; done".to_owned(),
        ],
        None,
    )
}

pub(crate) fn resolve_oci_user_uid_gid(
    user_spec: Option<&str>,
    rootfs_dir: Option<&Path>,
) -> (u32, u32) {
    let Some(raw) = user_spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return (0, 0);
    };
    let (user_part, group_part) = match raw.split_once(':') {
        Some((u, g)) => (u.trim(), Some(g.trim())),
        None => (raw, None),
    };
    let parsed_uid = user_part.parse::<u32>().ok();
    let parsed_gid = group_part.and_then(|g| g.parse::<u32>().ok());
    if let Some(uid) = parsed_uid {
        return (uid, parsed_gid.unwrap_or(uid));
    }
    if let Some(dir) = rootfs_dir
        && let Ok(passwd) = fs::read_to_string(dir.join("etc/passwd"))
    {
        for line in passwd.lines() {
            let mut fields = line.split(':');
            let Some(name) = fields.next() else { continue };
            if name == user_part {
                let _pw = fields.next();
                let uid = fields
                    .next()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let gid = parsed_gid
                    .or_else(|| fields.next().and_then(|s| s.parse::<u32>().ok()))
                    .unwrap_or(uid);
                return (uid, gid);
            }
        }
    }
    (0, parsed_gid.unwrap_or(0))
}

#[derive(Clone, Debug)]
struct CrunActiveExec {
    request_id: u64,
    exec_id: Option<String>,
    pid: u32,
    program: String,
    started_unix_ms: u64,
}

struct CrunExecGuard {
    active_execs: Arc<Mutex<HashMap<String, CrunActiveExec>>>,
    key: String,
}

impl Drop for CrunExecGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active_execs.lock() {
            guard.remove(&self.key);
        }
    }
}

#[derive(Debug)]
struct CrunSandboxEntry {
    bundle_dir: PathBuf,
    rootfs_dir: PathBuf,
    image_ref: String,
    overlay_mounted: bool,
    erofs_lease_digest: Option<String>,
    network: Option<VethSlotAttachment>,
    share_host_network: bool,
    proxy_handle: Option<ProxyServerHandle>,
    pinned_cpus: Option<PinnedEngineCpus>,
    /// Authoritative pure Sans-I/O execution & egress-fencing phase
    /// (`mabox_core::fsm::node::RuntimeInstanceLifecycleFsm`).
    lifecycle: mabox_core::fsm::node::RuntimeInstancePhase,
    memory_mib: u64,
    allocated_gpus: Vec<String>,
    gpu_vram_mib: Option<u32>,
    started_unix_ms: u64,
    active_execs: Arc<Mutex<HashMap<String, CrunActiveExec>>>,
}

/// Lock-free concurrent handle for exec and confined host-side FS RPCs on one
/// running [`CrunRuntime`] sandbox.
#[derive(Clone, Debug)]
pub struct CrunExecHandle {
    sandbox_id: String,
    crun_bin: PathBuf,
    state_root: PathBuf,
    rootfs_dir: PathBuf,
    vfs_manager: Option<Arc<SandboxVfsManager>>,
    active_execs: Arc<Mutex<HashMap<String, CrunActiveExec>>>,
}

impl CrunExecHandle {
    /// Executes one command inside the container via `crun exec`.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on process spawn error.
    pub fn exec(&self, request: &ExecRequest) -> Result<GuestExecResult, CrunRuntimeError> {
        let mut noop = |_: GuestOutputStream, _: &[u8]| {};
        self.exec_streaming(request, None, &mut noop)
    }

    /// Executes one command inside the container via `crun exec`, streaming
    /// live stdout/stderr chunks to `on_chunk` as bytes arrive while tracking
    /// the active child PID for [`Self::list_processes`] and [`Self::signal_exec`].
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on process spawn or wait error.
    pub fn exec_streaming(
        &self,
        request: &ExecRequest,
        exec_id: Option<&str>,
        on_chunk: &mut dyn FnMut(GuestOutputStream, &[u8]),
    ) -> Result<GuestExecResult, CrunRuntimeError> {
        let mut cmd = Command::new(&self.crun_bin);
        cmd.arg("--root").arg(&self.state_root).arg("exec");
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
                CrunActiveExec {
                    request_id: request.request_id,
                    exec_id: exec_id.map(ToOwned::to_owned),
                    pid,
                    program: request.program.clone(),
                    started_unix_ms,
                },
            );
        }
        let _guard = CrunExecGuard {
            active_execs: Arc::clone(&self.active_execs),
            key,
        };

        Ok(stream_child_output(child, on_chunk)?)
    }

    /// Sends a POSIX signal to a targeted active `crun exec` child process
    /// (when `exec_id` or `target_request_id` is supplied), or to the container
    /// PID 1 via `crun kill` when no specific exec target is named.
    ///
    /// # Errors
    ///
    /// Never fails hard if the process already exited; returns delivery status.
    pub fn signal_exec(
        &self,
        target_request_id: Option<u64>,
        exec_id: Option<&str>,
        signal: ExecSignal,
    ) -> Result<GuestExecSignalResult, CrunRuntimeError> {
        if exec_id.is_some() || target_request_id.is_some() {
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
                return Ok(GuestExecSignalResult {
                    delivered,
                    pid: delivered.then_some(pid),
                });
            }
            #[cfg(not(unix))]
            {
                let _ = (pid, signal);
                return Ok(GuestExecSignalResult {
                    delivered: false,
                    pid: None,
                });
            }
        }

        let sig_name = match signal {
            ExecSignal::Interrupt => "SIGINT",
            ExecSignal::Terminate => "SIGTERM",
            ExecSignal::Kill => "SIGKILL",
            ExecSignal::Hangup => "SIGHUP",
            ExecSignal::Quit => "SIGQUIT",
            ExecSignal::Usr1 => "SIGUSR1",
            ExecSignal::Usr2 => "SIGUSR2",
        };
        let delivered = Command::new(&self.crun_bin)
            .arg("--root")
            .arg(&self.state_root)
            .arg("kill")
            .arg(&self.sandbox_id)
            .arg(sig_name)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        Ok(GuestExecSignalResult {
            delivered,
            pid: None,
        })
    }

    /// Lists active `crun exec` processes currently running in this sandbox.
    ///
    /// # Errors
    ///
    /// Never fails; returns an ordered snapshot of active tracked processes.
    pub fn list_processes(&self) -> Result<Vec<ActiveExecProcess>, CrunRuntimeError> {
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

    /// Reads a file inside the container rootfs with strict symlink confinement.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on path traversal or I/O error.
    pub fn read_file(
        &self,
        guest_path: &str,
        max_bytes: Option<u64>,
    ) -> Result<GuestFileData, CrunRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) =
                mgr.resolve_mount_for_path(&self.sandbox_id, guest_path)
        {
            let (data, truncated) = engine
                .direct_read_file(&rel_path, max_bytes)
                .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
            return Ok(GuestFileData { data, truncated });
        }
        let resolved = resolve_confined_rootfs_path(&self.rootfs_dir, guest_path, false)
            .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
        let limit = usize::try_from(max_bytes.unwrap_or(512 * 1024)).unwrap_or(512 * 1024);
        let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
        let file = fs::File::open(&resolved)?;
        let cap_hint = file
            .metadata()
            .ok()
            .and_then(|m| usize::try_from(m.len().min(limit_u64.saturating_add(1))).ok())
            .unwrap_or(0)
            .min(1024 * 1024);
        let mut bytes = Vec::with_capacity(cap_hint);
        file.take(limit_u64.saturating_add(1))
            .read_to_end(&mut bytes)?;
        let truncated = bytes.len() > limit;
        if truncated {
            bytes.truncate(limit);
        }
        Ok(GuestFileData {
            data: bytes,
            truncated,
        })
    }

    /// Writes a file inside the container rootfs with strict symlink confinement.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on path traversal or I/O error.
    pub fn write_file(
        &self,
        guest_path: &str,
        data: &[u8],
        create_parents: bool,
    ) -> Result<u64, CrunRuntimeError> {
        self.write_file_with_mode(guest_path, data, None, create_parents)
    }

    /// Writes a file with optional POSIX permissions inside the confined rootfs.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on path traversal or I/O error.
    pub fn write_file_with_mode(
        &self,
        guest_path: &str,
        data: &[u8],
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, CrunRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) =
                mgr.resolve_mount_for_path(&self.sandbox_id, guest_path)
        {
            return engine
                .direct_write_file(&rel_path, data, create_parents)
                .map_err(|err| CrunRuntimeError::Config(err.to_string()));
        }
        let resolved = resolve_confined_rootfs_path(&self.rootfs_dir, guest_path, create_parents)
            .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
        if create_parents && let Some(parent) = resolved.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&resolved, data)?;
        #[cfg(unix)]
        if let Some(raw_mode) = mode {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&resolved, fs::Permissions::from_mode(raw_mode & 0o7777))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        Ok(u64::try_from(data.len()).unwrap_or(u64::MAX))
    }

    /// Queries metadata for a path inside the container rootfs.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on path traversal error.
    pub fn stat_path(&self, guest_path: &str) -> Result<GuestPathStat, CrunRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) =
                mgr.resolve_mount_for_path(&self.sandbox_id, guest_path)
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
                Err(err) => Err(CrunRuntimeError::Config(err.to_string())),
            };
        }
        let resolved = resolve_confined_rootfs_path(&self.rootfs_dir, guest_path, false)
            .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
        match fs::symlink_metadata(&resolved) {
            Ok(meta) => Ok(GuestPathStat {
                exists: true,
                is_dir: meta.is_dir(),
                is_file: meta.is_file(),
                size_bytes: meta.len(),
                mode: host_meta_mode(&meta),
            }),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(GuestPathStat::default()),
            Err(err) => Err(CrunRuntimeError::Io(err)),
        }
    }

    /// Lists entries in a directory inside the container rootfs.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on path traversal or I/O error.
    pub fn list_dir(&self, guest_path: &str) -> Result<Vec<GuestDirEntry>, CrunRuntimeError> {
        if let Some(mgr) = &self.vfs_manager
            && let Some((engine, rel_path)) =
                mgr.resolve_mount_for_path(&self.sandbox_id, guest_path)
        {
            let entries = engine
                .readdir_by_path(&rel_path)
                .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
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
        let resolved = resolve_confined_rootfs_path(&self.rootfs_dir, guest_path, false)
            .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
        let mut entries = Vec::new();
        for item in fs::read_dir(&resolved)? {
            let item = item?;
            let meta = fs::symlink_metadata(item.path())?;
            entries.push(GuestDirEntry {
                name: item.file_name().to_string_lossy().into_owned(),
                is_dir: meta.is_dir(),
                is_file: meta.is_file(),
                size_bytes: meta.len(),
                mode: host_meta_mode(&meta),
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    /// Streams a `tar` archive of a sandbox path to `on_chunk`.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on path traversal, size cap, or I/O error.
    pub fn archive_download(
        &self,
        guest_path: &str,
        max_bytes: Option<u64>,
        on_chunk: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<GuestArchiveStats, CrunRuntimeError> {
        let host_path = resolve_confined_rootfs_path(&self.rootfs_dir, guest_path, false)
            .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
        let limit = max_bytes
            .unwrap_or(DEFAULT_MAX_ARCHIVE_BYTES)
            .min(DEFAULT_MAX_ARCHIVE_BYTES);
        let mut entries = 0_u64;
        let writer = ChunkedTarWriter::new(limit, on_chunk);
        let mut builder = tar::Builder::new(writer);
        let build_res: Result<(), CrunRuntimeError> = (|| {
            if host_path.is_file() {
                let name = host_path
                    .file_name()
                    .map_or_else(|| "file".to_owned(), |n| n.to_string_lossy().into_owned());
                builder.append_path_with_name(&host_path, name)?;
                entries = 1;
            } else if host_path.is_dir() {
                entries = append_crun_dir_to_tar(&mut builder, &host_path, Path::new(""))?;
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
                    return Err(CrunRuntimeError::Config(format!(
                        "archive exceeds max_bytes limit ({observed} > {limit})"
                    )));
                }
                Err(err)
            }
        }
    }

    /// Streams a `tar` archive upload into `dest_dir` with zip-slip protection.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on zip-slip path traversal or extraction failure.
    pub fn archive_upload(
        &self,
        dest_dir: &str,
        create_parents: bool,
        max_bytes: Option<u64>,
        reader: &mut dyn Read,
    ) -> Result<GuestArchiveStats, CrunRuntimeError> {
        let host_dest = resolve_confined_rootfs_path(&self.rootfs_dir, dest_dir, create_parents)
            .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
        if !host_dest.exists() {
            if create_parents {
                fs::create_dir_all(&host_dest)?;
            } else {
                return Err(CrunRuntimeError::Config(format!(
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
            return Err(CrunRuntimeError::Config(format!(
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
                        return Err(CrunRuntimeError::Config(format!(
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
            // entry so tenant-created symlinks inside the container rootfs can never
            // redirect `archive_upload` writes onto the host filesystem.
            let target = resolve_confined_rootfs_path(&canonical_dest, &rel_abs, true)
                .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
            if entry.header().entry_type().is_dir() {
                if fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(CrunRuntimeError::Config(format!(
                        "archive entry collides with symlink: {}",
                        rel.display()
                    )));
                }
                fs::create_dir_all(&target)?;
            } else if entry.header().entry_type().is_file() {
                if fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(CrunRuntimeError::Config(format!(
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

struct ResolvedCrunImage {
    rootfs_dir: PathBuf,
    oci_metadata: TemplateOciMetadata,
}

#[derive(Default)]
struct StartedCrunProxy {
    handle: Option<ProxyServerHandle>,
    env: BTreeMap<String, String>,
    port: Option<u16>,
    transparent_ports: Option<crate::engine_kit::TransparentEgressPorts>,
}

/// Production daemonless hardened Linux OCI container runtime (`crun`).
#[derive(Debug)]
pub struct CrunRuntime {
    config: CrunRuntimeConfig,
    state_root: PathBuf,
    platform: Arc<EnginePlatform>,
    erofs_fscache_caps: ErofsFscacheCapabilities,
    erofs_mounts: Arc<SharedErofsMountManager>,
    allocated_gpu_devices: Arc<Mutex<BTreeSet<String>>>,
    allocated_gpu_vram_mib: Arc<Mutex<BTreeMap<String, u32>>>,
    sandboxes: Arc<Mutex<HashMap<String, CrunSandboxEntry>>>,
    /// Cached per-sandbox `cgroup v2` directories so periodic reclaim never
    /// spawns `crun state` subprocesses every 2s while holding shard locks (Issue #145).
    cgroup_dir_cache: Mutex<HashMap<String, PathBuf>>,
    secret_resolver: crate::secret_resolver::SecretResolver,
    shared_posix_volumes: Arc<crate::shared_posix::SharedPosixVolumeManager>,
}

impl CrunRuntime {
    /// Creates a new [`CrunRuntime`], initializing its bundle, OCI cache,
    /// `crun` state directories, and shared [`EnginePlatform`].
    ///
    /// Returns the `crun` binary path configured for this runtime.
    #[must_use]
    pub fn crun_bin(&self) -> &Path {
        &self.config.crun_bin
    }

    /// Returns the `crun --root` state directory configured for this runtime.
    #[must_use]
    pub fn state_root(&self) -> &Path {
        &self.state_root
    }

    /// Returns `true` when `id` is tracked by this runtime.
    #[must_use]
    pub fn contains_sandbox(&self, id: &SandboxId) -> bool {
        self.sandboxes
            .lock()
            .is_ok_and(|guard| guard.contains_key(id.as_str()))
    }

    /// # Errors
    ///
    /// Returns [`CrunRuntimeError::Io`] if working directories cannot be created.
    pub fn new(config: CrunRuntimeConfig) -> Result<Self, CrunRuntimeError> {
        let state_root = config.work_dir.join("crun-state");
        fs::create_dir_all(config.work_dir.join("bundles"))?;
        fs::create_dir_all(config.work_dir.join("oci-cache"))?;
        fs::create_dir_all(&state_root)?;

        let mut platform_cfg = EnginePlatformConfig::new(
            "crun",
            RuntimeBackendKind::Crun,
            &config.work_dir,
            config.storage.clone(),
        );
        platform_cfg.host_preset = config.host_preset;
        platform_cfg.pin_physical_cores = config.pin_physical_cores;
        platform_cfg.cgroup_memory_high_pct = config.cgroup_memory_high_pct;
        platform_cfg.cgroup_memory_swap_max_pct = config.cgroup_memory_swap_max_pct;
        platform_cfg.zram_pool_disksize_bytes = config.zram_pool_disksize_bytes;

        let pool_backend = match config.network_backend {
            CrunNetworkBackend::LinuxSystem => VethPoolBackend::LinuxSystem,
            CrunNetworkBackend::DryRun => VethPoolBackend::DryRun,
        };
        let preset_resolved = crate::engine_kit::EngineHostPresetConfig::resolve(
            RuntimeBackendKind::Crun,
            config.host_preset,
        );
        let prewarm_target = config.net_prewarm_slots.unwrap_or_else(|| {
            if config.network_mode == CrunNetworkMode::VethNftables
                && config.network_backend == CrunNetworkBackend::LinuxSystem
            {
                preset_resolved.net_prewarm_slots
            } else {
                0
            }
        });
        platform_cfg.net_pool = Some(VethPoolConfig::for_crun(pool_backend, prewarm_target));
        let platform = config
            .shared_platform
            .clone()
            .unwrap_or_else(|| Arc::new(EnginePlatform::new(platform_cfg)));
        let erofs_fscache_caps = probe_erofs_fscache();
        let erofs_mounts = SharedErofsMountManager::shared_or_new(
            config.work_dir.join("erofs-mounts"),
            "mabox-crun-erofs",
            ErofsMountMode::LinuxKernelFscache,
            None,
        );

        let allocated_gpu_devices = config
            .shared_allocated_gpus
            .clone()
            .unwrap_or_else(|| Arc::new(Mutex::new(BTreeSet::new())));
        let shared_posix_volumes = crate::shared_posix::SharedPosixVolumeManager::shared_for_root(
            config.work_dir.join("shared-posix"),
            "crun-node",
        );
        Ok(Self {
            config,
            state_root,
            platform,
            erofs_fscache_caps,
            erofs_mounts,
            allocated_gpu_devices,
            allocated_gpu_vram_mib: Arc::new(Mutex::new(BTreeMap::new())),
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
            cgroup_dir_cache: Mutex::new(HashMap::new()),
            secret_resolver: crate::secret_resolver::SecretResolver::from_env(),
            shared_posix_volumes,
        })
    }

    /// Overrides the node-wide [`crate::shared_posix::SharedPosixVolumeManager`]
    /// so mixed-tier runtimes (`crun`, `gVisor`, `Firecracker`) on the same host
    /// share one authoritative host-mounted `mabox-ublk` workspace manager (#144).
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
    /// Returns [`CrunRuntimeError::Config`] if active sandboxes remain attached.
    pub fn remove_volume(&self, tenant: &str, volume_id: &str) -> Result<bool, CrunRuntimeError> {
        self.shared_posix_volumes
            .delete_volume(tenant, volume_id)
            .map_err(CrunRuntimeError::Config)
    }

    /// Executes a live `#88` `CoW` fork of an active co-located `SharedPosix` workspace.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError::Config`] on validation or fork failure.
    pub fn fork_volume(
        &self,
        tenant: &str,
        source_volume_id: &str,
        target_volume_id: &str,
        size_mib: u64,
    ) -> Result<crate::shared_posix::SharedPosixForkReport, CrunRuntimeError> {
        self.shared_posix_volumes
            .fork_volume_live(tenant, source_volume_id, target_volume_id, size_mib)
            .map_err(CrunRuntimeError::Config)
    }

    fn allocate_crun_gpus(&self, policy: &SandboxPolicy) -> Result<Vec<String>, CrunRuntimeError> {
        let requested_gpus = usize::from(policy.gpu_count);
        if requested_gpus == 0 {
            return Ok(Vec::new());
        }
        if !self.config.permits_gpu_passthrough() {
            return Err(CrunRuntimeError::UnsupportedOperation(
                "L1 crun NVIDIA GPU passthrough requires trusted-tenant posture and capacity_gpus > 0 (fail-closed)"
                    .to_owned(),
            ));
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
        if let Some(req_vram) = policy.gpu_vram_mib {
            if req_vram == 0 {
                return Err(CrunRuntimeError::Config(
                    "fractional gpu_vram_mib must be > 0 on crun host".to_owned(),
                ));
            }
            let mut chosen = Vec::with_capacity(requested_gpus);
            for dev in &pool {
                if gpu_guard.contains(dev) {
                    continue;
                }
                let used = vram_guard.get(dev).copied().unwrap_or(0);
                if self.config.gpu_vram_mib.saturating_sub(used) >= req_vram {
                    chosen.push(dev.clone());
                    if chosen.len() == requested_gpus {
                        break;
                    }
                }
            }
            if chosen.len() < requested_gpus {
                return Err(CrunRuntimeError::Config(
                    "insufficient fractional NVIDIA GPU VRAM headroom on this crun host".to_owned(),
                ));
            }
            for dev in &chosen {
                let entry = vram_guard.entry(dev.clone()).or_insert(0);
                *entry = entry.saturating_add(req_vram);
            }
            return Ok(chosen);
        }
        let idle_pool: Vec<String> = pool
            .into_iter()
            .filter(|dev| vram_guard.get(dev).copied().unwrap_or(0) == 0)
            .collect();
        mabox_core::fsm::node::resource_pool::allocate_exclusive_from_pool(
            &idle_pool,
            &mut gpu_guard,
            requested_gpus,
        )
        .map_err(|avail| {
            CrunRuntimeError::Config(format!(
                "insufficient unallocated NVIDIA GPU slots on this crun host (requested={requested_gpus}, available={avail})"
            ))
        })
    }

    fn release_crun_gpus(&self, gpus: &[String], gpu_vram_mib: Option<u32>) {
        if gpus.is_empty() {
            return;
        }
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

    /// Returns the probed kernel `EROFS` loopback / `fscache (ondemand)` capabilities.
    #[must_use]
    pub const fn erofs_fscache_capabilities(&self) -> &ErofsFscacheCapabilities {
        &self.erofs_fscache_caps
    }

    /// Returns the active rootfs storage mode (`erofs+fscache`,
    /// `erofs-loopback+overlayfs`, `overlayfs`, or `cow-copy`) for this runtime (`#293`).
    #[must_use]
    pub const fn rootfs_storage_mode(&self) -> CrunRootfsStorageMode {
        self.erofs_fscache_caps
            .crun_storage_mode(self.config.use_overlayfs)
    }

    /// Returns shared EROFS lowerdir mount/reuse/unmount counters.
    #[must_use]
    pub fn erofs_mount_stats(&self) -> SharedErofsMountStats {
        self.erofs_mounts.stats()
    }

    /// Configures a deterministic simulated shared EROFS lowerdir mount mode
    /// for cross-platform integration tests without requiring Linux root mounts.
    #[must_use]
    pub fn with_simulated_erofs_fscache(mut self, ready: bool) -> Self {
        self.erofs_fscache_caps = if ready {
            ErofsFscacheCapabilities {
                readiness: ErofsFscacheReadiness::Ready,
                local_erofs_supported: true,
                kernel_version: Some("6.6.0-simulated".to_owned()),
                detail: Some("simulated EROFS over fscache ready".to_owned()),
            }
        } else {
            ErofsFscacheCapabilities {
                readiness: ErofsFscacheReadiness::ErofsFilesystemMissing,
                local_erofs_supported: false,
                kernel_version: Some("5.15.0-simulated".to_owned()),
                detail: Some("simulated erofs filesystem absent".to_owned()),
            }
        };
        self.erofs_mounts = Arc::new(SharedErofsMountManager::new(
            self.config.work_dir.join("erofs-mounts"),
            "mabox-crun-erofs",
            ErofsMountMode::SimulatedSharedDir,
            None,
        ));
        self
    }

    /// Simulates a stock Linux >= 5.19 kernel (e.g., Ubuntu 24.04) where
    /// `CONFIG_EROFS_FS` is available for local loop mounts while
    /// `CONFIG_EROFS_FS_ONDEMAND` is absent.
    #[must_use]
    pub fn with_simulated_local_erofs_only(mut self) -> Self {
        self.erofs_fscache_caps = ErofsFscacheCapabilities {
            readiness: ErofsFscacheReadiness::OndemandUnavailable,
            local_erofs_supported: true,
            kernel_version: Some("6.8.0-ubuntu2404-simulated".to_owned()),
            detail: Some("simulated CONFIG_EROFS_FS present without ondemand".to_owned()),
        };
        self.erofs_mounts = Arc::new(SharedErofsMountManager::new(
            self.config.work_dir.join("erofs-mounts"),
            "mabox-crun-erofs",
            ErofsMountMode::SimulatedSharedDir,
            None,
        ));
        self
    }

    /// Simulates an Ubuntu 22.04 LTS (kernel 5.15) host where `erofs` loopback
    /// mounts + `overlayfs` are supported while `>= 5.19` fscache on-demand is not (`#293`).
    #[must_use]
    pub fn with_simulated_linux_515_erofs_loopback(mut self) -> Self {
        self.erofs_fscache_caps = ErofsFscacheCapabilities {
            readiness: ErofsFscacheReadiness::KernelTooOld,
            local_erofs_supported: true,
            kernel_version: Some("5.15.0-ubuntu2204-simulated".to_owned()),
            detail: Some(
                "kernel 5.15 supports local EROFS loopback + overlayfs; EROFS+fscache on-demand requires >= 5.19"
                    .to_owned(),
            ),
        };
        self.erofs_mounts = Arc::new(SharedErofsMountManager::new(
            self.config.work_dir.join("erofs-mounts"),
            "mabox-crun-erofs",
            ErofsMountMode::SimulatedSharedDir,
            None,
        ));
        self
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

    /// Waits for all queued background async CAS uploads (portable disk
    /// snapshots) to finish replicating to remote object storage.
    pub fn flush_async_uploads(&self, timeout: Duration) -> bool {
        self.platform.flush_async_uploads(timeout)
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

    pub(crate) fn cache_cgroup_dir(&self, id: &str, dir: PathBuf) {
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
        let pid = self.query_crun_container_pid(id.as_str())?;
        let cgroup_raw = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        let rel = Self::parse_cgroup_v2_rel_path(&cgroup_raw)?;
        let resolved = Path::new("/sys/fs/cgroup").join(rel);
        self.cache_cgroup_dir(id.as_str(), resolved.clone());
        Some(resolved)
    }

    /// Triggers proactive Linux 6.1+ `cgroup v2` `memory.reclaim` for `id` if
    /// its cgroup path is resolvable (container equivalent of `virtio-balloon`).
    pub fn reclaim_memory(&self, id: &SandboxId, reclaim_bytes: u64) -> bool {
        let Some(cgroup_dir) = self.resolve_container_cgroup_dir(id) else {
            return false;
        };
        trigger_cgroup_v2_memory_reclaim(&cgroup_dir, reclaim_bytes)
    }

    /// Returns the configured memory limit in bytes for an active `crun` sandbox.
    #[must_use]
    pub fn sandbox_memory_limit_bytes(&self, id: &SandboxId) -> Option<u64> {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .get(id.as_str())
            .filter(|entry| entry.memory_mib > 0)
            .map(|entry| entry.memory_mib.saturating_mul(1024 * 1024))
    }

    /// Proactively triggers bounded `cgroup v2` `memory.reclaim` (25% step)
    /// across running `crun` sandboxes when host physical RAM crosses the soft
    /// pressure watermark. Returns the number of sandboxes reclaimed.
    pub fn reclaim_memory_under_pressure(&mut self) -> usize {
        let targets: Vec<(SandboxId, u64)> = {
            let guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard
                .iter()
                .filter(|(_, entry)| !entry.lifecycle.is_paused())
                .filter_map(|(id, entry)| {
                    let sb_id = SandboxId::new(id.clone()).ok()?;
                    let mem_bytes = entry.memory_mib.max(64).saturating_mul(1024 * 1024);
                    Some((sb_id, mem_bytes / 4))
                })
                .collect()
        };
        let mut reclaimed = 0_usize;
        for (id, step_bytes) in targets {
            if self.reclaim_memory(&id, step_bytes) {
                reclaimed += 1;
            }
        }
        reclaimed
    }

    /// Freezes all processes inside container `id` via Linux `cgroup v2`
    /// `cgroup.freeze = 1` (ADR-020 sub-ms idle pause without CRIU).
    pub fn freeze_sandbox(&self, id: &SandboxId) -> bool {
        let Some(cgroup_dir) = self.resolve_container_cgroup_dir(id) else {
            return false;
        };
        set_cgroup_v2_frozen(&cgroup_dir, true)
    }

    /// Thaws a frozen container `id` via Linux `cgroup v2` `cgroup.freeze = 0`.
    pub fn thaw_sandbox(&self, id: &SandboxId) -> bool {
        let Some(cgroup_dir) = self.resolve_container_cgroup_dir(id) else {
            return false;
        };
        set_cgroup_v2_frozen(&cgroup_dir, false)
    }

    /// Returns whether container `id` is currently frozen via `cgroup v2`.
    #[must_use]
    pub fn is_sandbox_frozen(&self, id: &SandboxId) -> Option<bool> {
        let cgroup_dir = self.resolve_container_cgroup_dir(id)?;
        read_cgroup_v2_frozen(&cgroup_dir)
    }

    /// Returns the root working directory hosting bundles and OCI caches.
    #[must_use]
    pub fn work_dir(&self) -> &Path {
        &self.config.work_dir
    }

    /// Enforces ADR-014 fail-closed container tenant admission before starting a sandbox.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError::TenantScopeDenied`] if `tenant` is not
    /// authorized for this `Container` node.
    pub fn authorize_tenant(&self, tenant: Option<&str>) -> Result<(), CrunRuntimeError> {
        if let Some(scope) = self.config.trusted_tenant_scope.as_deref() {
            return match tenant {
                Some(t) if t == scope => Ok(()),
                other => Err(CrunRuntimeError::TenantScopeDenied(format!(
                    "node is locked to trusted_tenant_scope={scope:?}, rejected tenant {other:?}"
                ))),
            };
        }
        if self.config.allow_trusted_internal_cluster || self.config.local_dev {
            return Ok(());
        }
        Err(CrunRuntimeError::TenantScopeDenied(
            "cloud Container node requires either trusted_tenant_scope or allow_trusted_internal_cluster=true"
                .to_owned(),
        ))
    }

    /// Returns the host-side `rootfs/` directory for a tracked sandbox, if any.
    #[must_use]
    pub fn sandbox_rootfs_dir(&self, id: &SandboxId) -> Option<PathBuf> {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.get(id.as_str()).map(|entry| entry.rootfs_dir.clone())
    }

    /// Returns the live [`SandboxIngressTarget`] (`DirectTcp`) for `id` so
    /// `mabox-edge-proxy` / `MaboxMux` can route HTTP/WebSocket Serverless
    /// traffic directly to the container's IP.
    #[must_use]
    pub fn ingress_target(&self, id: &SandboxId) -> Option<SandboxIngressTarget> {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = guard.get(id.as_str())?;
        if let Some(net) = &entry.network {
            return Some(SandboxIngressTarget::DirectTcp {
                host_ip: IpAddr::V4(net.container_ip),
            });
        }
        if entry.share_host_network {
            return Some(SandboxIngressTarget::DirectTcp {
                host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            });
        }
        None
    }

    /// Returns the active [`CrunNetworkAttachment`] for `id`, if `VethNftables`
    /// networking was provisioned for this container.
    #[must_use]
    pub fn network_attachment(&self, id: &SandboxId) -> Option<CrunNetworkAttachment> {
        self.sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id.as_str())
            .and_then(|entry| entry.network.as_ref().map(CrunNetworkAttachment::from))
    }

    /// Returns a lock-free [`CrunExecHandle`] for `id`.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError::SandboxNotFound`] if `id` is not running.
    pub fn exec_handle(&self, id: &SandboxId) -> Result<CrunExecHandle, CrunRuntimeError> {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = guard
            .get(id.as_str())
            .ok_or_else(|| CrunRuntimeError::SandboxNotFound(id.as_str().to_owned()))?;
        Ok(CrunExecHandle {
            sandbox_id: id.as_str().to_owned(),
            crun_bin: self.config.crun_bin.clone(),
            state_root: self.state_root.clone(),
            rootfs_dir: entry.rootfs_dir.clone(),
            vfs_manager: self.config.vfs_manager.clone(),
            active_execs: Arc::clone(&entry.active_execs),
        })
    }

    /// Returns the shared CAS [`LayerStore`] configured for this runtime.
    #[must_use]
    pub const fn storage(&self) -> &LayerStore {
        &self.config.storage
    }

    /// Builds a reusable OCI template directly on a daemonless `crun` node:
    /// pulls/unpacks `spec.base_image` via `mabox-oci` (zero Docker/BuildKit),
    /// executes any declarative `spec.steps` inside an isolated build container,
    /// archives the resulting rootfs tar into `LayerStore` CAS, and returns a
    /// [`TemplateBuildOutcome`] ready for `cas://` launches.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on OCI pull/unpack, build step, or CAS error.
    #[allow(clippy::too_many_lines)]
    pub fn build_template(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
    ) -> Result<TemplateBuildOutcome, CrunRuntimeError> {
        self.build_template_with_parent(tenant, template_id, version, spec, None)
    }

    /// Builds a dynamic `crun` template from an OCI image, CAS archive, local
    /// rootfs directory, or by CoW-forking a `Ready` parent template (`parent`,
    /// Issue #123).
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] on OCI pull/unpack, parent CoW-fork, build
    /// step, or CAS error.
    #[allow(clippy::too_many_lines)]
    pub fn build_template_with_parent(
        &mut self,
        tenant: &str,
        template_id: &str,
        version: u64,
        spec: &TemplateSpec,
        parent: Option<&mabox_control::ResolvedParentTemplate>,
    ) -> Result<TemplateBuildOutcome, CrunRuntimeError> {
        let mut logs = Vec::new();
        let tmpl_dir = self
            .config
            .work_dir
            .join("templates")
            .join(format!("{template_id}-v{version}"));
        let _ = fs::remove_dir_all(&tmpl_dir);
        fs::create_dir_all(&tmpl_dir)?;

        let mut resolved_oci_digest = None;
        let mut oci_metadata = TemplateOciMetadata::default();
        let rootfs_dir = if let Some(parent) = parent {
            let protected = template_builder::protect_parent_template_artifacts(
                &self.config.storage,
                parent,
                None,
            );
            resolved_oci_digest.clone_from(&parent.resolved_oci_digest);
            oci_metadata = parent.oci_metadata.clone();
            let dst = tmpl_dir.join("rootfs");
            if let Some(digest_hex) = parent.rootfs_digest.as_deref() {
                let cas_ref = format!("cas://{digest_hex}");
                let resolved =
                    self.resolve_and_materialize_oci_source(&cas_ref, &SandboxPolicy::default())?;
                clone_tree_cow(&resolved.rootfs_dir, &dst)?;
                logs.push(format!(
                    "crun incremental CoW fork from parent template {} v{} ({cas_ref}, protected {} CAS digests)",
                    parent.template_id,
                    parent.version,
                    protected.len()
                ));
            } else if Path::new(&spec.base_image).is_dir() {
                clone_tree_cow(Path::new(&spec.base_image), &dst)?;
                logs.push(format!(
                    "crun incremental CoW fork from parent template {} local dir {}",
                    parent.template_id, spec.base_image
                ));
            } else {
                return Err(CrunRuntimeError::Config(format!(
                    "parent template {} has no resolvable CAS rootfs_digest for crun incremental build",
                    parent.template_id
                )));
            }
            dst
        } else if template_builder::is_oci_base_image(&spec.base_image) {
            let blob_cache = self.config.work_dir.join("oci-blobs");
            let built = template_builder::prepare_oci_rootfs_blocking(
                spec,
                &tmpl_dir,
                Some(blob_cache),
                false,
            )
            .map_err(CrunRuntimeError::Config)?;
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

        let mut final_rootfs = rootfs_dir.clone();
        if !spec.steps.is_empty() {
            let bake_name = format!(
                "tmpl-crun-{}-v{version}-{}",
                sanitize_id_fragment(template_id),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis() % 1_000_000)
            );
            let bake_id = SandboxId::new(bake_name)
                .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
            let build_spec = SandboxSpec {
                image_ref: rootfs_dir.display().to_string(),
                vcpu_count: spec.vcpu_count.max(1),
                memory_mib: spec.memory_mib.max(128),
                hard_ttl: Some(Duration::from_secs(3600)),
                lease_ttl: Some(Duration::from_secs(600)),
                renewal_window: Duration::from_secs(30),
            };
            let mut build_policy = template_builder::build_isolated_build_policy(spec, None);
            if !tenant.trim().is_empty() {
                build_policy
                    .labels
                    .insert("mabox.tenant".to_owned(), tenant.to_owned());
            } else if let Some(scope) = self.config.trusted_tenant_scope.clone() {
                build_policy.labels.insert("mabox.tenant".to_owned(), scope);
            }

            let prev_ro = self.config.read_only_rootfs;
            let prev_tmp_exec = self.config.allow_tmp_exec;
            self.config.read_only_rootfs = false;
            self.config.allow_tmp_exec = true;
            let launch_res = self.launch_with_policy(&bake_id, &build_spec, &build_policy);
            self.config.read_only_rootfs = prev_ro;
            self.config.allow_tmp_exec = prev_tmp_exec;
            launch_res?;

            let mut req_id = 1_u64;
            let step_res = template_builder::run_build_steps_on_runtime(
                self,
                &bake_id,
                &spec.steps,
                &mut oci_metadata,
                &mut req_id,
                &mut logs,
            );
            let baked_rootfs_copy = tmpl_dir.join("baked-rootfs");
            if step_res.is_ok()
                && let Ok(handle) = self.exec_handle(&bake_id)
            {
                clone_tree_cow(&handle.rootfs_dir, &baked_rootfs_copy)?;
                final_rootfs = baked_rootfs_copy;
            }
            let _ = self.destroy(&bake_id);
            step_res.map_err(CrunRuntimeError::Config)?;
        }

        // Persist updated OCI metadata inside the rootfs so downstream `cas://`
        // launches preserve ENTRYPOINT/CMD/ENV/WORKDIR/USER.
        write_oci_metadata_to_rootfs(&final_rootfs, &oci_metadata)?;

        // Pack the finalized rootfs directory into a deterministic tar archive in CAS.
        let tar_path = tmpl_dir.join("rootfs.tar");
        {
            let tar_file = fs::File::create(&tar_path)?;
            let mut builder = tar::Builder::new(tar_file);
            let _ = append_crun_dir_to_tar(&mut builder, &final_rootfs, Path::new(""))?;
            builder.finish()?;
        }
        let blob_ref = self.config.storage.put_file(&tar_path)?;
        let rootfs_digest = blob_ref.digest.as_str().to_owned();
        let mut protected_digests = vec![blob_ref.digest.clone()];

        // Also pack a deterministic read-only `.erofs` image into the exact same CAS
        // and publish its 256 KiB seekable zstd `RootfsChunkIndex` sidecar (Issue #91).
        let erofs_path = tmpl_dir.join("rootfs.erofs");
        let (erofs_digest, erofs_chunk_index_digest) =
            match pack_erofs_rootfs(&final_rootfs, &erofs_path, &ErofsPackOptions::default()) {
                Ok(erofs_packed) => {
                    let erofs_blob = self.config.storage.put_file(&erofs_packed.path)?;
                    protected_digests.push(erofs_blob.digest.clone());
                    let chunk_digest = self
                        .config
                        .storage
                        .build_and_publish_rootfs_chunk_index(&erofs_blob.digest)
                        .ok()
                        .flatten()
                        .map(|idx| idx.chunk_index.chunked_blob.digest.as_str().to_owned());
                    logs.push(format!(
                        "packed deterministic EROFS rootfs into CAS ({}, {} bytes, {} blocks)",
                        erofs_blob.digest.as_str(),
                        erofs_packed.size_bytes,
                        erofs_packed.blocks
                    ));
                    (Some(erofs_blob.digest.as_str().to_owned()), chunk_digest)
                }
                Err(err) => {
                    logs.push(format!(
                        "warning: skipped EROFS template pack (falling back to tar): {err}"
                    ));
                    (None, None)
                }
            };
        self.config
            .storage
            .mark_template_protected(&protected_digests);

        let cache_key = if let Some(parent) = parent {
            template_builder::compute_incremental_template_cache_key(parent, &spec.steps)
        } else {
            let base_key = resolved_oci_digest.as_deref().unwrap_or(&spec.base_image);
            template_builder::compute_template_cache_key(base_key, &spec.steps)
        };
        logs.push(format!(
            "packed crun OCI template rootfs tar into CAS ({rootfs_digest}, {} bytes)",
            blob_ref.bytes
        ));
        template_builder::cleanup_staging_dir(&tmpl_dir);

        Ok(TemplateBuildOutcome {
            resolved_oci_digest,
            rootfs_digest: Some(rootfs_digest),
            erofs_digest,
            erofs_chunk_index_digest,
            artifacts_by_format: BTreeMap::new(),
            golden_snapshot: None,
            compat_class_id: None,
            golden_vcpu_count: None,
            golden_memory_mib: None,
            golden_tap_enabled: None,
            golden_gpu_compat: None,
            init_path: None,
            oci_metadata,
            cache_key: Some(cache_key),
            logs,
        })
    }

    /// Cleans up orphaned bundle directories left by a prior crashed node agent.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError::Io`] if scanning the bundle directory fails.
    pub fn cleanup_orphaned_sandboxes(&self) -> Result<usize, CrunRuntimeError> {
        self.cleanup_orphaned_sandboxes_skipping(&HashSet::new())
    }

    /// Cleans up orphaned bundle directories while sparing active tracked
    /// sandboxes and any IDs in `skip_sandboxes` (e.g. Track A reattached containers).
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError::Io`] if scanning the bundle directory fails.
    pub fn cleanup_orphaned_sandboxes_skipping(
        &self,
        skip_sandboxes: &HashSet<String>,
    ) -> Result<usize, CrunRuntimeError> {
        let bundles_dir = self.config.work_dir.join("bundles");
        if !bundles_dir.is_dir() {
            return Ok(0);
        }
        let active: HashSet<String> = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        let mut cleaned = 0_usize;
        for item in fs::read_dir(&bundles_dir)? {
            let item = item?;
            let name = item.file_name().to_string_lossy().into_owned();
            if active.contains(&name) || skip_sandboxes.contains(&name) {
                continue;
            }
            let _ = self.run_crun("delete", &["--force".to_owned(), name.clone()]);
            let bundle_path = item.path();
            if let Ok(raw) = fs::read(bundle_path.join("crun-network.json"))
                && let Ok(att) = serde_json::from_slice::<VethSlotAttachment>(&raw)
            {
                self.platform.release_network(&att);
            }
            self.platform.remove_detached(&name);
            crate::package_cache::cleanup_sandbox_package_cache_overlays(&bundle_path);
            unmount_overlay_if_mounted(&bundle_path.join("rootfs"));
            if fs::remove_dir_all(&bundle_path).is_ok() {
                cleaned = cleaned.saturating_add(1);
            }
        }
        Ok(cleaned)
    }

    /// Scans the Track A detached ledger and reattaches live `crun` containers
    /// whose IDs satisfy `predicate` with **0 ms container interruption**.
    ///
    /// Probes `crun state <id>` for `"running"` / `"paused"`, reserves any
    /// active `VethSlotPool` slot so future launches never collide, and cleans
    /// up stale ledger entries for exited containers.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError::Io`] if reading the reattach ledger fails.
    pub fn reattach_sandboxes_matching<F>(
        &mut self,
        predicate: F,
    ) -> Result<ReattachReport, CrunRuntimeError>
    where
        F: FnMut(&str) -> bool,
    {
        let mut report = ReattachReport::default();
        let scan = self.platform.reattach_ledger().scan(predicate, |rec| {
            rec.engine == "crun"
                && rec.proxy_port.is_none()
                && self.query_crun_state(&rec.sandbox_id).is_some()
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
            let Some((state, pid)) = self.query_crun_state(&rec.sandbox_id) else {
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

            let marker_fenced = rec
                .bundle_dir
                .join(crate::engine_kit::EGRESS_FENCED_MARKER_FILENAME)
                .exists();
            let lifecycle = mabox_core::fsm::node::RuntimeInstancePhase::from_reattach(
                state == SandboxState::Paused,
                marker_fenced,
            );
            let mut guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.insert(
                rec.sandbox_id.clone(),
                CrunSandboxEntry {
                    bundle_dir: rec.bundle_dir.clone(),
                    rootfs_dir: rec.rootfs_dir.clone(),
                    image_ref: String::new(),
                    overlay_mounted: rec.overlay_mounted,
                    erofs_lease_digest: None,
                    network,
                    share_host_network: rec.share_host_network,
                    proxy_handle: None,
                    pinned_cpus: None,
                    lifecycle,
                    memory_mib: rec.memory_mib,
                    allocated_gpus: rec.allocated_gpus.clone(),
                    gpu_vram_mib: None,
                    started_unix_ms: rec.started_unix_ms,
                    active_execs: Arc::new(Mutex::new(HashMap::new())),
                },
            );
            drop(guard);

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

    /// Prepares live `crun` containers for a rolling `mabox-node-agent` hot
    /// upgrade (`KillMode=process`): drains pending async CAS uploads, keeps
    /// proxy-less containers alive for Track A 0 ms reattach, marks containers
    /// with an in-process `mabox-proxy` fail-closed, and stops idle pre-warmed
    /// network slots without touching live container `veth`s.
    pub fn prepare_for_upgrade(&mut self) -> UpgradeDrainReport {
        let _ = self.platform.flush_async_uploads(Duration::from_secs(10));
        let mut report = UpgradeDrainReport::default();
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (id, entry) in guard.iter() {
            if entry.proxy_handle.is_none() {
                report.detached_for_reattach.push(id.clone());
            } else {
                self.platform.remove_detached(id);
                report.marked_fail_closed.push(id.clone());
            }
        }
        drop(guard);
        self.platform.shutdown();
        report
    }

    /// Captures a portable **Disk-Only Snapshot** of a running or paused `crun`
    /// container's mutable `overlayfs` `upperdir` (or rootfs fallback) into CAS
    /// via [`crate::engine_kit::AsyncCasWriteback`].
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] when `id` is not running or snapshotting fails.
    pub fn snapshot_disk(
        &mut self,
        id: &SandboxId,
        checkpoint_id: &str,
    ) -> Result<UpperdirSnapshotManifest, CrunRuntimeError> {
        self.snapshot_disk_with_metadata(id, checkpoint_id, &BTreeMap::new(), false)
    }

    /// Zero-pause, zero-egress-fence live disk-only snapshot capturing the
    /// container's `overlayfs` `upperdir` (or rootfs) with caller-supplied
    /// `metadata`.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] when `id` is not running or snapshotting fails.
    pub fn snapshot_disk_with_metadata(
        &mut self,
        id: &SandboxId,
        checkpoint_id: &str,
        metadata: &BTreeMap<String, String>,
        local_only: bool,
    ) -> Result<UpperdirSnapshotManifest, CrunRuntimeError> {
        let id_str = id.as_str();
        let (image_ref, bundle_dir, rootfs_dir, overlay_mounted) = {
            let guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let entry = guard
                .get(id_str)
                .ok_or_else(|| CrunRuntimeError::SandboxNotFound(id_str.to_owned()))?;
            if !matches!(
                entry.lifecycle,
                mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen
                    | mabox_core::fsm::node::RuntimeInstancePhase::RunningQuarantined
            ) {
                return Err(CrunRuntimeError::Config(format!(
                    "crun sandbox {id_str} must be Running for live_disk_snapshot (phase={:?})",
                    entry.lifecycle
                )));
            }
            (
                entry.image_ref.clone(),
                entry.bundle_dir.clone(),
                entry.rootfs_dir.clone(),
                entry.overlay_mounted,
            )
        };
        snapshot_overlay_upperdir_with_metadata(
            self.platform.async_cas(),
            &self.config.work_dir,
            id_str,
            checkpoint_id,
            "crun",
            &image_ref,
            &bundle_dir,
            &rootfs_dir,
            overlay_mounted,
            metadata,
            local_only,
        )
        .map_err(CrunRuntimeError::Config)
    }

    /// Restores a portable **Disk-Only Snapshot** (`upperdir` delta from CAS)
    /// into a fresh `crun` container `id` (hydrating across peer nodes via
    /// remote CAS automatically when needed).
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] if the snapshot cannot be restored or container launch fails.
    pub fn restore_disk_snapshot(
        &mut self,
        id: &SandboxId,
        source_sandbox_id: &str,
        checkpoint_id: &str,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<UpperdirSnapshotManifest, CrunRuntimeError> {
        let seed_dir = self
            .config
            .work_dir
            .join("disk-snapshots")
            .join(".restore-seed")
            .join(format!(
                "{}-{}",
                sanitize_id_fragment(id.as_str()),
                sanitize_id_fragment(checkpoint_id)
            ));
        let _ = fs::remove_dir_all(&seed_dir);
        let manifest = restore_overlay_upperdir(
            self.platform.async_cas(),
            &self.config.work_dir,
            source_sandbox_id,
            checkpoint_id,
            &seed_dir,
        )
        .map_err(CrunRuntimeError::Config)?;

        let mut effective_spec = spec.clone();
        if effective_spec.image_ref.trim().is_empty() && !manifest.image_ref.is_empty() {
            effective_spec.image_ref.clone_from(&manifest.image_ref);
        }
        let launch_res =
            self.launch_with_policy_and_upper_seed(id, &effective_spec, policy, Some(&seed_dir));
        let _ = fs::remove_dir_all(&seed_dir);
        launch_res?;
        Ok(manifest)
    }

    fn query_crun_state(&self, sandbox_id: &str) -> Option<(SandboxState, u32)> {
        let out = self.run_crun("state", &[sandbox_id.to_owned()]).ok()?;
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

    fn query_crun_container_pid(&self, sandbox_id: &str) -> Option<u32> {
        self.query_crun_state(sandbox_id)
            .map(|(_, pid)| pid)
            .filter(|&pid| pid > 0)
    }

    /// Returns the UNIX epoch timestamp (ms) when `id` started, if tracked.
    #[must_use]
    pub fn started_unix_ms(&self, id: &SandboxId) -> Option<u64> {
        self.sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id.as_str())
            .map(|entry| entry.started_unix_ms)
    }

    fn resolve_secret_value(
        &self,
        secret_ref: &str,
        env_name: &str,
        tenant: Option<&str>,
    ) -> Result<String, CrunRuntimeError> {
        crate::egress_proxy::resolve_proxy_secret(
            &self.secret_resolver,
            &self.config.secret_overrides,
            secret_ref,
            env_name,
            tenant,
        )
        .map_err(CrunRuntimeError::Config)
    }

    fn policy_uses_builtin_proxy(policy: &SandboxPolicy) -> bool {
        crate::egress_proxy::policy_uses_builtin_proxy(policy)
    }

    /// Returns deduplicated, sorted lowercase egress hostnames observed by the
    /// sandbox's host-side `mabox-proxy` instance, when active.
    #[must_use]
    pub fn observed_egress_hosts(&self, id: &SandboxId) -> Vec<String> {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .get(id.as_str())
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
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .get(id.as_str())
            .and_then(|record| record.proxy_handle.as_ref())
            .map(ProxyServerHandle::observed_egress_hosts_handle)
    }

    /// Hot-reloads the running `crun` sandbox's host-side `mabox-proxy` policy.
    ///
    /// # Errors
    ///
    /// Returns [`CrunRuntimeError`] when the sandbox or its active proxy cannot
    /// be found or policy resolution fails.
    pub fn update_egress_proxy_policy(
        &mut self,
        id: &SandboxId,
        network: &NetworkPolicy,
        drain_active: bool,
    ) -> Result<(Option<String>, Option<String>), CrunRuntimeError> {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(record) = guard.get(id.as_str()) else {
            return Err(CrunRuntimeError::Config(format!(
                "sandbox {} not found on crun runtime",
                id.as_str()
            )));
        };
        let Some(handle) = record.proxy_handle.as_ref() else {
            return Err(CrunRuntimeError::Config(format!(
                "sandbox {} has no active host-side egress proxy for live hot-reload",
                id.as_str()
            )));
        };
        let tenant = self.config.trusted_tenant_scope.as_deref();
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
        .map_err(CrunRuntimeError::Config)
    }

    pub(crate) fn effective_network_mode(&self, policy: &SandboxPolicy) -> CrunNetworkMode {
        if self.config.network_mode == CrunNetworkMode::Airgapped
            && (matches!(policy.network.mode, mabox_control::NetworkMode::Tap)
                || Self::policy_uses_builtin_proxy(policy)
                || !policy.network.rules.is_empty())
        {
            CrunNetworkMode::VethNftables
        } else {
            self.config.network_mode
        }
    }

    fn start_egress_proxy_if_needed(
        &self,
        id: &SandboxId,
        policy: &SandboxPolicy,
        rootfs_dir: &Path,
        bind_ip: IpAddr,
        advertise_ip: IpAddr,
        transparent_sandbox_ip: Option<(bool, IpAddr)>,
    ) -> Result<StartedCrunProxy, CrunRuntimeError> {
        let mut normalized = policy.clone();
        normalized.ensure_secret_placeholders();
        if !Self::policy_uses_builtin_proxy(&normalized) {
            return Ok(StartedCrunProxy::default());
        }

        let tenant = normalized
            .labels
            .get("mabox.tenant")
            .or(self.config.trusted_tenant_scope.as_ref())
            .map(String::as_str);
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
        .map_err(CrunRuntimeError::Config)?;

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
        // whenever `VethNftables` isolation is active; fall back to explicit
        // `HTTP_PROXY` only in `Host` networking mode (Issue #286, AGENTS.md §1).
        let (handle, port, transparent_ports) =
            if let Some((live_linux, sandbox_ip)) = transparent_sandbox_ip {
                let (h, tp) = crate::egress_proxy::register_transparent_sandbox(
                    live_linux,
                    sandbox_ip,
                    proxy_policy,
                    Some(audit),
                )
                .map_err(CrunRuntimeError::Config)?;
                (h, None, Some(tp))
            } else {
                let bind_addr = SocketAddr::new(bind_ip, 0);
                let h = EgressProxyServer::spawn_tcp(bind_addr, proxy_policy, Some(audit))?;
                let p = h.local_addr().map(|a| a.port());
                (h, p, None)
            };

        let needs_mitm_ca = crate::egress_proxy::policy_requires_mitm_ca(&normalized);
        if needs_mitm_ca {
            let ca_dst = rootfs_dir.join(CRUN_PROXY_CA_REL);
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
            proxy_env.insert("SSL_CERT_FILE".to_owned(), CRUN_PROXY_CA_PATH.to_owned());
            proxy_env.insert(
                "NODE_EXTRA_CA_CERTS".to_owned(),
                CRUN_PROXY_CA_PATH.to_owned(),
            );
            proxy_env.insert("CURL_CA_BUNDLE".to_owned(), CRUN_PROXY_CA_PATH.to_owned());
            proxy_env.insert(
                "REQUESTS_CA_BUNDLE".to_owned(),
                CRUN_PROXY_CA_PATH.to_owned(),
            );
        }

        Ok(StartedCrunProxy {
            handle: Some(handle),
            env: proxy_env,
            port,
            transparent_ports,
        })
    }

    fn resolve_cas_erofs_for_crun(
        &self,
        sparse_cache: &Path,
        digest: &Digest,
    ) -> Option<ErofsBackingSource> {
        if self.erofs_fscache_caps.supported() {
            return resolve_cas_erofs_backing(&self.config.storage, sparse_cache, digest)
                .ok()
                .flatten();
        }
        // Loopback-only hosts (e.g., Linux 5.15 LTS or stock Ubuntu 24.04 without
        // CONFIG_EROFS_FS_ONDEMAND) require a complete non-sparse `.erofs` file so
        // `mount -t erofs -o ro,loop` never reads unhydrated holes (#292/#293).
        let backing =
            resolve_complete_cas_erofs_backing(&self.config.storage, sparse_cache, digest)
                .ok()
                .flatten()?;
        match backing {
            ErofsBackingSource::LocalFile { .. } => Some(backing),
            ErofsBackingSource::LazyChunked { .. } => {
                let complete_path = backing.prepare_complete_host_backing().ok()?;
                let size_bytes = fs::metadata(&complete_path).ok()?.len();
                Some(ErofsBackingSource::LocalFile {
                    path: complete_path,
                    digest: Some(digest.as_str().to_owned()),
                    size_bytes,
                })
            }
        }
    }

    /// Resolves an optional read-only `.erofs` backing for `spec`/`policy` from:
    /// 1. Explicit `policy.template_erofs_digest` (local CAS or lazy 256 KiB `RootfsChunkIndex`),
    /// 2. Direct local `.erofs` file path (`spec.image_ref`),
    /// 3. Direct `cas://<sha256>` reference when the blob carries EROFS v1 magic,
    /// 4. Cached OCI image `.erofs` artifact when local kernel EROFS is supported.
    fn resolve_erofs_backing_for_launch(
        &self,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Option<(String, ErofsBackingSource)> {
        let sparse_cache = self.config.work_dir.join("erofs-sparse");

        // 1. Template-published EROFS digest (complete local/recovered blob on loopback hosts,
        //    or lazy RootfsChunkIndex on >= 5.19 fscache on-demand hosts).
        if let Some(raw_digest) = policy.template_erofs_digest.as_deref() {
            let trimmed = raw_digest.strip_prefix("cas://").unwrap_or(raw_digest);
            if let Ok(digest) = Digest::parse(trimmed)
                && let Some(backing) = self.resolve_cas_erofs_for_crun(&sparse_cache, &digest)
            {
                return Some((digest.as_str().to_owned(), backing));
            }
        }

        let trimmed = spec.image_ref.trim();
        // 2. Direct local `.erofs` file path.
        let local_path = Path::new(trimmed);
        if local_path.is_file()
            && is_erofs_image_file(local_path).unwrap_or(false)
            && let Ok(meta) = fs::metadata(local_path)
        {
            let key = mabox_oci::compute_step_cache_key("crun-erofs-file", trimmed.as_bytes());
            return Some((
                key.clone(),
                ErofsBackingSource::LocalFile {
                    path: local_path.to_path_buf(),
                    digest: Some(key),
                    size_bytes: meta.len(),
                },
            ));
        }

        // 3. Direct `cas://<sha256>` EROFS blob, or on-demand zero-mount `L3 ext4 -> .erofs`.
        if let Some(Ok(digest)) = parse_cas_ref(trimmed) {
            if let Some(backing) = self.resolve_cas_erofs_for_crun(&sparse_cache, &digest) {
                return Some((digest.as_str().to_owned(), backing));
            }
            if let Ok(Some(converted)) = crate::lazy_erofs::global_lazy_erofs_coordinator()
                .ensure_erofs_for_cas_ext4(
                    &self.config.storage,
                    &self.config.work_dir,
                    &digest,
                    None,
                )
                && let Some(backing) =
                    self.resolve_cas_erofs_for_crun(&sparse_cache, &converted.erofs_digest)
            {
                return Some((converted.erofs_digest.as_str().to_owned(), backing));
            }
        }

        // 4. Cached OCI image `.erofs` artifact when kernel EROFS loopback/fscache is available.
        let is_local_layout = trimmed.starts_with("oci-layout://");
        let should_pull_oci = is_local_layout
            || (self.config.pull_remote_oci_images
                && template_builder::is_oci_base_image(trimmed)
                && OciSource::parse(trimmed).is_ok());
        if self.erofs_fscache_caps.supports_local_erofs() && should_pull_oci {
            let cache_key = mabox_oci::compute_step_cache_key("crun-oci-v1", trimmed.as_bytes());
            let cache_entry = self
                .config
                .work_dir
                .join("oci-cache")
                .join(format!("oci-{}", &cache_key[..24.min(cache_key.len())]));
            if let Some(cached) = load_cached_oci_erofs_backing(&cache_entry, &cache_key) {
                return Some(cached);
            }
        }

        None
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_and_materialize_oci_source(
        &self,
        image_ref: &str,
        policy: &SandboxPolicy,
    ) -> Result<ResolvedCrunImage, CrunRuntimeError> {
        let trimmed = image_ref.trim();

        // 1. Existing local rootfs directory path.
        let local_candidate = Path::new(trimmed);
        if local_candidate.is_absolute() && local_candidate.is_dir() {
            let oci_metadata = load_oci_metadata_from_rootfs(local_candidate).unwrap_or_default();
            return Ok(ResolvedCrunImage {
                rootfs_dir: local_candidate.to_path_buf(),
                oci_metadata,
            });
        }

        // 2. CAS tar rootfs archive (`cas://<sha256>`), cached under `oci-cache/cas-<hex>/`.
        if let Some(cas_res) = parse_cas_ref(trimmed) {
            let digest = cas_res?;
            let hex = digest.as_str();
            let cache_entry = self
                .config
                .work_dir
                .join("oci-cache")
                .join(format!("cas-{hex}"));
            let cached_rootfs = cache_entry.join("rootfs");
            let marker = cache_entry.join(".complete");
            if !marker.is_file() {
                let (_blob_ref, blob_path) = self.config.storage.ensure_blob_local(&digest)?;
                let staging = cache_entry.join("rootfs.staging");
                let _ = fs::remove_dir_all(&staging);
                fs::create_dir_all(&staging)?;
                unpack_tar_safely(&blob_path, &staging)?;
                let _ = fs::remove_dir_all(&cached_rootfs);
                fs::rename(&staging, &cached_rootfs)?;
                fs::write(&marker, b"ok\n")?;
            }
            let oci_metadata = load_oci_metadata_from_rootfs(&cached_rootfs).unwrap_or_default();
            return Ok(ResolvedCrunImage {
                rootfs_dir: cached_rootfs,
                oci_metadata,
            });
        }

        // 3. Local OCI Image Layout (`oci-layout:///...`) — always supported offline.
        //    Remote OCI registry refs (`python:3.12-slim`, `ghcr.io/...`) — pulled when enabled.
        let is_local_layout = trimmed.starts_with("oci-layout://");
        let should_pull_oci = is_local_layout
            || (self.config.pull_remote_oci_images
                && template_builder::is_oci_base_image(trimmed)
                && OciSource::parse(trimmed).is_ok());

        if should_pull_oci {
            let cache_key = mabox_oci::compute_step_cache_key("crun-oci-v1", trimmed.as_bytes());
            let cache_entry = self
                .config
                .work_dir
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
                return Ok(ResolvedCrunImage {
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
                    .map_err(|err| CrunRuntimeError::Config(err.to_string()))?,
                None => RegistryAuth::Anonymous,
            };
            let staging = cache_entry.join("staging");
            let _ = fs::remove_dir_all(&staging);
            fs::create_dir_all(&staging)?;
            let req = OciBuildRequest {
                image_ref: trimmed.to_owned(),
                platform: OciPlatform::host_linux(),
                auth,
                cache_dir: Some(self.config.work_dir.join("oci-blobs")),
                output_dir: staging.clone(),
                guest_agent_bin: None,
                pack_ext4: false,
                ext4_options: Ext4PackOptions::default(),
                pack_erofs: self.erofs_fscache_caps.supports_local_erofs(),
                erofs_options: ErofsPackOptions::default(),
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| {
                    CrunRuntimeError::Config(format!("tokio runtime for OCI pull: {err}"))
                })?;
            let built = rt.block_on(build_rootfs_from_oci(&req)).map_err(|err| {
                CrunRuntimeError::Config(format!("OCI image pull/unpack {trimmed:?} failed: {err}"))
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
            return Ok(ResolvedCrunImage {
                rootfs_dir: cached_rootfs,
                oci_metadata,
            });
        }

        // 4. Fallback to configured default rootfs directory.
        let oci_metadata = if self.config.default_rootfs_dir.is_dir() {
            load_oci_metadata_from_rootfs(&self.config.default_rootfs_dir).unwrap_or_default()
        } else {
            TemplateOciMetadata::default()
        };
        Ok(ResolvedCrunImage {
            rootfs_dir: self.config.default_rootfs_dir.clone(),
            oci_metadata,
        })
    }

    #[allow(clippy::too_many_lines)]
    #[cfg(test)]
    fn prepare_policy_mounts(
        &self,
        bundle_dir: &Path,
        policy: &SandboxPolicy,
    ) -> Result<Vec<Value>, CrunRuntimeError> {
        let fallback_id = bundle_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("crun-sandbox");
        self.prepare_policy_mounts_for_sandbox(fallback_id, bundle_dir, policy)
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_policy_mounts_for_sandbox(
        &self,
        sandbox_id: &str,
        bundle_dir: &Path,
        policy: &SandboxPolicy,
    ) -> Result<Vec<Value>, CrunRuntimeError> {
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
                        return Err(CrunRuntimeError::Config(format!(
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
                        return Err(CrunRuntimeError::Config(format!(
                            "host_path mount {} is forbidden in cloud crun mode; use Shadow, Memory, or ObjectStore",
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
                    return Err(CrunRuntimeError::UnsupportedOperation(format!(
                        "persistent block mount {} requires a Firecracker microVM runtime",
                        mount.name
                    )));
                }
                MountKind::Volume => {
                    let Some(cfg) = mount.volume.as_ref() else {
                        return Err(CrunRuntimeError::Config(format!(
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
                            .map_err(CrunRuntimeError::Config)?;
                        extra_mounts.push(json!({
                            "destination": mount.mount_path,
                            "type": "bind",
                            "source": acquired.host_path.display().to_string(),
                            "options": ["rbind", rw_opt, "nosuid", "nodev"]
                        }));
                    } else {
                        return Err(CrunRuntimeError::UnsupportedOperation(format!(
                            "persistent block/volume mount {} requires a Firecracker microVM runtime",
                            mount.name
                        )));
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
                &self.config.storage,
                bundle_dir,
                &policy.resolved_package_caches,
                tenant,
                self.config.use_overlayfs,
            )
            .map_err(CrunRuntimeError::Config)?;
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

    fn run_crun_detached(
        &self,
        subcommand: &str,
        args: &[String],
        log_path: &Path,
    ) -> Result<(), CrunRuntimeError> {
        let log_out = fs::File::create(log_path)?;
        let log_err = log_out.try_clone()?;
        let status = Command::new(&self.config.crun_bin)
            .arg("--root")
            .arg(&self.state_root)
            .arg(subcommand)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err))
            .status()?;
        if !status.success() {
            let stderr = fs::read_to_string(log_path).unwrap_or_default();
            return Err(CrunRuntimeError::CommandFailed {
                subcommand: subcommand.to_owned(),
                exit_code: status.code(),
                stderr: stderr.trim().to_owned(),
            });
        }
        Ok(())
    }

    fn run_crun(&self, subcommand: &str, args: &[String]) -> Result<Output, CrunRuntimeError> {
        let out = Command::new(&self.config.crun_bin)
            .arg("--root")
            .arg(&self.state_root)
            .arg(subcommand)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
        if !out.status.success() {
            return Err(CrunRuntimeError::CommandFailed {
                subcommand: subcommand.to_owned(),
                exit_code: out.status.code(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        Ok(out)
    }
    #[allow(clippy::too_many_lines)]
    fn launch_with_policy_and_upper_seed(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
        preseeded_upper_dir: Option<&Path>,
    ) -> Result<(), CrunRuntimeError> {
        let tenant = policy.labels.get("mabox.tenant").map(String::as_str);
        self.authorize_tenant(tenant)?;

        if let Err(err) = policy.isolation.validate() {
            return Err(CrunRuntimeError::UnsupportedOperation(err));
        }

        if policy
            .isolation
            .required_capabilities
            .contains(&RuntimeCapability::GuestFuse)
            && !self.config.permits_userns_guest_fuse()
        {
            return Err(CrunRuntimeError::UnsupportedOperation(
                "multi-tenant L1 crun denies GuestFuse by default (fail-closed); auto-upgrade to L2 gVisor or L3 MicroVM, or enable MABOX_CRUN_ALLOW_USERNS_FUSE=true on a single-tenant node"
                    .to_owned(),
            ));
        }

        if policy.gpu_count != 0 && !self.config.permits_gpu_passthrough() {
            return Err(CrunRuntimeError::UnsupportedOperation(
                "L1 crun NVIDIA GPU passthrough requires trusted-tenant posture and capacity_gpus > 0 (fail-closed)"
                    .to_owned(),
            ));
        }

        let rdma_requested = policy
            .isolation
            .required_capabilities
            .contains(&RuntimeCapability::RdmaPassthrough);
        if rdma_requested && !self.config.permits_rdma_passthrough() {
            return Err(CrunRuntimeError::UnsupportedOperation(
                "L1 crun RDMA passthrough requires trusted-tenant posture and host /dev/infiniband devices (fail-closed)"
                    .to_owned(),
            ));
        }

        let id_str = id.as_str().to_owned();
        {
            let guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.contains_key(&id_str) {
                return Err(CrunRuntimeError::SandboxAlreadyExists(id_str));
            }
        }

        let bundle_dir = self.config.work_dir.join("bundles").join(&id_str);
        let rootfs_dir = bundle_dir.join("rootfs");
        if bundle_dir.exists() {
            unmount_overlay_if_mounted(&rootfs_dir);
            let _ = fs::remove_dir_all(&bundle_dir);
        }
        fs::create_dir_all(&rootfs_dir)?;

        let resolved_erofs = self.resolve_erofs_backing_for_launch(spec, policy);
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
        let erofs_kernel_ready = resolved_erofs
            .as_ref()
            .is_some_and(|(_, backing)| self.erofs_fscache_caps.supports_backing(backing));
        let rootfs_strategy = mabox_core::fsm::node::evaluate_crun_rootfs_strategy(
            erofs_kernel_ready,
            erofs_avail,
            overlay_pref,
        );

        let mut erofs_lease_digest: Option<String> = None;
        let mut shared_erofs_lower: Option<PathBuf> = None;
        if rootfs_strategy == mabox_core::fsm::node::CrunRootfsStrategy::KernelErofsFscacheOverlay
            && let Some((erofs_digest, backing)) = resolved_erofs
            && let Ok(lease) =
                attach_erofs_fscache_lowerdir(&self.erofs_mounts, &erofs_digest, &backing)
        {
            erofs_lease_digest = Some(lease.digest);
            shared_erofs_lower = Some(lease.lower_dir);
        }

        // Fallback to lazy `mabox-vfs` OCI `lowerdir` (PR #66 integration) when
        // kernel EROFS+fscache is unavailable or could not attach.
        let mut lazy_oci_lower: Option<PathBuf> = None;
        if shared_erofs_lower.is_none()
            && self.config.prefer_lazy_oci_vfs
            && self.config.use_overlayfs
            && let Some(vfs_mgr) = &self.config.vfs_manager
            && !spec.image_ref.trim().is_empty()
            && !Path::new(spec.image_ref.trim()).is_dir()
            && !spec.image_ref.trim().starts_with("cas://")
            && !spec.image_ref.trim().starts_with("oci-layout://")
        {
            let tenant_id = tenant.unwrap_or("default");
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
                &id_str,
                tenant_id,
                spec.image_ref.trim(),
                reg_auth,
                None,
                &secrets_map,
            ) {
                lazy_oci_lower = Some(bind.host_dir);
            }
        }

        let resolved_img = if let Some(lower_dir) = shared_erofs_lower {
            let oci_metadata = load_oci_metadata_from_rootfs(&lower_dir).unwrap_or_default();
            ResolvedCrunImage {
                rootfs_dir: lower_dir,
                oci_metadata,
            }
        } else if let Some(lower_dir) = lazy_oci_lower {
            ResolvedCrunImage {
                rootfs_dir: lower_dir,
                oci_metadata: TemplateOciMetadata::default(),
            }
        } else {
            self.resolve_and_materialize_oci_source(&spec.image_ref, policy)?
        };
        let overlay_mounted = if resolved_img.rootfs_dir.is_dir() {
            match materialize_overlay_or_cow(
                &resolved_img.rootfs_dir,
                &bundle_dir,
                &rootfs_dir,
                self.config.use_overlayfs,
                preseeded_upper_dir,
            ) {
                Ok(mounted) => mounted,
                Err(err) => {
                    if let Some(d) = erofs_lease_digest.take() {
                        self.erofs_mounts.release(&d);
                    }
                    let _ = fs::remove_dir_all(&bundle_dir);
                    return Err(CrunRuntimeError::Io(err));
                }
            }
        } else {
            false
        };

        // Keep `/workspace` inside `rootfs_dir` and bind-mount it RW over the rootfs
        // so host-side confined FS RPCs and in-container `/workspace` share the exact directory.
        let workspace_dir = rootfs_dir.join("workspace");
        fs::create_dir_all(&workspace_dir)?;

        let mut extra_vfs_binds = Vec::new();
        if let Some(vfs_mgr) = &self.config.vfs_manager {
            let tenant_id = tenant.unwrap_or("default");
            let empty_secrets = HashMap::new();
            for mount in &policy.mounts {
                if matches!(
                    mount.kind,
                    MountKind::ObjectStore | MountKind::OciImage | MountKind::VirtualFs
                ) {
                    match vfs_mgr.attach_mount_spec(
                        &id_str,
                        tenant_id,
                        1,
                        mount,
                        &empty_secrets,
                        cfg!(target_os = "linux"),
                    ) {
                        Ok(Some(bind)) => extra_vfs_binds.push(bind),
                        Ok(None) => {}
                        Err(err) => {
                            vfs_mgr.teardown_sandbox(&id_str, None);
                            if overlay_mounted {
                                unmount_overlay_if_mounted(&rootfs_dir);
                            }
                            if let Some(d) = erofs_lease_digest.take() {
                                self.erofs_mounts.release(&d);
                            }
                            let _ = fs::remove_dir_all(&bundle_dir);
                            return Err(CrunRuntimeError::Config(format!(
                                "failed to attach VFS mount {:?}: {err}",
                                mount.name
                            )));
                        }
                    }
                }
            }
        }

        // Prepare OCI mounts for shadow directories, tmpfs, and co-located SharedPosix mounts.
        let extra_mounts =
            match self.prepare_policy_mounts_for_sandbox(&id_str, &bundle_dir, policy) {
                Ok(m) => m,
                Err(err) => {
                    self.shared_posix_volumes.release_sandbox(&id_str);
                    if let Some(vfs_mgr) = &self.config.vfs_manager {
                        vfs_mgr.teardown_sandbox(&id_str, None);
                    }
                    if overlay_mounted {
                        unmount_overlay_if_mounted(&rootfs_dir);
                    }
                    if let Some(d) = erofs_lease_digest.take() {
                        self.erofs_mounts.release(&d);
                    }
                    let _ = fs::remove_dir_all(&bundle_dir);
                    return Err(err);
                }
            };

        // Determine container networking & zero-trust egress proxy wiring via shared VethSlotPool.
        let effective_net_mode = self.effective_network_mode(policy);

        let mut net_attachment: Option<VethSlotAttachment> = None;
        let mut proxy_handle: Option<ProxyServerHandle> = None;
        let mut proxy_env = BTreeMap::new();
        let share_host_network = effective_net_mode == CrunNetworkMode::Host;

        if effective_net_mode == CrunNetworkMode::VethNftables {
            let live_linux_tproxy = self.config.network_backend == CrunNetworkBackend::LinuxSystem;
            let needs_l7_proxy = Self::policy_uses_builtin_proxy(policy);

            let (mut p_handle, mut p_env, proxy_port, transparent_ports) =
                if needs_l7_proxy && live_linux_tproxy {
                    let tp = match crate::egress_proxy::ensure_live_tproxy_ports() {
                        Ok(tp) => tp,
                        Err(err) => {
                            if let Some(vfs_mgr) = &self.config.vfs_manager {
                                vfs_mgr.teardown_sandbox(&id_str, None);
                            }
                            cleanup_pkg_caches(&bundle_dir);
                            if overlay_mounted {
                                unmount_overlay_if_mounted(&rootfs_dir);
                            }
                            if let Some(d) = erofs_lease_digest.take() {
                                self.erofs_mounts.release(&d);
                            }
                            let _ = fs::remove_dir_all(&bundle_dir);
                            return Err(CrunRuntimeError::Config(err));
                        }
                    };
                    (None, BTreeMap::new(), None, Some(tp))
                } else {
                    let proxy_res = self.start_egress_proxy_if_needed(
                        id,
                        policy,
                        &rootfs_dir,
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        Some((false, IpAddr::V4(Ipv4Addr::LOCALHOST))),
                    );
                    let StartedCrunProxy {
                        handle,
                        env,
                        port,
                        transparent_ports,
                    } = match proxy_res {
                        Ok(v) => v,
                        Err(err) => {
                            if let Some(vfs_mgr) = &self.config.vfs_manager {
                                vfs_mgr.teardown_sandbox(&id_str, None);
                            }
                            cleanup_pkg_caches(&bundle_dir);
                            if overlay_mounted {
                                unmount_overlay_if_mounted(&rootfs_dir);
                            }
                            if let Some(d) = erofs_lease_digest.take() {
                                self.erofs_mounts.release(&d);
                            }
                            let _ = fs::remove_dir_all(&bundle_dir);
                            return Err(err);
                        }
                    };
                    (handle, env, port, transparent_ports)
                };

            let resolved_dns_servers = resolve_host_container_dns_servers();
            let private_dns_ipv4s = extract_private_ipv4_dns_servers(&resolved_dns_servers);
            match self.platform.acquire_network_with_transparent_and_dns(
                &policy.network,
                proxy_port,
                transparent_ports,
                &private_dns_ipv4s,
                &bundle_dir,
            ) {
                Ok(att) => {
                    if needs_l7_proxy && live_linux_tproxy {
                        match self.start_egress_proxy_if_needed(
                            id,
                            policy,
                            &rootfs_dir,
                            IpAddr::V4(Ipv4Addr::LOCALHOST),
                            IpAddr::V4(Ipv4Addr::LOCALHOST),
                            Some((true, IpAddr::V4(att.container_ip))),
                        ) {
                            Ok(started) => {
                                p_handle = started.handle;
                                p_env = started.env;
                            }
                            Err(err) => {
                                self.platform.release_network(&att);
                                if let Some(vfs_mgr) = &self.config.vfs_manager {
                                    vfs_mgr.teardown_sandbox(&id_str, None);
                                }
                                crate::package_cache::cleanup_sandbox_package_cache_overlays(
                                    &bundle_dir,
                                );
                                if overlay_mounted {
                                    unmount_overlay_if_mounted(&rootfs_dir);
                                }
                                if let Some(d) = erofs_lease_digest.take() {
                                    self.erofs_mounts.release(&d);
                                }
                                let _ = fs::remove_dir_all(&bundle_dir);
                                return Err(err);
                            }
                        }
                    }
                    proxy_handle = p_handle;
                    if let Some(port) = proxy_port {
                        let proxy_url = format!("http://{}:{port}", att.host_ip);
                        p_env.insert("HTTP_PROXY".to_owned(), proxy_url.clone());
                        p_env.insert("HTTPS_PROXY".to_owned(), proxy_url.clone());
                        p_env.insert("http_proxy".to_owned(), proxy_url.clone());
                        p_env.insert("https_proxy".to_owned(), proxy_url);
                    }
                    proxy_env = p_env;
                    if let Ok(meta_bytes) = serde_json::to_vec_pretty(&att) {
                        let _ = fs::write(bundle_dir.join("crun-network.json"), meta_bytes);
                    }
                    write_container_resolv_conf_with_servers(&rootfs_dir, &resolved_dns_servers)?;
                    net_attachment = Some(att);
                }
                Err(err) => {
                    if let Some(mut h) = p_handle {
                        h.shutdown();
                    }
                    if let Some(vfs_mgr) = &self.config.vfs_manager {
                        vfs_mgr.teardown_sandbox(&id_str, None);
                    }
                    crate::package_cache::cleanup_sandbox_package_cache_overlays(&bundle_dir);
                    if overlay_mounted {
                        unmount_overlay_if_mounted(&rootfs_dir);
                    }
                    if let Some(d) = erofs_lease_digest.take() {
                        self.erofs_mounts.release(&d);
                    }
                    let _ = fs::remove_dir_all(&bundle_dir);
                    return Err(CrunRuntimeError::Config(err));
                }
            }
        } else if share_host_network {
            let StartedCrunProxy {
                handle: p_handle,
                env: p_env,
                ..
            } = self.start_egress_proxy_if_needed(
                id,
                policy,
                &rootfs_dir,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                None,
            )?;
            proxy_handle = p_handle;
            proxy_env = p_env;
        }

        // Ensure configured working directory exists inside the rootfs so `crun run`
        // never fails on missing OCI `WORKDIR`.
        let effective_cwd = policy
            .template_workdir
            .as_deref()
            .or(resolved_img.oci_metadata.working_dir.as_deref())
            .filter(|dir| dir.starts_with('/'));
        if let Some(cwd_path) = effective_cwd {
            let rel = cwd_path.trim_start_matches('/');
            if !rel.is_empty() && !rel.contains("..") {
                let _ = fs::create_dir_all(rootfs_dir.join(rel));
            }
        }

        // Resolve SMT/NUMA CPU pinning + cgroup v2 soft memory.high & zram swap cap via EnginePlatform.
        let cpu_millicores = effective_cpu_millicores(spec.vcpu_count, policy.cpu_millicores);
        let mem_bytes = u64::from(spec.memory_mib).saturating_mul(1024 * 1024);
        let pinned_cpus = self.platform.pin_cpus(cpu_millicores);
        let memory_high_bytes = self.platform.cgroup_memory_high_bytes(mem_bytes);
        let memory_swap_max_bytes = self.platform.cgroup_memory_swap_max_bytes(mem_bytes);

        let allocated_gpus = self.allocate_crun_gpus(policy)?;
        let gpu_minors: Vec<u32> = allocated_gpus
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
        let gpu_numa = if gpu_minors.is_empty() {
            None
        } else {
            crate::cpu_pinning::probe_gpu_numa_affinity_for_minors_from_roots(
                Path::new("/proc"),
                Path::new("/sys"),
                &gpu_minors,
            )
        };
        let nvidia_uvm_major = if allocated_gpus.is_empty() {
            0
        } else {
            crate::gvisor::probe_char_device_major(Path::new("/dev/nvidia-uvm")).unwrap_or(236)
        };
        let rdma_devices = if rdma_requested {
            self.config.rdma_devices.clone()
        } else {
            Vec::new()
        };
        let overrides = CrunSpecOverrides {
            oci_metadata: resolved_img.oci_metadata,
            rootfs_dir: Some(rootfs_dir.clone()),
            extra_mounts,
            extra_env: proxy_env,
            netns_path: net_attachment.as_ref().map(|a| a.netns_path.clone()),
            share_host_network,
            extra_vfs_binds,
            cpuset_cpus: pinned_cpus
                .as_ref()
                .map(|p| p.cpuset_cpus().to_owned())
                .or_else(|| gpu_numa.as_ref().map(|n| n.cpuset_cpus.clone())),
            cpuset_mems: pinned_cpus
                .as_ref()
                .and_then(|p| p.cpuset_mems().map(str::to_owned))
                .or_else(|| gpu_numa.as_ref().map(|n| n.cpuset_mems.clone())),
            memory_high_bytes,
            memory_swap_max_bytes,
            allocated_gpus: allocated_gpus.clone(),
            nvidia_uvm_major,
            rdma_devices,
        };

        let oci_spec = build_crun_oci_spec_json_with_options(
            &id_str,
            spec,
            policy,
            &self.config,
            Some(&workspace_dir),
            &overrides,
        );
        let config_path = bundle_dir.join("config.json");
        let launch_res: Result<(), CrunRuntimeError> = (|| {
            let encoded = serde_json::to_vec_pretty(&oci_spec)
                .map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
            fs::write(&config_path, encoded)?;
            self.run_crun_detached(
                "run",
                &[
                    "-d".to_owned(),
                    "--bundle".to_owned(),
                    bundle_dir.display().to_string(),
                    id_str.clone(),
                ],
                &bundle_dir.join("runtime.log"),
            )
            .map_err(|err| {
                if self.config.enable_user_namespace
                    && err.to_string().contains("Permission denied")
                    && let Some(issue) = find_non_traversable_userns_ancestor(&bundle_dir)
                {
                    return CrunRuntimeError::Config(format!(
                        "{err}; {}",
                        format_userns_traverse_error(&self.config.work_dir, &issue)
                    ));
                }
                err
            })
        })();
        if let Err(err) = launch_res {
            self.release_crun_gpus(&allocated_gpus, policy.gpu_vram_mib);
            if let Some(mut h) = proxy_handle {
                h.shutdown();
            }
            if let Some(att) = &net_attachment {
                self.platform.release_network(att);
            }
            if let Some(vfs_mgr) = &self.config.vfs_manager {
                vfs_mgr.teardown_sandbox(&id_str, None);
            }
            crate::package_cache::cleanup_sandbox_package_cache_overlays(&bundle_dir);
            if overlay_mounted {
                unmount_overlay_if_mounted(&rootfs_dir);
            }
            if let Some(d) = erofs_lease_digest.take() {
                self.erofs_mounts.release(&d);
            }
            let _ = fs::remove_dir_all(&bundle_dir);
            return Err(err);
        }

        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0);

        let detached_rec = DetachedSandboxRecord {
            sandbox_id: id_str.clone(),
            engine: "crun".to_owned(),
            tenant: tenant.map(str::to_owned),
            bundle_dir: bundle_dir.clone(),
            rootfs_dir: rootfs_dir.clone(),
            overlay_mounted,
            net_slot: net_attachment.as_ref().map(|a| a.slot),
            host_ip: net_attachment.as_ref().map(|a| a.host_ip),
            container_ip: net_attachment.as_ref().map(|a| a.container_ip),
            netns_name: net_attachment.as_ref().map(|a| a.netns_name.clone()),
            host_veth: net_attachment.as_ref().map(|a| a.host_veth.clone()),
            container_veth: net_attachment.as_ref().map(|a| a.container_veth.clone()),
            nft_table: net_attachment.as_ref().map(|a| a.nft_table.clone()),
            proxy_port: net_attachment.as_ref().and_then(|a| {
                a.proxy_port
                    .or_else(|| a.transparent_egress.map(|tp| tp.tproxy_port))
            }),
            share_host_network,
            pinned_cpus: pinned_cpus
                .as_ref()
                .map_or_default(|p| p.logical_cpus().to_vec()),
            cpu_millicores,
            memory_mib: u64::from(spec.memory_mib),
            allocated_gpus: allocated_gpus.clone(),
            service_port: policy
                .labels
                .get("mabox.service_port")
                .and_then(|p| p.parse::<u16>().ok()),
            nvproxy_enabled: false,
            started_unix_ms,
        };
        let _ = self.platform.record_detached(&detached_rec);

        self.sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id_str,
                CrunSandboxEntry {
                    bundle_dir,
                    rootfs_dir,
                    image_ref: spec.image_ref.clone(),
                    overlay_mounted,
                    erofs_lease_digest,
                    network: net_attachment,
                    share_host_network,
                    proxy_handle,
                    pinned_cpus,
                    lifecycle: mabox_core::fsm::node::RuntimeInstancePhase::RunningOpen,
                    memory_mib: u64::from(spec.memory_mib),
                    allocated_gpus,
                    gpu_vram_mib: policy.gpu_vram_mib,
                    started_unix_ms,
                    active_execs: Arc::new(Mutex::new(HashMap::new())),
                },
            );
        Ok(())
    }
}

impl RuntimeControl for CrunRuntime {
    type Error = CrunRuntimeError;

    fn launch(&mut self, id: &SandboxId, spec: &SandboxSpec) -> Result<(), Self::Error> {
        self.launch_with_policy(id, spec, &SandboxPolicy::default())
    }

    fn launch_with_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        self.launch_with_policy_and_upper_seed(id, spec, policy, None)
    }

    fn exec(
        &mut self,
        id: &SandboxId,
        request: &ExecRequest,
    ) -> Result<GuestExecResult, Self::Error> {
        self.exec_handle(id)?.exec(request)
    }

    fn pause(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        use mabox_core::fsm::node::InstancePausePlan;
        let id_str = id.as_str();
        let (plan, net_to_fence) = {
            let guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = guard.get(id_str) else {
                return Err(CrunRuntimeError::SandboxNotFound(id_str.to_owned()));
            };
            let plan = entry
                .lifecycle
                .plan_pause()
                .map_err(|_| CrunRuntimeError::SandboxNotFound(id_str.to_owned()))?;
            if plan == InstancePausePlan::AlreadyPausedNoOp {
                return Ok(());
            }
            if plan.should_fence_before_pause()
                && let Some(handle) = entry.proxy_handle.as_ref()
            {
                handle.fence();
            }
            let net = if plan.should_fence_before_pause() {
                entry
                    .network
                    .clone()
                    .map(|att| (att, entry.bundle_dir.clone()))
            } else {
                None
            };
            (plan, net)
        };
        // Fail-closed egress fencing BEFORE freezing the container (PR #68),
        // without clobbering an explicit RunningQuarantined posture on failure.
        if let Some((att, bundle_dir)) = &net_to_fence {
            self.platform
                .fence_network(att, bundle_dir)
                .map_err(CrunRuntimeError::Config)?;
        }
        if let Err(err) = self.run_crun("pause", &[id_str.to_owned()]) {
            if plan.rollback_unfence_on_failure() {
                if let Some((att, bundle_dir)) = &net_to_fence {
                    let _ = self.platform.unfence_network(att, bundle_dir);
                }
                if let Some(entry) = self
                    .sandboxes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(id_str)
                    && let Some(handle) = entry.proxy_handle.as_ref()
                {
                    handle.unfence();
                }
            }
            return Err(err);
        }
        if let Some(entry) = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(id_str)
        {
            let _ = entry.lifecycle.commit_paused();
        }
        Ok(())
    }

    fn resume(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        use mabox_core::fsm::node::InstanceResumePlan;
        let id_str = id.as_str();
        let net_to_unfence = {
            let guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = guard.get(id_str) else {
                return Err(CrunRuntimeError::SandboxNotFound(id_str.to_owned()));
            };
            let plan = entry
                .lifecycle
                .plan_resume()
                .map_err(|_| CrunRuntimeError::SandboxNotFound(id_str.to_owned()))?;
            if plan == InstanceResumePlan::AlreadyRunningNoOp {
                return Ok(());
            }
            entry
                .network
                .clone()
                .map(|att| (att, entry.bundle_dir.clone()))
        };
        self.run_crun("resume", &[id_str.to_owned()])?;
        // Unfence host network FIRST so proxy & lifecycle never claim open egress
        // while the host veth remains DOWN (closes Bug #21).
        let unfence_res = if let Some((att, bundle_dir)) = net_to_unfence {
            self.platform
                .unfence_network(&att, &bundle_dir)
                .map_err(CrunRuntimeError::Config)
        } else {
            Ok(())
        };
        {
            let mut guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = guard.get_mut(id_str) {
                if unfence_res.is_ok()
                    && let Some(handle) = entry.proxy_handle.as_ref()
                {
                    handle.unfence();
                }
                let _ = entry.lifecycle.commit_resumed(unfence_res.is_ok());
            }
        }
        unfence_res
    }

    fn snapshot(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        // `crun` does not advertise `RuntimeCapability::MemoryCheckpoint`, so
        // `pause` / `autopause` captures a quiescent disk-only `overlayfs`
        // `upperdir` checkpoint matching `--mode disk` restore semantics (#304).
        let id_str = id.as_str();
        let (image_ref, bundle_dir, rootfs_dir, overlay_mounted) = {
            let guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let entry = guard
                .get(id_str)
                .ok_or_else(|| CrunRuntimeError::SandboxNotFound(id_str.to_owned()))?;
            if entry.lifecycle != mabox_core::fsm::node::RuntimeInstancePhase::PausedFenced {
                return Err(CrunRuntimeError::Config(format!(
                    "crun sandbox {id_str} must be paused before snapshot (phase={:?}); use live_disk_snapshot while Running",
                    entry.lifecycle
                )));
            }
            (
                entry.image_ref.clone(),
                entry.bundle_dir.clone(),
                entry.rootfs_dir.clone(),
                entry.overlay_mounted,
            )
        };
        let mut metadata = BTreeMap::new();
        metadata.insert("mabox.checkpoint_kind".to_owned(), "disk_only".to_owned());
        let _manifest = snapshot_overlay_upperdir_with_metadata(
            self.platform.async_cas(),
            &self.config.work_dir,
            id_str,
            checkpoint.id.as_str(),
            "crun",
            &image_ref,
            &bundle_dir,
            &rootfs_dir,
            overlay_mounted,
            &metadata,
            checkpoint.local_only,
        )
        .map_err(CrunRuntimeError::Config)?;
        Ok(())
    }

    fn live_disk_snapshot(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        metadata: &BTreeMap<String, String>,
    ) -> Result<(), Self::Error> {
        let _manifest = self.snapshot_disk_with_metadata(
            id,
            checkpoint.id.as_str(),
            metadata,
            checkpoint.local_only,
        )?;
        Ok(())
    }

    fn restore(&mut self, id: &SandboxId, checkpoint: &CheckpointRef) -> Result<(), Self::Error> {
        let source = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or_else(|| id.as_str());
        let default_spec = SandboxSpec {
            image_ref: String::new(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let _ = self.restore_disk_snapshot(
            id,
            source,
            checkpoint.id.as_str(),
            &default_spec,
            &SandboxPolicy::default(),
        )?;
        Ok(())
    }

    fn restore_with_policy(
        &mut self,
        id: &SandboxId,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        let source = checkpoint
            .source_sandbox
            .as_deref()
            .unwrap_or_else(|| id.as_str());
        let default_spec = SandboxSpec {
            image_ref: String::new(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let _ =
            self.restore_disk_snapshot(id, source, checkpoint.id.as_str(), &default_spec, policy)?;
        Ok(())
    }

    fn restore_from(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
    ) -> Result<(), Self::Error> {
        let default_spec = SandboxSpec {
            image_ref: String::new(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let _ = self.restore_disk_snapshot(
            id,
            source_sandbox,
            checkpoint.id.as_str(),
            &default_spec,
            &SandboxPolicy::default(),
        )?;
        Ok(())
    }

    fn restore_from_with_policy(
        &mut self,
        id: &SandboxId,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        let default_spec = SandboxSpec {
            image_ref: String::new(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: Duration::from_secs(30),
        };
        let _ = self.restore_disk_snapshot(
            id,
            source_sandbox,
            checkpoint.id.as_str(),
            &default_spec,
            policy,
        )?;
        Ok(())
    }

    fn restore_from_with_spec_and_policy(
        &mut self,
        id: &SandboxId,
        spec: &SandboxSpec,
        source_sandbox: &str,
        checkpoint: &CheckpointRef,
        policy: &SandboxPolicy,
    ) -> Result<(), Self::Error> {
        let _ =
            self.restore_disk_snapshot(id, source_sandbox, checkpoint.id.as_str(), spec, policy)?;
        Ok(())
    }

    fn destroy(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        let id_str = id.as_str();
        // Fail-closed egress fencing before killing the container (PR #68).
        let _ = self.fence_egress(id);
        let mut entry = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id_str)
            .ok_or_else(|| CrunRuntimeError::SandboxNotFound(id_str.to_owned()))?;
        entry.lifecycle.mark_destroyed();
        let _ = self.run_crun("kill", &[id_str.to_owned(), "SIGTERM".to_owned()]);
        let _ = self.run_crun("delete", &["--force".to_owned(), id_str.to_owned()]);
        if let Some(vfs_mgr) = &self.config.vfs_manager {
            vfs_mgr.teardown_sandbox(id_str, None);
        }
        self.shared_posix_volumes.release_sandbox(id_str);
        if let Some(mut handle) = entry.proxy_handle.take() {
            handle.shutdown();
        }
        if let Some(att) = entry.network.take() {
            self.platform.release_network(&att);
        }
        self.platform.remove_detached(id_str);
        self.release_crun_gpus(&entry.allocated_gpus, entry.gpu_vram_mib);
        drop(entry.pinned_cpus.take());
        crate::package_cache::cleanup_sandbox_package_cache_overlays(&entry.bundle_dir);
        if entry.overlay_mounted {
            unmount_overlay_if_mounted(&entry.rootfs_dir);
        }
        if let Some(erofs_digest) = entry.erofs_lease_digest.take() {
            self.erofs_mounts.release(&erofs_digest);
        }
        let _ = fs::remove_dir_all(&entry.bundle_dir);
        Ok(())
    }

    fn fence_egress(&mut self, id: &SandboxId) -> Result<(), Self::Error> {
        use mabox_core::fsm::node::InstanceFencePlan;
        let (should_commit, net_to_fence) = {
            let guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = guard.get(id.as_str()) {
                match entry.lifecycle.plan_fence() {
                    Ok(InstanceFencePlan::ApplyFence) => {
                        if let Some(handle) = entry.proxy_handle.as_ref() {
                            handle.fence();
                        }
                        (
                            true,
                            entry
                                .network
                                .clone()
                                .map(|att| (att, entry.bundle_dir.clone())),
                        )
                    }
                    Ok(InstanceFencePlan::AlreadyFencedNoOp) | Err(_) => (false, None),
                }
            } else {
                (false, None)
            }
        };
        if let Some((att, bundle_dir)) = net_to_fence {
            self.platform
                .fence_network(&att, &bundle_dir)
                .map_err(CrunRuntimeError::Config)?;
        }
        if should_commit
            && let Some(entry) = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_mut(id.as_str())
        {
            let _ = entry.lifecycle.commit_quarantine_fence();
        }
        Ok(())
    }

    fn is_egress_fenced(&self, id: &SandboxId) -> bool {
        self.sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id.as_str())
            .is_some_and(|entry| {
                entry.lifecycle.is_egress_fenced()
                    || entry
                        .proxy_handle
                        .as_ref()
                        .is_some_and(ProxyServerHandle::is_fenced)
            })
    }
}

fn write_container_resolv_conf_with_servers(
    rootfs_dir: &Path,
    servers: &[String],
) -> Result<(), CrunRuntimeError> {
    let etc = rootfs_dir.join("etc");
    fs::create_dir_all(&etc)?;
    let mut content = String::new();
    for ns in servers {
        let _ = writeln!(content, "nameserver {ns}");
    }
    fs::write(etc.join("resolv.conf"), content)?;
    Ok(())
}

pub(crate) fn load_oci_metadata_from_rootfs(rootfs_dir: &Path) -> Option<TemplateOciMetadata> {
    let raw = fs::read(rootfs_dir.join("etc/mabox/image-config.json")).ok()?;
    serde_json::from_slice::<TemplateOciMetadata>(&raw).ok()
}

fn write_oci_metadata_to_rootfs(
    rootfs_dir: &Path,
    meta: &TemplateOciMetadata,
) -> Result<(), CrunRuntimeError> {
    let dir = rootfs_dir.join("etc/mabox");
    fs::create_dir_all(&dir)?;
    let encoded =
        serde_json::to_vec_pretty(meta).map_err(|err| CrunRuntimeError::Config(err.to_string()))?;
    fs::write(dir.join("image-config.json"), encoded)?;
    Ok(())
}

fn unpack_tar_safely(tar_path: &Path, dest_dir: &Path) -> Result<(), CrunRuntimeError> {
    crate::engine_kit::async_cas::unpack_directory_from_tar(tar_path, dest_dir)
        .map_err(CrunRuntimeError::Config)
}

pub(crate) fn sanitize_id_fragment(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(32)
        .collect();
    if out.is_empty() {
        "item".to_owned()
    } else {
        out
    }
}

#[cfg(unix)]
fn host_meta_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    meta.mode()
}

#[cfg(not(unix))]
fn host_meta_mode(_meta: &fs::Metadata) -> u32 {
    0o644
}

fn append_crun_dir_to_tar<W: io::Write>(
    builder: &mut tar::Builder<W>,
    dir: &Path,
    rel_prefix: &Path,
) -> Result<u64, CrunRuntimeError> {
    let mut entries = 0_u64;
    for item in fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        let rel = rel_prefix.join(item.file_name());
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            builder.append_dir(&rel, &path)?;
            entries = entries.saturating_add(1);
            entries = entries.saturating_add(append_crun_dir_to_tar(builder, &path, &rel)?);
        } else if meta.is_file() {
            builder.append_path_with_name(&path, &rel)?;
            entries = entries.saturating_add(1);
        } else if meta.file_type().is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&path)?;
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                header.set_mode(0o777);
                builder.append_link(&mut header, &rel, &target)?;
                entries = entries.saturating_add(1);
            }
        }
    }
    Ok(entries)
}

fn load_cached_oci_erofs_backing(
    cache_entry: &Path,
    cache_key: &str,
) -> Option<(String, ErofsBackingSource)> {
    let marker = cache_entry.join(".complete");
    let cached_erofs = cache_entry.join("rootfs.erofs");
    if !marker.is_file() {
        return None;
    }
    if !is_erofs_image_file(&cached_erofs).unwrap_or(false) {
        return None;
    }
    let meta = fs::metadata(&cached_erofs).ok()?;
    Some((
        cache_key.to_owned(),
        ErofsBackingSource::LocalFile {
            path: cached_erofs,
            digest: Some(cache_key.to_owned()),
            size_bytes: meta.len(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_control::{MountSpec, NetworkRule, SecretBinding, TemplateBuildStep};
    use mabox_storage::{Digest, format_cas_ref};

    fn unique_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("mabox-crun-{label}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn sample_spec() -> SandboxSpec {
        SandboxSpec {
            image_ref: "oci://example/service:v1".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: Some(Duration::from_secs(60)),
            lease_ttl: Some(Duration::from_secs(30)),
            renewal_window: Duration::from_secs(5),
        }
    }

    #[cfg(unix)]
    fn write_mock_crun(dir: &Path) -> PathBuf {
        let mock_crun = dir.join("mock-crun.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_crun,
            "#!/bin/sh\n\
             while [ \"$#\" -gt 0 ]; do\n\
               case \"$1\" in\n\
                 --root) shift 2 ;;\n\
                 run|pause|resume|kill|delete) exit 0 ;;\n\
                 exec)\n\
                   shift\n\
                   while [ \"$#\" -gt 0 ]; do\n\
                     case \"$1\" in\n\
                       --cwd|--env) shift 2 ;;\n\
                       *) shift; break ;;\n\
                     esac\n\
                   done\n\
                   printf 'mock-crun-exec:%s' \"$*\"\n\
                   exit 0 ;;\n\
                 *) shift ;;\n\
               esac\n\
             done\n\
             exit 0\n",
        );
        mock_crun
    }

    fn build_local_oci_layout(
        dir: &Path,
        entrypoint: &[&str],
        cmd: &[&str],
        user: Option<&str>,
        working_dir: &str,
        files: &[(&str, &[u8])],
    ) -> PathBuf {
        let layout = dir.join("oci-layout");
        let blobs = layout.join("blobs/sha256");
        fs::create_dir_all(&blobs).expect("mkdir blobs");
        fs::write(
            layout.join("oci-layout"),
            r#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .expect("oci-layout marker");

        // Build uncompressed tar layer (accepted by mabox-oci layer unpacker).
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
                "Env": ["APP_MODE=prod", "PATH=/usr/local/bin:/usr/bin:/bin"],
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
        fs::write(blobs.join(&manifest_digest), &manifest_bytes).expect("write manifest");

        let index_json = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": format!("sha256:{manifest_digest}"),
                    "size": manifest_bytes.len(),
                    "platform": {
                        "os": "linux",
                        "architecture": OciPlatform::host_linux().architecture
                    }
                }
            ]
        });
        fs::write(
            layout.join("index.json"),
            serde_json::to_vec_pretty(&index_json).expect("encode index"),
        )
        .expect("write index");
        layout
    }

    #[test]
    fn builds_hardened_oci_spec_with_cgroup_v2_seccomp_dropped_caps_and_readonly_rootfs() {
        let dir = unique_dir("spec");
        let cfg = CrunRuntimeConfig::new(&dir, dir.join("base")).with_trusted_tenant_scope("acme");
        let mut policy = SandboxPolicy {
            cpu_millicores: Some(250),
            ..SandboxPolicy::default()
        };
        policy.secrets.push(SecretBinding {
            env_name: "OPENAI_API_KEY".to_owned(),
            placeholder: "mabox_secret_placeholder_1".to_owned(),
            secret_ref: "vault://openai".to_owned(),
            allowed_hosts: vec!["api.openai.com".to_owned()],
        });

        let spec_json = build_hardened_crun_oci_spec_json(
            "sb-crun-1",
            &sample_spec(),
            &policy,
            &cfg,
            Some(&dir.join("ws")),
        );

        assert_eq!(spec_json["root"]["readonly"], true);
        assert_eq!(spec_json["process"]["noNewPrivileges"], true);
        assert_eq!(
            spec_json["process"]["capabilities"]["bounding"]
                .as_array()
                .expect("caps")
                .len(),
            0
        );
        // 250 millicores -> 25_000 / 100_000 CFS quota.
        assert_eq!(spec_json["linux"]["resources"]["cpu"]["quota"], 25_000);
        assert_eq!(spec_json["linux"]["resources"]["cpu"]["period"], 100_000);
        assert_eq!(
            spec_json["linux"]["resources"]["memory"]["limit"],
            256_u64 * 1024 * 1024
        );
        assert_eq!(
            spec_json["linux"]["seccomp"]["syscalls"][0]["action"],
            "SCMP_ACT_ERRNO"
        );
        let denied = spec_json["linux"]["seccomp"]["syscalls"][0]["names"]
            .as_array()
            .expect("denied syscalls");
        assert!(denied.iter().any(|v| v == "kexec_load"));
        assert!(denied.iter().any(|v| v == "ptrace"));
        assert!(denied.iter().any(|v| v == "bpf"));
        // Placeholder secret injected, never real secret value.
        let envs = spec_json["process"]["env"].as_array().expect("envs");
        assert!(
            envs.iter()
                .any(|v| v == "OPENAI_API_KEY=mabox_secret_placeholder_1")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renders_nftables_with_unconditional_imds_block_proxy_and_ingress() {
        let dir = unique_dir("nft");
        let (host_ip, container_ip) = allocate_crun_slot_ips(1).expect("slot 1");
        assert_eq!(host_ip, Ipv4Addr::new(10, 200, 0, 5));
        assert_eq!(container_ip, Ipv4Addr::new(10, 200, 0, 6));

        let att = CrunNetworkAttachment {
            slot: 1,
            netns_name: "mbx_crun_1".to_owned(),
            netns_path: PathBuf::from("/var/run/netns/mbx_crun_1"),
            host_veth: "mbxc1h".to_owned(),
            container_veth: "mbxc1c".to_owned(),
            host_ip,
            container_ip,
            proxy_port: Some(18_443),
            transparent_egress: None,
            imds_blocked: true,
            nft_table: "mbx_crun_fw_1".to_owned(),
            ruleset_path: dir.join("nftables.conf"),
        };

        // Even with allow_private_ips=true, cloud IMDS 169.254.169.254 MUST stay blocked!
        let policy = NetworkPolicy {
            default_egress: NetworkAction::Deny,
            default_ingress: NetworkAction::Deny,
            allowed_hosts: vec!["registry.npmjs.org".to_owned()],
            blocked_hosts: Vec::new(),
            allow_private_ips: true,
            rules: vec![NetworkRule {
                direction: NetworkDirection::Egress,
                cidr: "203.0.113.0/24".to_owned(),
                protocol: "tcp".to_owned(),
                port_start: 443,
                port_end: 443,
                action: NetworkAction::Allow,
            }],
            mode: mabox_control::NetworkMode::Tap,
            ..NetworkPolicy::default()
        };
        let rules = render_crun_nftables_ruleset(&att, &policy).expect("render rules");
        assert!(rules.contains("ip daddr 169.254.169.254 drop"));
        assert!(rules.contains("ip daddr 169.254.0.0/16 drop"));
        assert!(rules.contains("ip6 daddr fe80::/10 drop"));
        assert!(rules.contains("ip daddr 10.200.0.5 tcp dport 18443 accept"));
        assert!(rules.contains("oifname \"mbxc1h\" ip daddr 10.200.0.6 accept"));
        assert!(rules.contains("ip daddr 203.0.113.0/24 tcp dport 443 accept"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn enforces_trusted_tenant_scope_and_runs_mock_crun_lifecycle_and_confined_fs() {
        let dir = unique_dir("lifecycle");
        let base_rootfs = dir.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("etc")).expect("mkdir etc");
        fs::write(base_rootfs.join("etc/hostname"), b"crun-box\n").expect("write hostname");

        let mock_crun = write_mock_crun(&dir);

        // 1. Default cloud config without tenant scope or trusted cluster flag MUST fail closed.
        let locked_cfg =
            CrunRuntimeConfig::new(dir.join("locked"), &base_rootfs).with_crun_bin(&mock_crun);
        let mut locked_rt = CrunRuntime::new(locked_cfg).expect("new locked");
        assert!(matches!(
            locked_rt.launch(&SandboxId::new("sb-0").expect("id"), &sample_spec()),
            Err(CrunRuntimeError::TenantScopeDenied(_))
        ));

        // 2. Tenant-scoped node rejects "mallory" and admits "acme".
        let scoped_cfg = CrunRuntimeConfig::new(dir.join("scoped"), &base_rootfs)
            .with_crun_bin(&mock_crun)
            .with_trusted_tenant_scope("acme");
        let mut rt = CrunRuntime::new(scoped_cfg).expect("new scoped");

        let mut mallory_policy = SandboxPolicy::default();
        mallory_policy
            .labels
            .insert("mabox.tenant".to_owned(), "mallory".to_owned());
        assert!(matches!(
            rt.launch_with_policy(
                &SandboxId::new("sb-bad").expect("id"),
                &sample_spec(),
                &mallory_policy
            ),
            Err(CrunRuntimeError::TenantScopeDenied(_))
        ));

        let mut acme_policy = SandboxPolicy::default();
        acme_policy
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        let sb_id = SandboxId::new("sb-acme-1").expect("id");
        let missing_id = SandboxId::new("sb-missing-1").expect("missing id");
        assert_eq!(rt.crun_bin(), mock_crun.as_path());
        assert_eq!(rt.state_root(), dir.join("scoped").join("crun-state"));
        assert!(!rt.contains_sandbox(&sb_id));
        rt.launch_with_policy(&sb_id, &sample_spec(), &acme_policy)
            .expect("launch acme");
        assert!(rt.contains_sandbox(&sb_id));
        assert!(!rt.contains_sandbox(&missing_id));

        let res = rt
            .exec(
                &sb_id,
                &ExecRequest {
                    request_id: 1,
                    program: "echo".to_owned(),
                    args: vec!["hello".to_owned()],
                    cwd: Some("/workspace".to_owned()),
                    env: BTreeMap::new(),
                    timeout_ms: None,
                },
            )
            .expect("exec");
        assert_eq!(res.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&res.stdout),
            "mock-crun-exec:echo hello"
        );

        let handle = rt.exec_handle(&sb_id).expect("handle");
        assert_eq!(
            handle.read_file("/etc/hostname", None).expect("read").data,
            b"crun-box\n"
        );
        handle
            .write_file("/app/out.txt", b"ok", true)
            .expect("write");
        assert!(handle.stat_path("/app/out.txt").expect("stat").exists);
        assert!(handle.read_file("/../../etc/passwd", None).is_err());

        rt.pause(&sb_id).expect("pause");
        rt.snapshot(
            &sb_id,
            &CheckpointRef {
                id: "cp-paused-1".to_owned(),
                source_sandbox: None,
                local_only: false,
                eager_handoff: false,
            },
        )
        .expect("paused crun disk-only snapshot succeeds (#304)");
        rt.resume(&sb_id).expect("resume");
        assert!(matches!(
            rt.snapshot(
                &sb_id,
                &CheckpointRef {
                    id: "cp-1".to_owned(),
                    source_sandbox: None,
                    local_only: false,
                    eager_handoff: false,
                }
            ),
            Err(CrunRuntimeError::Config(_))
        ));
        rt.destroy(&sb_id).expect("destroy");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crun_oci_spec_binds_vfs_mounts_and_gates_guest_fuse_fail_closed() {
        let dir = std::env::temp_dir().join(format!("crun-vfs-spec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rootfs = dir.join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let spec = SandboxSpec {
            image_ref: "alpine:3.20".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            hard_ttl: None,
            lease_ttl: None,
            renewal_window: std::time::Duration::from_secs(30),
        };

        let mut policy = SandboxPolicy::default();
        policy
            .isolation
            .required_capabilities
            .push(RuntimeCapability::GuestFuse);

        let binds = vec![PreparedHostVfsBind {
            mount_name: "inputs".into(),
            host_dir: PathBuf::from("/var/lib/mabox/vfs/mnt/inputs"),
            guest_mount_path: "/mnt/inputs".into(),
            read_only: true,
        }];

        // 1) Default/multi-tenant crun denies GuestFuse (no /dev/fuse, mount still blocked in seccomp).
        let default_cfg = CrunRuntimeConfig::new(&dir, &rootfs);
        assert!(!default_cfg.permits_userns_guest_fuse());
        let default_oci = build_hardened_crun_oci_spec_json_with_mounts(
            "sb-crun-1",
            &spec,
            &policy,
            &default_cfg,
            None,
            &binds,
        );
        assert!(default_oci["linux"]["devices"].is_null());
        let mounts_arr = default_oci["mounts"].as_array().unwrap();
        assert!(mounts_arr.iter().any(|m| {
            m["destination"] == "/mnt/inputs"
                && m["source"] == "/var/lib/mabox/vfs/mnt/inputs"
                && m["options"].as_array().unwrap().iter().any(|o| o == "ro")
        }));

        // 2) Trusted single-tenant crun with allow_userns_fuse=true exposes /dev/fuse in userns.
        let single_tenant_cfg = CrunRuntimeConfig::new(&dir, &rootfs)
            .with_trusted_tenant_scope("acme")
            .with_allow_userns_fuse(true);
        assert!(single_tenant_cfg.permits_userns_guest_fuse());
        let fuse_oci = build_hardened_crun_oci_spec_json_with_mounts(
            "sb-crun-2",
            &spec,
            &policy,
            &single_tenant_cfg,
            None,
            &binds,
        );
        let devs = fuse_oci["linux"]["devices"].as_array().unwrap();
        assert!(devs.iter().any(|d| d["path"] == "/dev/fuse"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn launches_arbitrary_oci_layout_for_serverless_service_and_ci_with_mounts_proxy_and_ingress() {
        let dir = unique_dir("oci-full");
        let mock_crun = write_mock_crun(&dir);
        let pause_bin = dir.join("mabox-pause");
        fs::write(&pause_bin, b"#!/bin/sh\nsleep 3600\n").expect("write pause");

        // Build a distroless-style OCI layout with NO /bin/sh, custom ENTRYPOINT/CMD,
        // non-root numeric USER 65532:65532, custom WORKDIR /srv/app, and /srv/app/server.py.
        let layout_dir = build_local_oci_layout(
            &dir,
            &["/usr/bin/python3", "-m"],
            &["http.server", "8080"],
            Some("65532:65532"),
            "/srv/app",
            &[("srv/app/server.py", b"print('hello oci')\n")],
        );
        let oci_ref = format!("oci-layout://{}", layout_dir.display());

        let cfg = CrunRuntimeConfig::for_per_tenant_cloud_oci(
            dir.join("work"),
            dir.join("unused-default"),
            "acme",
        )
        .with_crun_bin(&mock_crun)
        .with_pause_bin(&pause_bin)
        .with_network_backend(CrunNetworkBackend::DryRun)
        .with_secret_override("vault://github", "ghs_real_secret_do_not_leak");

        let mut rt = CrunRuntime::new(cfg).expect("new crun");

        // 1) HTTP Serverless Service launch: runs real OCI ENTRYPOINT+CMD, binds DirectTcp
        //    ingress target, blocks IMDS 169.254.169.254, and injects proxy + placeholder secret.
        let mut svc_policy = SandboxPolicy {
            cpu_millicores: Some(500),
            ..SandboxPolicy::default()
        };
        svc_policy
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        svc_policy
            .labels
            .insert("mabox.service_id".to_owned(), "payments-api".to_owned());
        svc_policy
            .labels
            .insert("mabox.service_port".to_owned(), "8080".to_owned());
        svc_policy
            .network
            .allowed_hosts
            .push("api.github.com".to_owned());
        svc_policy.secrets.push(SecretBinding {
            env_name: "GITHUB_TOKEN".to_owned(),
            placeholder: "mabox_gh_placeholder".to_owned(),
            secret_ref: "vault://github".to_owned(),
            allowed_hosts: vec!["api.github.com".to_owned()],
        });
        let shadow_src = dir.join("shadow-src");
        fs::create_dir_all(&shadow_src).expect("mkdir shadow-src");
        fs::write(shadow_src.join("app.cfg"), b"mode=prod\n").expect("write app.cfg");
        fs::write(shadow_src.join(".env"), b"SECRET=hidden\n").expect("write .env");
        svc_policy.mounts.push(MountSpec {
            name: "app-config".to_owned(),
            kind: MountKind::Shadow,
            source: shadow_src.display().to_string(),
            mount_path: "/srv/config".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadWrite,
            hide_paths: vec![".env".to_owned()],
            object_store: None,
            oci_image: None,
            virtual_fs: None,
            volume: None,
        });
        svc_policy.mounts.push(MountSpec {
            name: "scratch-tmp".to_owned(),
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

        let svc_spec = SandboxSpec {
            image_ref: oci_ref.clone(),
            ..sample_spec()
        };
        let svc_id = SandboxId::new("sb-crun-svc-1").expect("svc id");
        rt.launch_with_policy(&svc_id, &svc_spec, &svc_policy)
            .expect("launch oci service");

        // Verify unpacked OCI file exists inside sandbox rootfs.
        let handle = rt.exec_handle(&svc_id).expect("handle");
        assert_eq!(
            handle
                .read_file("/srv/app/server.py", None)
                .expect("read server.py")
                .data,
            b"print('hello oci')\n"
        );
        // Verify CA cert & resolv.conf were materialized.
        assert!(handle.stat_path(CRUN_PROXY_CA_PATH).expect("ca").exists);
        assert!(handle.stat_path("/etc/resolv.conf").expect("resolv").exists);

        // Verify DirectTcp ingress target, transparent L7 interception (zero HTTP_PROXY),
        // and nftables IMDS/QUIC blocks.
        let att = rt.network_attachment(&svc_id).expect("network attachment");
        assert!(att.imds_blocked);
        assert!(att.proxy_port.is_none());
        assert!(att.transparent_egress.is_some());
        assert_eq!(
            rt.ingress_target(&svc_id),
            Some(SandboxIngressTarget::DirectTcp {
                host_ip: IpAddr::V4(att.container_ip)
            })
        );
        let nft_rules = fs::read_to_string(&att.ruleset_path).expect("read nft");
        assert!(nft_rules.contains("169.254.169.254 drop"));
        assert!(nft_rules.contains("udp dport 443 drop"));
        assert!(
            nft_rules.contains("tcp dport != 53 meta mark set 0x4d420000 tproxy ip to 127.0.0.1:")
        );

        // Verify generated OCI config.json honors ENTRYPOINT+CMD, USER, WORKDIR, RW overlay,
        // Shadow/Memory mounts, netns path, zero HTTP_PROXY pollution, and zero plaintext secret leak.
        let raw_cfg = fs::read_to_string(dir.join("work/bundles/sb-crun-svc-1/config.json"))
            .expect("read config.json");
        assert!(!raw_cfg.contains("ghs_real_secret_do_not_leak"));
        let parsed_cfg: Value = serde_json::from_str(&raw_cfg).expect("parse config.json");
        assert_eq!(parsed_cfg["root"]["readonly"], false);
        assert_eq!(parsed_cfg["process"]["cwd"], "/srv/app");
        assert_eq!(parsed_cfg["process"]["user"]["uid"], 65532);
        assert_eq!(parsed_cfg["process"]["user"]["gid"], 65532);
        assert_eq!(
            parsed_cfg["process"]["args"],
            json!(["/usr/bin/python3", "-m", "http.server", "8080"])
        );
        let envs = parsed_cfg["process"]["env"].as_array().expect("env");
        assert!(envs.iter().any(|e| e == "APP_MODE=prod"));
        assert!(envs.iter().any(|e| e == "PORT=8080"));
        assert!(
            envs.iter()
                .any(|e| e == "GITHUB_TOKEN=mabox_gh_placeholder")
        );
        assert!(
            !envs.iter().any(|e| {
                e.as_str()
                    .is_some_and(|s| s.starts_with("HTTP_PROXY=") || s.starts_with("HTTPS_PROXY="))
            }),
            "VethNftables transparent L7 must not inject HTTP_PROXY/HTTPS_PROXY: {envs:?}"
        );
        assert!(
            envs.iter()
                .any(|e| e == "SSL_CERT_FILE=/etc/mabox/proxy-ca.pem")
        );
        let mounts = parsed_cfg["mounts"].as_array().expect("mounts");
        assert!(mounts.iter().any(|m| m["destination"] == "/srv/config"));
        assert!(mounts.iter().any(|m| m["destination"] == "/cache/tmp"));
        let shadow_dst = dir.join("work/bundles/sb-crun-svc-1/shadows/app-config");
        assert_eq!(
            fs::read(shadow_dst.join("app.cfg")).expect("shadow app.cfg"),
            b"mode=prod\n"
        );
        assert!(
            !shadow_dst.join(".env").exists(),
            "hide_paths must omit .env from shadow mount"
        );
        let namespaces = parsed_cfg["linux"]["namespaces"].as_array().expect("ns");
        assert!(namespaces.iter().any(|n| {
            n["type"] == "network" && n["path"] == att.netns_path.display().to_string()
        }));

        // 2) CI/Sandbox session on the SAME distroless image (no /bin/sh) uses static
        //    pause binary bind-mounted at /.mabox/pause as PID 1!
        let mut ci_policy = SandboxPolicy::default();
        ci_policy
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        let ci_id = SandboxId::new("sb-crun-ci-1").expect("ci id");
        rt.launch_with_policy(&ci_id, &svc_spec, &ci_policy)
            .expect("launch ci");
        let ci_cfg: Value = serde_json::from_str(
            &fs::read_to_string(dir.join("work/bundles/sb-crun-ci-1/config.json"))
                .expect("read ci cfg"),
        )
        .expect("parse ci cfg");
        assert_eq!(ci_cfg["process"]["args"], json!([CRUN_PAUSE_GUEST_PATH]));
        assert!(
            ci_cfg["mounts"]
                .as_array()
                .expect("mounts")
                .iter()
                .any(|m| m["destination"] == CRUN_PAUSE_GUEST_PATH)
        );

        // 3) CrunRuntime::build_template packs OCI layout into CAS tar and launches via cas://.
        let tmpl_spec = TemplateSpec {
            base_image: oci_ref,
            base_template_id: None,
            isolation_class: None,
            steps: vec![TemplateBuildStep::Env {
                vars: BTreeMap::from([("CI_TEMPLATE".to_owned(), "1".to_owned())]),
            }],
            vcpu_count: 1,
            memory_mib: 256,
            disk_size_mib: None,
            arch: OciPlatform::host_linux().architecture,
            pool: "crun-ci".to_owned(),
            build_network_allowed_hosts: Vec::new(),
            registry_auth_ref: None,
            bake_snapshot: false,
            profile: None,
            harness: None,
            auto_prewarm: false,
            prewarm_replicas: None,
            gpu_count: 0,
            dockerfile: None,
        };
        let outcome = rt
            .build_template("acme", "py-ci", 1, &tmpl_spec)
            .expect("build crun template");
        let digest_hex = outcome.rootfs_digest.expect("cas rootfs digest");
        let cas_ref = format_cas_ref(&Digest::parse(&digest_hex).expect("digest"));
        assert_eq!(
            outcome
                .oci_metadata
                .env
                .get("CI_TEMPLATE")
                .map(String::as_str),
            Some("1")
        );

        let cas_id = SandboxId::new("sb-crun-cas-1").expect("cas id");
        let cas_spec = SandboxSpec {
            image_ref: cas_ref,
            ..sample_spec()
        };
        rt.launch_with_policy(&cas_id, &cas_spec, &ci_policy)
            .expect("launch cas tar template");
        let cas_handle = rt.exec_handle(&cas_id).expect("cas handle");
        assert_eq!(
            cas_handle
                .read_file("/srv/app/server.py", None)
                .expect("read cas file")
                .data,
            b"print('hello oci')\n"
        );

        rt.destroy(&svc_id).expect("destroy svc");
        rt.destroy(&ci_id).expect("destroy ci");
        rt.destroy(&cas_id).expect("destroy cas");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn crun_live_streaming_exec_and_targeted_process_signaling() {
        let dir = unique_dir("stream-sig");
        let base_rootfs = dir.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("etc")).expect("mkdir etc");

        // Mock crun binary that supports streaming multi-chunk output and sleeping execs.
        let mock_crun = dir.join("mock-crun-stream.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_crun,
            "#!/bin/sh\n\
             while [ \"$#\" -gt 0 ]; do\n\
               case \"$1\" in\n\
                 --root) shift 2 ;;\n\
                 run|pause|resume|kill|delete) exit 0 ;;\n\
                 exec)\n\
                   shift\n\
                   while [ \"$#\" -gt 0 ]; do\n\
                     case \"$1\" in\n\
                       --cwd|--env) shift 2 ;;\n\
                       *) shift; break ;;\n\
                     esac\n\
                   done\n\
                   if [ \"$1\" = \"stream-two\" ]; then\n\
                     printf 'chunk-1\\n'\n\
                     sleep 0.15\n\
                     printf 'chunk-2\\n'\n\
                     exit 0\n\
                   elif [ \"$1\" = \"sleep-long\" ]; then\n\
                     exec sleep 30\n\
                   fi\n\
                   exit 0 ;;\n\
                 *) shift ;;\n\
               esac\n\
             done\n\
             exit 0\n",
        );

        let cfg_a = CrunRuntimeConfig::new(dir.join("node-a"), &base_rootfs)
            .with_crun_bin(&mock_crun)
            .with_trusted_tenant_scope("acme");
        let mut rt_a = CrunRuntime::new(cfg_a).expect("node-a");

        let mut pol_a = SandboxPolicy::default();
        pol_a
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        let sb_a = SandboxId::new("sb-crun-node-a").expect("sb-a");
        rt_a.launch_with_policy(&sb_a, &sample_spec(), &pol_a)
            .expect("launch node-a");

        // 1) Verify live chunked streaming arrives BEFORE command completes.
        let handle_a = rt_a.exec_handle(&sb_a).expect("handle a");
        let mut arrival_times = Vec::new();
        let mut chunks = Vec::new();
        let stream_res = handle_a
            .exec_streaming(
                &ExecRequest {
                    request_id: 10,
                    program: "stream-two".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: None,
                },
                Some("exec-stream-1"),
                &mut |stream, data| {
                    assert_eq!(stream, GuestOutputStream::Stdout);
                    arrival_times.push(std::time::Instant::now());
                    chunks.push(String::from_utf8_lossy(data).into_owned());
                },
            )
            .expect("stream exec");
        assert_eq!(stream_res.exit_code, 0);
        assert!(
            chunks.len() >= 2,
            "expected >=2 live chunks, got {chunks:?}"
        );
        assert!(
            arrival_times[chunks.len() - 1]
                .duration_since(arrival_times[0])
                .as_millis()
                >= 80,
            "first chunk must be delivered live before process exit"
        );

        // 2) Verify list_processes() + targeted signal_exec() terminates only that exec.
        let bg_handle = handle_a.clone();
        let bg_thread = std::thread::spawn(move || {
            let mut noop = |_: GuestOutputStream, _: &[u8]| {};
            bg_handle.exec_streaming(
                &ExecRequest {
                    request_id: 99,
                    program: "sleep-long".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: None,
                },
                Some("exec-sleep-99"),
                &mut noop,
            )
        });
        let mut saw_proc = false;
        for _ in 0..40 {
            let procs = handle_a.list_processes().expect("list procs");
            if procs
                .iter()
                .any(|p| p.exec_id.as_deref() == Some("exec-sleep-99"))
            {
                saw_proc = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(saw_proc, "active crun exec must appear in list_processes");
        let sig_res = handle_a
            .signal_exec(None, Some("exec-sleep-99"), ExecSignal::Kill)
            .expect("signal exec");
        assert!(sig_res.delivered && sig_res.pid.is_some());
        let _ = bg_thread.join().expect("join signaled exec");

        rt_a.destroy(&sb_a).expect("destroy node-a");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn elf_pt_interp_detector_rejects_dynamic_pause_and_accepts_static_musl_elf() {
        let dir = unique_dir("elf-interp");

        // Build minimal synthetic 64-bit LSB ELF header with 1 program header at offset 64.
        let make_elf = |p_type: u32| {
            let mut bytes = vec![0_u8; 128];
            bytes[0..4].copy_from_slice(b"\x7fELF");
            bytes[4] = 2; // ELFCLASS64
            bytes[5] = 1; // ELFDATA2LSB
            bytes[32..40].copy_from_slice(&64_u64.to_le_bytes()); // e_phoff = 64
            bytes[54..56].copy_from_slice(&56_u16.to_le_bytes()); // e_phentsize = 56
            bytes[56..58].copy_from_slice(&1_u16.to_le_bytes()); // e_phnum = 1
            bytes[64..68].copy_from_slice(&p_type.to_le_bytes()); // phdr[0].p_type
            bytes
        };

        let dynamic_elf = dir.join("pause-glibc");
        fs::write(&dynamic_elf, make_elf(3)).expect("write PT_INTERP elf");
        assert!(is_dynamically_linked_linux_elf(&dynamic_elf));

        let static_elf = dir.join("pause-musl-static");
        fs::write(&static_elf, make_elf(1)).expect("write PT_LOAD-only static elf");
        assert!(!is_dynamically_linked_linux_elf(&static_elf));

        let script = dir.join("pause-script.sh");
        fs::write(&script, b"#!/bin/sh\n").expect("write script");
        assert!(!is_dynamically_linked_linux_elf(&script));

        // Verify resolve_crun_process_args skips dynamic ELF and mounts static ELF.
        let mut cfg = CrunRuntimeConfig::new(dir.join("work"), dir.join("rootfs"))
            .with_pause_bin(&dynamic_elf);
        let (args_dyn, mnt_dyn) = resolve_crun_process_args(
            &SandboxPolicy::default(),
            &cfg,
            &TemplateOciMetadata::default(),
            None,
        );
        assert_eq!(args_dyn[0], "/bin/sh");
        assert!(mnt_dyn.is_none());

        cfg = cfg.with_pause_bin(&static_elf);
        let (args_static, mnt_static) = resolve_crun_process_args(
            &SandboxPolicy::default(),
            &cfg,
            &TemplateOciMetadata::default(),
            None,
        );
        assert_eq!(args_static, vec![CRUN_PAUSE_GUEST_PATH.to_owned()]);
        assert!(mnt_static.is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    #[test]
    fn crun_engine_kit_pooled_net_cpu_pinning_track_a_reattach_and_disk_snapshot() {
        use mabox_storage::{
            ArtifactBackend, FilesystemObjectStore, LayerStoreConfig, ObjectArtifactBackend,
        };

        let dir = unique_dir("engine-kit-e2e");
        let base_rootfs = dir.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("workspace")).expect("mkdir workspace");

        // Mock `crun` supporting `run`, `state`, `pause`, `resume`, `kill`, `delete`.
        let mock_crun = dir.join("mock-crun.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_crun,
            r#"#!/bin/sh
set -eu
ROOT=""
if [ "${1:-}" = "--root" ]; then
  ROOT="$2"; shift 2
fi
CMD="${1:-}"; shift || true
case "$CMD" in
  run)
    # args: -d --bundle <bundle> <id>
    ID=""
    for arg in "$@"; do ID="$arg"; done
    mkdir -p "$ROOT/$ID"
    echo "running" > "$ROOT/$ID/status"
    ;;
  state)
    ID="$1"
    if [ -f "$ROOT/$ID/status" ]; then
      ST="$(cat "$ROOT/$ID/status")"
      printf '{"id":"%s","status":"%s","pid":4242}\n' "$ID" "$ST"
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

        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(dir.join("remote-cas")),
        ));
        let store_a = LayerStore::with_backend(
            dir.join("node-a-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );
        let store_b = LayerStore::with_backend(
            dir.join("node-b-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );

        let mut cfg_a = CrunRuntimeConfig::new(dir.join("work-a"), &base_rootfs)
            .with_crun_bin(&mock_crun)
            .with_trusted_tenant_scope("acme")
            .with_overlayfs(false)
            .with_network_mode(CrunNetworkMode::VethNftables)
            .with_network_backend(CrunNetworkBackend::DryRun)
            .with_net_prewarm_slots(2)
            .with_host_preset(HostPreset::AgentDensity)
            .with_pin_physical_cores(true);
        cfg_a.storage = store_a.clone();

        let mut rt_a = CrunRuntime::new(cfg_a.clone()).expect("init crun A");
        let mut pol = SandboxPolicy::default();
        pol.labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());

        let sb1 = SandboxId::new("sb-crun-kit-1").expect("sb1");
        rt_a.launch_with_policy(&sb1, &sample_spec(), &pol)
            .expect("launch sb1");

        // 1. Pooled single-table nftables + CPU pinning + cgroup v2 memory.high in OCI config.json!
        let att1 = rt_a.network_attachment(&sb1).expect("net attachment");
        assert_eq!(att1.nft_table, "mbx_crun_fw");
        let cfg_json: Value = serde_json::from_slice(
            &fs::read(dir.join("work-a/bundles/sb-crun-kit-1/config.json")).expect("read oci cfg"),
        )
        .expect("parse oci cfg");
        assert!(
            cfg_json["linux"]["resources"]["cpu"]["cpus"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "cpuset.cpus must be populated when physical core pinning is enabled"
        );
        assert_eq!(
            cfg_json["linux"]["resources"]["unified"]["memory.high"].as_str(),
            Some("214748364"),
            "AgentDensity preset must set cgroup v2 memory.high to 80% of 256 MiB"
        );

        // 1b. Fail-closed egress fencing before pause & unfence on resume (PR #68).
        assert!(!rt_a.is_egress_fenced(&sb1));
        rt_a.pause(&sb1).expect("pause fences egress");
        assert!(rt_a.is_egress_fenced(&sb1));
        assert!(
            dir.join("work-a/bundles/sb-crun-kit-1")
                .join(crate::engine_kit::EGRESS_FENCED_MARKER_FILENAME)
                .is_file()
        );
        rt_a.resume(&sb1).expect("resume unfences egress");
        assert!(!rt_a.is_egress_fenced(&sb1));
        assert!(
            !dir.join("work-a/bundles/sb-crun-kit-1")
                .join(crate::engine_kit::EGRESS_FENCED_MARKER_FILENAME)
                .exists()
        );

        // 2. Portable upperdir Disk-Only Snapshot replicated asynchronously to remote CAS!
        fs::write(
            dir.join("work-a/bundles/sb-crun-kit-1/rootfs/workspace/state.txt"),
            b"disk-snapshot-data",
        )
        .expect("write state");
        let snap = rt_a
            .snapshot_disk(&sb1, "cp-disk-1")
            .expect("disk snapshot");
        assert!(rt_a.flush_async_uploads(Duration::from_secs(5)));

        // 3. Track A 0ms hot-upgrade reattach: simulate worker restart preserving live container!
        let drain = rt_a.prepare_for_upgrade();
        assert_eq!(
            drain.detached_for_reattach,
            vec!["sb-crun-kit-1".to_owned()]
        );
        drop(rt_a);

        let mut rt_restarted = CrunRuntime::new(cfg_a).expect("restarted worker");
        let reattach = rt_restarted
            .reattach_sandboxes_matching(|_| true)
            .expect("reattach live crun");
        assert_eq!(reattach.reattached.len(), 1);
        assert_eq!(reattach.reattached[0].sandbox_id.as_str(), "sb-crun-kit-1");
        assert_eq!(reattach.reattached[0].pid, 4242);

        // Orphan cleanup skipping reattached IDs must leave the live container untouched.
        let cleaned = rt_restarted
            .cleanup_orphaned_sandboxes_skipping(&reattach.reattached_ids())
            .expect("cleanup orphans");
        assert_eq!(cleaned, 0);

        // Launching sb2 after reattach MUST NOT collide with sb1's reserved network slot!
        let sb2 = SandboxId::new("sb-crun-kit-2").expect("sb2");
        rt_restarted
            .launch_with_policy(&sb2, &sample_spec(), &pol)
            .expect("launch sb2");
        let att2 = rt_restarted.network_attachment(&sb2).expect("att2");
        assert_ne!(att1.slot, att2.slot, "reattached slot must stay reserved");
        rt_restarted.destroy(&sb2).expect("destroy sb2");
        rt_restarted.destroy(&sb1).expect("destroy sb1");

        // 4. Cold peer Node B restores the disk-only snapshot from remote CAS!
        // Copy manifest file (metadata synced by control plane / shared state) and hydrate blob from remote CAS.
        let src_manifest = dir.join("work-a/disk-snapshots/sb-crun-kit-1/cp-disk-1.json");
        let dst_manifest = dir.join("work-b/disk-snapshots/sb-crun-kit-1/cp-disk-1.json");
        fs::create_dir_all(dst_manifest.parent().expect("parent")).expect("mkdir");
        fs::copy(&src_manifest, &dst_manifest).expect("copy manifest");

        let mut cfg_b = CrunRuntimeConfig::new(dir.join("work-b"), &base_rootfs)
            .with_crun_bin(&mock_crun)
            .with_trusted_tenant_scope("acme")
            .with_overlayfs(false);
        cfg_b.storage = store_b;
        let mut rt_b = CrunRuntime::new(cfg_b).expect("init crun B");
        let sb_restored = SandboxId::new("sb-crun-restored").expect("sb restored");
        let restored_manifest = rt_b
            .restore_disk_snapshot(
                &sb_restored,
                "sb-crun-kit-1",
                "cp-disk-1",
                &sample_spec(),
                &pol,
            )
            .expect("restore disk snapshot on cold peer node");
        assert_eq!(restored_manifest.upperdir_digest, snap.upperdir_digest);
        assert_eq!(
            fs::read(dir.join("work-b/bundles/sb-crun-restored/rootfs/workspace/state.txt"))
                .expect("read restored file"),
            b"disk-snapshot-data"
        );
        rt_b.destroy(&sb_restored).expect("destroy restored");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn crun_archive_upload_and_cas_unpack_block_symlink_escape() {
        let dir = unique_dir("symlink-escape-bughunt");
        let rootfs = dir.join("rootfs");
        let outside = dir.join("outside");
        fs::create_dir_all(rootfs.join("workspace")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let outside_victim = outside.join("secret.txt");
        fs::write(&outside_victim, b"HOST-SECRET").unwrap();

        // Tenant inside container creates symlinks pointing outside rootfs.
        std::os::unix::fs::symlink(&outside, rootfs.join("workspace/esc")).unwrap();
        std::os::unix::fs::symlink(&outside_victim, rootfs.join("workspace/evil")).unwrap();

        let handle = CrunExecHandle {
            sandbox_id: "sb-escape".to_owned(),
            crun_bin: PathBuf::from("/bin/false"),
            state_root: dir.join("state"),
            rootfs_dir: rootfs.clone(),
            vfs_manager: None,
            active_execs: Arc::new(Mutex::new(HashMap::new())),
        };

        // Vector 10a-1: upload archive with `esc/pwned.txt` through tenant dir symlink.
        let mut tar_dir_esc = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_dir_esc);
            let mut hdr = tar::Header::new_gnu();
            let payload = b"PWNED-HOST";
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
            "archive_upload must reject tar entry escaping via dir symlink!"
        );
        assert!(
            !outside.join("pwned.txt").exists(),
            "CRITICAL ESCAPE: crun archive_upload created file outside sandbox rootfs!"
        );

        // Vector 10a-2: upload archive with `evil` overwriting host file through leaf symlink.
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
            "archive_upload must reject tar entry escaping via leaf symlink!"
        );
        assert_eq!(
            fs::read(&outside_victim).unwrap(),
            b"HOST-SECRET",
            "CRITICAL ESCAPE: crun archive_upload overwrote host file via leaf symlink!"
        );

        // Vector 10b: unpack_tar_safely with Symlink("esc" -> outside) + File("esc/cas_pwn.txt").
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
        let res3 = unpack_tar_safely(&cas_tar, &cas_dest);
        assert!(
            res3.is_err(),
            "unpack_tar_safely must reject symlink escape"
        );
        assert!(
            !outside.join("cas_pwn.txt").exists(),
            "CRITICAL ESCAPE: unpack_tar_safely wrote outside dest_dir!"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn crun_quarantined_reattach_preserves_fence_and_failed_pause_keeps_quarantine() {
        let dir = unique_dir("crun-quarantine-reattach");
        let base_rootfs = dir.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("etc")).expect("mkdir etc");
        let mock_crun = dir.join("mock-crun.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_crun,
            r#"#!/bin/sh
ROOT=""
while [ "$1" = "--root" ]; do
  ROOT="$2"
  shift 2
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
      printf '{"id":"%s","status":"%s","pid":5151}\n' "$ID" "$ST"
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

        let cfg = CrunRuntimeConfig::new(dir.join("work"), &base_rootfs)
            .with_crun_bin(&mock_crun)
            .with_trusted_tenant_scope("acme")
            .with_overlayfs(false)
            .with_network_mode(CrunNetworkMode::VethNftables)
            .with_network_backend(CrunNetworkBackend::DryRun);
        let mut rt = CrunRuntime::new(cfg.clone()).expect("init crun");
        let mut pol = SandboxPolicy::default();
        pol.labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        let sb = SandboxId::new("sb-crun-quar").expect("sb");
        rt.launch_with_policy(&sb, &sample_spec(), &pol)
            .expect("launch");

        // Explicit quarantine via fence_egress while Running.
        rt.fence_egress(&sb).expect("fence_egress");
        assert!(rt.is_egress_fenced(&sb));
        let marker = dir
            .join("work/bundles/sb-crun-quar")
            .join(crate::engine_kit::EGRESS_FENCED_MARKER_FILENAME);
        assert!(marker.is_file(), "fence_egress must persist marker");

        // Bug #24 regression: failed pause on quarantined container MUST NOT drop quarantine!
        assert!(rt.pause(&sb).is_err(), "mock crun pause fails");
        assert!(
            rt.is_egress_fenced(&sb),
            "failed pause MUST preserve explicit RunningQuarantined fence"
        );
        assert!(
            marker.is_file(),
            "failed pause MUST NOT remove egress-fenced marker for quarantined container"
        );

        // Bug #23 regression: Track A reattach MUST restore RunningQuarantined from marker!
        let _ = rt.prepare_for_upgrade();
        drop(rt);
        let mut rt2 = CrunRuntime::new(cfg).expect("restarted crun");
        let report = rt2.reattach_sandboxes_matching(|_| true).expect("reattach");
        assert_eq!(report.reattached.len(), 1);
        assert_eq!(report.reattached[0].state, SandboxState::Running);
        assert!(
            rt2.is_egress_fenced(&sb),
            "Track A reattach MUST preserve egress quarantine on Running container"
        );
        // Spurious resume on RunningQuarantined MUST NOT lift quarantine either!
        rt2.resume(&sb).expect("idempotent resume on running");
        assert!(rt2.is_egress_fenced(&sb));

        rt2.destroy(&sb).expect("destroy");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    fn crun_erofs_fscache_shares_single_lowerdir_across_containers_and_falls_back_cleanly() {
        let dir = unique_dir("erofs-fscache-e2e");
        let base_rootfs = dir.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("bin")).expect("mkdir bin");
        fs::create_dir_all(base_rootfs.join("app")).expect("mkdir app");
        fs::write(base_rootfs.join("bin/sh"), b"#!/bin/sh\n").expect("write sh");
        fs::write(
            base_rootfs.join("app/dataset.txt"),
            b"shared-erofs-payload\n",
        )
        .expect("write dataset");

        let erofs_img = dir.join("dataset.erofs");
        let packed = pack_erofs_rootfs(&base_rootfs, &erofs_img, &ErofsPackOptions::default())
            .expect("pack erofs");

        let mock_crun = dir.join("mock-crun.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_crun,
            "#!/bin/sh\nset -eu\nROOT=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  case \"$1\" in\n    --root) ROOT=\"$2\"; shift 2 ;;\n    *) break ;;\n  esac\ndone\nCMD=\"${1:-}\"\nshift || true\ncase \"$CMD\" in\n  run)\n    ID=\"\"; for a in \"$@\"; do ID=\"$a\"; done\n    mkdir -p \"$ROOT/$ID\"\n    ;;\n  delete)\n    ID=\"\"; for a in \"$@\"; do ID=\"$a\"; done\n    rm -rf \"$ROOT/$ID\"\n    ;;\n  *) exit 0 ;;\nesac\n",
        );

        // Publish EROFS artifact to CAS.
        let cfg = CrunRuntimeConfig::new(dir.join("work"), &base_rootfs)
            .with_crun_bin(&mock_crun)
            .with_trusted_tenant_scope("acme")
            .with_overlayfs(true);
        let blob_ref = cfg.storage.put_file(&erofs_img).expect("put erofs in CAS");
        assert_eq!(blob_ref.digest.as_str(), packed.sha256);

        // 1) EROFS+fscache ready: two co-located containers MUST share ONE EROFS mount!
        let mut rt = CrunRuntime::new(cfg.clone())
            .expect("init crun")
            .with_simulated_erofs_fscache(true);
        assert!(rt.erofs_fscache_capabilities().supported());

        let mut pol = SandboxPolicy::default();
        pol.labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        pol.template_erofs_digest = Some(blob_ref.digest.as_str().to_owned());

        let sb1 = SandboxId::new("sb-erofs-1").expect("sb1");
        let sb2 = SandboxId::new("sb-erofs-2").expect("sb2");
        rt.launch_with_policy(&sb1, &sample_spec(), &pol)
            .expect("launch sb1 over EROFS");
        rt.launch_with_policy(&sb2, &sample_spec(), &pol)
            .expect("launch sb2 over shared EROFS");

        let stats = rt.erofs_mount_stats();
        assert_eq!(
            stats.mounts_performed, 1,
            "must mount shared EROFS domain once"
        );
        assert_eq!(
            stats.reuses_served, 1,
            "second container must reuse shared mount"
        );
        assert_eq!(stats.active_domains, 1);

        // Both containers see the immutable EROFS payload while isolating writes.
        let h1 = rt.exec_handle(&sb1).expect("h1");
        let h2 = rt.exec_handle(&sb2).expect("h2");
        assert_eq!(
            h1.read_file("/app/dataset.txt", None).expect("read 1").data,
            b"shared-erofs-payload\n"
        );
        assert_eq!(
            h2.read_file("/app/dataset.txt", None).expect("read 2").data,
            b"shared-erofs-payload\n"
        );
        h1.write_file("/workspace/private.txt", b"only-sb1", true)
            .expect("write sb1");
        assert!(h2.read_file("/workspace/private.txt", None).is_err());

        // Portable disk-only snapshot over private upperdir/rootfs still works seamlessly!
        let snap = rt.snapshot_disk(&sb1, "cp-erofs-1").expect("snapshot disk");
        assert_ne!(snap.upperdir_digest, "");

        // Destroying sb1 keeps shared EROFS lowerdir alive for sb2!
        rt.destroy(&sb1).expect("destroy sb1");
        assert_eq!(rt.erofs_mount_stats().active_domains, 1);
        assert_eq!(rt.erofs_mount_stats().unmounts_performed, 0);
        assert_eq!(
            h2.read_file("/app/dataset.txt", None)
                .expect("sb2 still reads")
                .data,
            b"shared-erofs-payload\n"
        );

        // Destroying final container sb2 cleanly unmounts the shared EROFS domain.
        rt.destroy(&sb2).expect("destroy sb2");
        assert_eq!(rt.erofs_mount_stats().active_domains, 0);
        assert_eq!(rt.erofs_mount_stats().unmounts_performed, 1);

        // 2) Fallback when `erofs` filesystem is absent: launches cleanly via existing path
        //    with ZERO EROFS mounts attempted!
        let mut rt_fallback = CrunRuntime::new(cfg.clone())
            .expect("init fallback crun")
            .with_simulated_erofs_fscache(false);
        assert!(!rt_fallback.erofs_fscache_capabilities().supported());
        assert!(
            !rt_fallback
                .erofs_fscache_capabilities()
                .supports_local_erofs()
        );
        let sb3 = SandboxId::new("sb-erofs-fallback").expect("sb3");
        rt_fallback
            .launch_with_policy(&sb3, &sample_spec(), &pol)
            .expect("fallback launch succeeds without EROFS");
        assert_eq!(rt_fallback.erofs_mount_stats().mounts_performed, 0);
        rt_fallback.destroy(&sb3).expect("destroy sb3");

        // 3) Stock Ubuntu 24.04 kernel (`CONFIG_EROFS_FS=m`, `CONFIG_EROFS_FS_ONDEMAND` absent):
        //    Local CAS `.erofs` still mounts & shares ONE lowerdir across co-located containers!
        let mut rt_local_only = CrunRuntime::new(cfg)
            .expect("init local-only erofs crun")
            .with_simulated_local_erofs_only();
        assert!(!rt_local_only.erofs_fscache_capabilities().supported());
        assert!(
            rt_local_only
                .erofs_fscache_capabilities()
                .supports_local_erofs()
        );
        let sb4 = SandboxId::new("sb-erofs-local-1").expect("sb4");
        let sb5 = SandboxId::new("sb-erofs-local-2").expect("sb5");
        rt_local_only
            .launch_with_policy(&sb4, &sample_spec(), &pol)
            .expect("launch sb4 via local EROFS loop mount");
        rt_local_only
            .launch_with_policy(&sb5, &sample_spec(), &pol)
            .expect("launch sb5 reusing local EROFS mount");
        let local_stats = rt_local_only.erofs_mount_stats();
        assert_eq!(local_stats.mounts_performed, 1);
        assert_eq!(local_stats.reuses_served, 1);
        assert_eq!(local_stats.active_domains, 1);
        assert_eq!(
            rt_local_only
                .exec_handle(&sb4)
                .expect("h4")
                .read_file("/app/dataset.txt", None)
                .expect("read sb4")
                .data,
            b"shared-erofs-payload\n"
        );
        rt_local_only.destroy(&sb4).expect("destroy sb4");
        rt_local_only.destroy(&sb5).expect("destroy sb5");
        assert_eq!(rt_local_only.erofs_mount_stats().active_domains, 0);
        assert_eq!(rt_local_only.erofs_mount_stats().unmounts_performed, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oci_spec_wires_bounded_zram_memory_swap_max_and_degrades_cleanly_without_zram() {
        let dir = unique_dir("crun-zram-swap-max");
        let gib = 1024_u64 * 1024 * 1024;
        let mib = 1024_u64 * 1024;
        let spec_512 = SandboxSpec {
            memory_mib: 512,
            ..sample_spec()
        };

        // 1. Active host zram + AgentDensity preset (75% swap max, 80% memory.high).
        let hd_cfg = CrunRuntimeConfig::new(dir.join("hd"), dir.join("base"))
            .with_trusted_tenant_scope("acme")
            .with_host_preset(HostPreset::AgentDensity)
            .with_zram_pool_disksize_bytes(16 * gib);
        let hd_rt = CrunRuntime::new(hd_cfg.clone()).expect("init hd crun");
        let hd_mem = 512 * mib;
        let hd_high = hd_rt.platform.cgroup_memory_high_bytes(hd_mem);
        let hd_swap = hd_rt.platform.cgroup_memory_swap_max_bytes(hd_mem);
        assert_eq!(hd_swap, Some(384 * mib));
        let hd_spec = build_crun_oci_spec_json_with_options(
            "sb-crun-zram-hd",
            &spec_512,
            &SandboxPolicy::default(),
            &hd_cfg,
            None,
            &CrunSpecOverrides {
                memory_high_bytes: hd_high,
                memory_swap_max_bytes: hd_swap,
                ..CrunSpecOverrides::default()
            },
        );
        assert_eq!(hd_spec["linux"]["resources"]["memory"]["limit"], 512 * mib);
        assert_eq!(
            hd_spec["linux"]["resources"]["memory"]["swap"],
            (512 + 384) * mib
        );
        assert_eq!(
            hd_spec["linux"]["resources"]["unified"]["memory.swap.max"],
            (384 * mib).to_string()
        );
        assert!(hd_spec["linux"]["resources"]["unified"]["memory.high"].is_string());

        // 2. Runaway sandbox (8 GiB on 8 GiB zram pool) is capped at 25% of host pool (2 GiB).
        let runaway_cfg = CrunRuntimeConfig::new(dir.join("runaway"), dir.join("base"))
            .with_trusted_tenant_scope("acme")
            .with_host_preset(HostPreset::AgentDensity)
            .with_zram_pool_disksize_bytes(8 * gib);
        let runaway_rt = CrunRuntime::new(runaway_cfg).expect("init runaway crun");
        assert_eq!(
            runaway_rt.platform.cgroup_memory_swap_max_bytes(8 * gib),
            Some(2 * gib)
        );

        // 3. CiDedicated preset with active zram forces memory.swap.max = 0 (swap == limit).
        let ci_cfg = CrunRuntimeConfig::new(dir.join("ci"), dir.join("base"))
            .with_trusted_tenant_scope("acme")
            .with_host_preset(HostPreset::CiDedicated)
            .with_zram_pool_disksize_bytes(16 * gib);
        let ci_rt = CrunRuntime::new(ci_cfg.clone()).expect("init ci crun");
        let ci_swap = ci_rt.platform.cgroup_memory_swap_max_bytes(hd_mem);
        assert_eq!(ci_swap, Some(0));
        let ci_spec = build_crun_oci_spec_json_with_options(
            "sb-crun-zram-ci",
            &spec_512,
            &SandboxPolicy::default(),
            &ci_cfg,
            None,
            &CrunSpecOverrides {
                memory_swap_max_bytes: ci_swap,
                ..CrunSpecOverrides::default()
            },
        );
        assert_eq!(ci_spec["linux"]["resources"]["memory"]["swap"], 512 * mib);
        assert_eq!(
            ci_spec["linux"]["resources"]["unified"]["memory.swap.max"],
            "0"
        );

        // 4. Host without zram (disksize == 0) degrades cleanly: swap fields omitted.
        let no_zram_cfg = CrunRuntimeConfig::new(dir.join("nozram"), dir.join("base"))
            .with_trusted_tenant_scope("acme")
            .with_host_preset(HostPreset::AgentDensity)
            .with_zram_pool_disksize_bytes(0);
        let no_zram_rt = CrunRuntime::new(no_zram_cfg.clone()).expect("init no-zram crun");
        assert_eq!(
            no_zram_rt.platform.cgroup_memory_swap_max_bytes(hd_mem),
            None
        );
        let no_zram_spec = build_crun_oci_spec_json_with_options(
            "sb-crun-nozram",
            &spec_512,
            &SandboxPolicy::default(),
            &no_zram_cfg,
            None,
            &CrunSpecOverrides {
                memory_swap_max_bytes: None,
                ..CrunSpecOverrides::default()
            },
        );
        assert!(no_zram_spec["linux"]["resources"]["memory"]["swap"].is_null());
        assert!(no_zram_spec["linux"]["resources"]["unified"]["memory.swap.max"].is_null());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crun_nvidia_gpu_passthrough_enforces_trusted_boundary_and_wires_devices_and_mps() {
        let dir = std::env::temp_dir().join(format!("mabox-crun-gpu-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // 1. Untrusted cloud crun node (no trusted_tenant_scope / allow_trusted_internal_cluster / local_dev)
        //    must fail closed on GPU passthrough even if capacity_gpus > 0.
        let untrusted_cfg = CrunRuntimeConfig::new(dir.join("untrusted"), dir.join("base"))
            .with_gpus(1, vec!["0".to_owned()])
            .with_gpu_vram_mib(80_000);
        assert!(!untrusted_cfg.permits_gpu_passthrough());
        let untrusted_rt = CrunRuntime::new(untrusted_cfg.clone()).expect("init untrusted");
        let gpu_policy = SandboxPolicy {
            gpu_count: 1,
            gpu_vram_mib: Some(20_000),
            gpu_mps: true,
            ..SandboxPolicy::default()
        };
        assert!(untrusted_rt.allocate_crun_gpus(&gpu_policy).is_err());

        // 2. Trusted single-tenant crun node permits GPU passthrough, fractional co-location,
        //    and injects NVIDIA devices + CUDA_MPS env/mount into OCI config.json.
        let trusted_cfg = CrunRuntimeConfig::new(dir.join("trusted"), dir.join("base"))
            .with_trusted_tenant_scope("acme")
            .with_gpus(1, vec!["0".to_owned()])
            .with_gpu_vram_mib(80_000)
            .with_cuda_mps_pipe_directory("/tmp/nvidia-mps");
        assert!(trusted_cfg.permits_gpu_passthrough());
        let trusted_rt = CrunRuntime::new(trusted_cfg.clone()).expect("init trusted");

        let g1 = trusted_rt.allocate_crun_gpus(&gpu_policy).expect("alloc 1");
        let g2 = trusted_rt.allocate_crun_gpus(&gpu_policy).expect("alloc 2");
        assert_eq!(g1, vec!["0".to_owned()]);
        assert_eq!(g2, vec!["0".to_owned()]);

        let spec = SandboxSpec {
            image_ref: "nvcr.io/nvidia/vllm:latest".to_owned(),
            vcpu_count: 2,
            memory_mib: 2_048,
            hard_ttl: Some(Duration::from_secs(60)),
            lease_ttl: Some(Duration::from_secs(30)),
            renewal_window: Duration::from_secs(5),
        };
        let oci = build_crun_oci_spec_json_with_options(
            "sb-crun-gpu",
            &spec,
            &gpu_policy,
            &trusted_cfg,
            None,
            &CrunSpecOverrides {
                allocated_gpus: g1.clone(),
                nvidia_uvm_major: 508,
                ..CrunSpecOverrides::default()
            },
        );
        let envs = oci["process"]["env"].as_array().expect("env");
        assert!(envs.iter().any(|v| v == "NVIDIA_VISIBLE_DEVICES=0"));
        assert!(
            envs.iter()
                .any(|v| v == "CUDA_MPS_PIPE_DIRECTORY=/tmp/nvidia-mps")
        );
        assert!(
            envs.iter()
                .any(|v| v == "CUDA_MPS_ACTIVE_THREAD_PERCENTAGE=25")
        );
        let devs = oci["linux"]["devices"].as_array().expect("linux.devices");
        assert!(
            devs.iter()
                .any(|d| d["path"] == "/dev/nvidiactl" && d["major"] == 195 && d["minor"] == 255)
        );
        assert!(
            devs.iter()
                .any(|d| d["path"] == "/dev/nvidia0" && d["major"] == 195 && d["minor"] == 0)
        );
        assert!(
            devs.iter()
                .any(|d| d["path"] == "/dev/nvidia-uvm" && d["major"] == 508 && d["minor"] == 0)
        );
        assert!(
            devs.iter().any(|d| d["path"] == "/dev/nvidia-uvm-tools"
                && d["major"] == 508
                && d["minor"] == 1)
        );

        trusted_rt.release_crun_gpus(&g1, gpu_policy.gpu_vram_mib);
        trusted_rt.release_crun_gpus(&g2, gpu_policy.gpu_vram_mib);
        let whole_policy = SandboxPolicy {
            gpu_count: 1,
            ..SandboxPolicy::default()
        };
        let g3 = trusted_rt
            .allocate_crun_gpus(&whole_policy)
            .expect("whole GPU available after fractional release");
        assert_eq!(g3, vec!["0".to_owned()]);
        trusted_rt.release_crun_gpus(&g3, None);

        // 2-GPU pool stops after picking exactly 1 GPU for fractional gpu_count=1.
        let two_gpu_cfg = CrunRuntimeConfig::new(dir.join("trusted2"), dir.join("base"))
            .with_trusted_tenant_scope("acme")
            .with_gpus(2, vec!["0".to_owned(), "1".to_owned()])
            .with_gpu_vram_mib(80_000);
        let two_gpu_rt = CrunRuntime::new(two_gpu_cfg).expect("init 2-gpu");
        let picked_one = two_gpu_rt
            .allocate_crun_gpus(&gpu_policy)
            .expect("pick 1 of 2");
        assert_eq!(picked_one.len(), 1);
        two_gpu_rt.release_crun_gpus(&picked_one, gpu_policy.gpu_vram_mib);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn crun_nvidia_gpu_passthrough_fallback_uvm_major_and_untrusted_oci_fail_closed() {
        let dir =
            std::env::temp_dir().join(format!("mabox-crun-gpu-fallback-{}", std::process::id()));
        let untrusted_cfg = CrunRuntimeConfig::new(dir.join("untrusted"), dir.join("base"))
            .with_gpus(1, vec!["0".to_owned()])
            .with_gpu_vram_mib(80_000);
        let mut local_dev_cfg = untrusted_cfg.clone();
        local_dev_cfg.local_dev = true;
        assert!(local_dev_cfg.permits_gpu_passthrough());
        let mut internal_cfg = untrusted_cfg.clone();
        internal_cfg.allow_trusted_internal_cluster = true;
        assert!(internal_cfg.permits_gpu_passthrough());
        assert_eq!(
            CrunRuntimeConfig::new(dir.join("uuid"), dir.join("base"))
                .with_gpus(1, vec!["GPU-uuid-0".to_owned()])
                .effective_gpu_devices(),
            vec!["GPU-uuid-0".to_owned()]
        );
        assert_eq!(
            CrunRuntimeConfig::new(dir.join("auto"), dir.join("base"))
                .with_gpus(2, Vec::new())
                .effective_gpu_devices(),
            vec!["0".to_owned(), "1".to_owned()]
        );
        let trusted_cfg = CrunRuntimeConfig::new(dir.join("trusted"), dir.join("base"))
            .with_trusted_tenant_scope("acme")
            .with_gpus(1, vec!["0".to_owned()])
            .with_gpu_vram_mib(80_000);
        let gpu_policy = SandboxPolicy {
            gpu_count: 1,
            gpu_vram_mib: Some(20_000),
            gpu_mps: true,
            ..SandboxPolicy::default()
        };
        let spec = SandboxSpec {
            image_ref: "nvcr.io/nvidia/vllm:latest".to_owned(),
            vcpu_count: 2,
            memory_mib: 2_048,
            hard_ttl: Some(Duration::from_secs(60)),
            lease_ttl: Some(Duration::from_secs(30)),
            renewal_window: Duration::from_secs(5),
        };
        let fallback_oci = build_crun_oci_spec_json_with_options(
            "sb-crun-gpu-fallback",
            &spec,
            &gpu_policy,
            &trusted_cfg,
            None,
            &CrunSpecOverrides {
                allocated_gpus: vec!["0".to_owned()],
                nvidia_uvm_major: 0,
                ..CrunSpecOverrides::default()
            },
        );
        let fallback_devs = fallback_oci["linux"]["devices"].as_array().expect("devs");
        assert!(
            fallback_devs
                .iter()
                .any(|d| d["path"] == "/dev/nvidia-uvm" && d["major"] == 236 && d["minor"] == 0)
        );
        let fallback_envs = fallback_oci["process"]["env"].as_array().expect("env");
        assert!(
            fallback_envs
                .iter()
                .any(|v| v == "CUDA_MPS_PIPE_DIRECTORY=/tmp/nvidia-mps")
        );
        let fallback_mounts = fallback_oci["mounts"].as_array().expect("mounts");
        assert!(
            fallback_mounts
                .iter()
                .any(|m| m["destination"] == "/tmp/nvidia-mps")
        );
        let fallback_res_devs = fallback_oci["linux"]["resources"]["devices"]
            .as_array()
            .expect("linux.resources.devices");
        assert!(
            fallback_res_devs
                .iter()
                .any(|d| d["major"] == 236 && d["minor"] == 0)
        );
        let untrusted_oci = build_crun_oci_spec_json_with_options(
            "sb-crun-gpu-untrusted",
            &spec,
            &gpu_policy,
            &untrusted_cfg,
            None,
            &CrunSpecOverrides {
                allocated_gpus: vec!["0".to_owned()],
                nvidia_uvm_major: 508,
                ..CrunSpecOverrides::default()
            },
        );
        let untrusted_envs = untrusted_oci["process"]["env"].as_array().expect("env");
        assert!(!untrusted_envs.iter().any(|v| {
            v.as_str()
                .unwrap_or("")
                .starts_with("NVIDIA_VISIBLE_DEVICES=")
        }));
        let untrusted_mounts = untrusted_oci["mounts"].as_array().expect("mounts");
        assert!(
            !untrusted_mounts
                .iter()
                .any(|m| m["destination"] == "/tmp/nvidia-mps")
        );
        assert!(untrusted_oci["linux"]["resources"]["devices"].is_null());

        // launch_with_policy enforces fail-closed GPU passthrough boundary before touching bundles:
        // a trusted node with capacity_gpus == 0 passes tenant auth yet rejects GPU requests with UnsupportedOperation.
        let trusted_no_gpu_cfg = CrunRuntimeConfig::new(dir.join("no-gpu"), dir.join("base"))
            .with_trusted_tenant_scope("acme");
        let mut trusted_gpu_policy = gpu_policy;
        trusted_gpu_policy
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        let mut no_gpu_rt = CrunRuntime::new(trusted_no_gpu_cfg).expect("init no-gpu");
        let deny_err = no_gpu_rt
            .launch_with_policy(
                &SandboxId::new("sb-crun-gpu-deny").expect("id"),
                &spec,
                &trusted_gpu_policy,
            )
            .expect_err("trusted crun node with 0 GPUs must fail closed with UnsupportedOperation");
        assert!(
            matches!(deny_err, CrunRuntimeError::UnsupportedOperation(_)),
            "unexpected error: {deny_err:?}"
        );

        let mut trusted_rt = CrunRuntime::new(trusted_cfg).expect("init trusted");
        let zero_vram_policy = SandboxPolicy {
            gpu_count: 1,
            gpu_vram_mib: Some(0),
            ..SandboxPolicy::default()
        };
        assert!(trusted_rt.allocate_crun_gpus(&zero_vram_policy).is_err());
        let oversized_vram_policy = SandboxPolicy {
            gpu_count: 1,
            gpu_vram_mib: Some(90_000),
            ..SandboxPolicy::default()
        };
        assert!(
            trusted_rt
                .allocate_crun_gpus(&oversized_vram_policy)
                .is_err()
        );
        let trusted_res = trusted_rt.launch_with_policy(
            &SandboxId::new("sb-crun-gpu-allow").expect("id"),
            &spec,
            &trusted_gpu_policy,
        );
        assert!(!matches!(
            trusted_res,
            Err(CrunRuntimeError::UnsupportedOperation(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crun_gpu_env_overrides_parses_devices_vram_mps_and_shared_allocator() {
        let dir = std::env::temp_dir().join(format!("mabox-crun-gpu-env-{}", std::process::id()));
        let shared = Arc::new(Mutex::new(BTreeSet::new()));
        let cfg = CrunRuntimeConfig::new(dir.join("w1"), dir.join("b1")).with_gpu_env_overrides(
            Some("2"),
            Some(" GPU-0 , , GPU-1 "),
            Some("0"),
            81_920,
            Some(std::ffi::OsStr::new("/var/run/mps")),
            Some(Arc::clone(&shared)),
        );
        assert_eq!(cfg.capacity_gpus, 2);
        assert_eq!(
            cfg.gpu_devices,
            vec!["GPU-0".to_owned(), "GPU-1".to_owned()]
        );
        assert_eq!(cfg.gpu_vram_mib, 81_920);
        assert_eq!(
            cfg.cuda_mps_pipe_directory.as_deref(),
            Some(Path::new("/var/run/mps"))
        );
        assert!(cfg.shared_allocated_gpus.is_some());

        let cfg_override_vram = CrunRuntimeConfig::new(dir.join("w2"), dir.join("b2"))
            .with_gpu_env_overrides(
                Some("1"),
                None,
                Some("40960"),
                81_920,
                Some(std::ffi::OsStr::new("")),
                None,
            );
        assert_eq!(cfg_override_vram.capacity_gpus, 1);
        assert_eq!(cfg_override_vram.gpu_vram_mib, 40_960);
        assert!(cfg_override_vram.cuda_mps_pipe_directory.is_none());

        let cfg_zero = CrunRuntimeConfig::new(dir.join("w3"), dir.join("b3"))
            .with_gpu_env_overrides(Some("0"), Some("0"), Some("40960"), 81_920, None, None);
        assert_eq!(cfg_zero.capacity_gpus, 0);
        assert_eq!(cfg_zero.gpu_vram_mib, 0);

        let host_caps = probe_crun_capabilities();
        assert!(host_caps.supported || host_caps.detail.is_some());
        assert_eq!(host_caps.rdma_available, !host_caps.rdma_devices.is_empty());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn crun_rdma_sysfs_probe_and_hpc_env_overrides() {
        let tmp_dir =
            std::env::temp_dir().join(format!("mabox-crun-rdma-probe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let sysfs = tmp_dir.as_path();
        fs::create_dir_all(sysfs.join("class/infiniband_verbs/uverbs1")).expect("uverbs1");
        fs::write(
            sysfs.join("class/infiniband_verbs/uverbs1/dev"),
            "231:193\n",
        )
        .expect("dev1");
        fs::create_dir_all(sysfs.join("class/infiniband_verbs/uverbs0")).expect("uverbs0");
        fs::write(
            sysfs.join("class/infiniband_verbs/uverbs0/dev"),
            "231:192\n",
        )
        .expect("dev0");
        fs::create_dir_all(sysfs.join("class/infiniband_verbs/not_uverbs")).expect("ignored");
        fs::write(
            sysfs.join("class/infiniband_verbs/not_uverbs/dev"),
            "231:199\n",
        )
        .expect("dev ignored");
        fs::create_dir_all(sysfs.join("class/infiniband_verbs/uverbs2")).expect("uverbs2");
        fs::write(sysfs.join("class/infiniband_verbs/uverbs2/dev"), "bad\n").expect("dev bad");
        fs::create_dir_all(sysfs.join("class/misc/rdma_cm")).expect("rdma_cm");
        fs::write(sysfs.join("class/misc/rdma_cm/dev"), "10:59\n").expect("cm dev");

        let devices = probe_rdma_devices_from_sysfs(sysfs);
        assert_eq!(
            devices,
            vec![
                RdmaCharDevice {
                    path: "/dev/infiniband/rdma_cm".to_owned(),
                    major: 10,
                    minor: 59,
                },
                RdmaCharDevice {
                    path: "/dev/infiniband/uverbs0".to_owned(),
                    major: 231,
                    minor: 192,
                },
                RdmaCharDevice {
                    path: "/dev/infiniband/uverbs1".to_owned(),
                    major: 231,
                    minor: 193,
                },
            ]
        );

        let cfg = CrunRuntimeConfig::new(sysfs.join("w1"), sysfs.join("b1"))
            .with_hpc_env_overrides(
                None,
                &devices,
                Some("68719476736"),
                Some("1048576"),
                Some("65536"),
                Some("true"),
                Some("yes"),
                Some(" nvidia.com/gpu=all , , nvidia.com/mig=0 "),
            );
        assert!(cfg.enable_rdma);
        assert_eq!(cfg.rdma_devices.len(), 3);
        assert_eq!(cfg.default_shm_size_bytes, Some(68_719_476_736));
        assert_eq!(cfg.default_rlimit_nofile, Some(1_048_576));
        assert_eq!(cfg.pids_limit, 65_536);
        assert!(cfg.allow_tmp_exec);
        assert!(cfg.omit_cfs_cpu_quota);
        assert_eq!(
            cfg.nvidia_cdi_device_specs,
            vec![
                "nvidia.com/gpu=all".to_owned(),
                "nvidia.com/mig=0".to_owned()
            ]
        );

        // Explicit false disables RDMA; zero/too-small numeric limits are ignored.
        let cfg_off = CrunRuntimeConfig::new(sysfs.join("w2"), sysfs.join("b2"))
            .with_hpc_env_overrides(
                Some("false"),
                &devices,
                Some("0"),
                Some("0"),
                Some("16"),
                Some("off"),
                Some("0"),
                None,
            );
        assert!(!cfg_off.enable_rdma);
        assert_eq!(cfg_off.rdma_devices.len(), 0);
        assert_eq!(cfg_off.default_shm_size_bytes, None);
        assert_eq!(cfg_off.default_rlimit_nofile, None);
        assert_eq!(cfg_off.pids_limit, DEFAULT_PIDS_LIMIT);
        assert!(!cfg_off.allow_tmp_exec);
        assert!(!cfg_off.omit_cfs_cpu_quota);

        // Fail-closed RDMA permission posture checks.
        let mut untrusted = cfg;
        assert!(!untrusted.permits_rdma_passthrough());
        untrusted.trusted_tenant_scope = Some("acme".to_owned());
        assert!(untrusted.permits_rdma_passthrough());
        untrusted.trusted_tenant_scope = None;
        untrusted.allow_trusted_internal_cluster = true;
        assert!(untrusted.permits_rdma_passthrough());
        untrusted.allow_trusted_internal_cluster = false;
        untrusted.local_dev = true;
        assert!(untrusted.permits_rdma_passthrough());
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn crun_oci_spec_supports_gpu_cdi_rdma_shm_hpc_limits_numa_and_cfs_omission() {
        let tmp_dir =
            std::env::temp_dir().join(format!("mabox-crun-rdma-spec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let rdma_devs = vec![
            RdmaCharDevice {
                path: "/dev/infiniband/uverbs0".to_owned(),
                major: 231,
                minor: 192,
            },
            RdmaCharDevice {
                path: "/dev/infiniband/rdma_cm".to_owned(),
                major: 10,
                minor: 59,
            },
        ];
        let mut cfg = CrunRuntimeConfig::new(tmp_dir.join("w"), tmp_dir.join("b"))
            .with_gpus(2, vec!["0".to_owned(), "1".to_owned()])
            .with_rdma_devices(rdma_devs.clone());
        cfg.trusted_tenant_scope = Some("acme".to_owned());
        cfg.nvidia_cdi_device_specs = vec!["nvidia.com/gpu=0".to_owned()];

        let mut spec = sample_spec();
        spec.image_ref = "vllm:latest".to_owned();
        spec.vcpu_count = 8;
        spec.memory_mib = 65_536;
        let mut policy = SandboxPolicy {
            gpu_count: 1,
            shm_size_bytes: Some(32 * 1024 * 1024 * 1024),
            rlimit_nofile: Some(1_048_576),
            pids_limit: Some(65_536),
            allow_tmp_exec: true,
            omit_cfs_cpu_quota: true,
            ..SandboxPolicy::default()
        };
        policy.isolation.min_class = mabox_core::IsolationClass::Container;
        policy.isolation.required_capabilities = vec![
            RuntimeCapability::GpuNvidia,
            RuntimeCapability::RdmaPassthrough,
        ];

        let overrides = CrunSpecOverrides {
            allocated_gpus: vec!["0".to_owned()],
            nvidia_uvm_major: 237,
            rdma_devices: rdma_devs.clone(),
            cpuset_cpus: Some("0-31".to_owned()),
            cpuset_mems: Some("0".to_owned()),
            ..CrunSpecOverrides::default()
        };
        let oci = build_crun_oci_spec_json_with_options(
            "sb-hpc-rdma",
            &spec,
            &policy,
            &cfg,
            None,
            &overrides,
        );

        // GPU/CDI + RDMA devices present.
        let envs: Vec<&str> = oci["process"]["env"]
            .as_array()
            .expect("env")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(envs.contains(&"NVIDIA_CDI_DEVICE_SPECS=nvidia.com/gpu=0"));
        let dev_paths: Vec<&str> = oci["linux"]["devices"]
            .as_array()
            .expect("devices")
            .iter()
            .filter_map(|d| d["path"].as_str())
            .collect();
        assert!(dev_paths.contains(&"/dev/nvidia-modeset"));
        assert!(dev_paths.contains(&"/dev/infiniband/uverbs0"));
        assert!(dev_paths.contains(&"/dev/infiniband/rdma_cm"));

        // CAP_IPC_LOCK + RLIMIT_NOFILE + RLIMIT_MEMLOCK(u64::MAX).
        let cap_bounding: Vec<&str> = oci["process"]["capabilities"]["bounding"]
            .as_array()
            .expect("caps")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(cap_bounding, vec!["CAP_IPC_LOCK"]);
        let rlimits = oci["process"]["rlimits"].as_array().expect("rlimits");
        assert!(
            rlimits
                .iter()
                .any(|r| r["type"] == "RLIMIT_NOFILE" && r["hard"] == 1_048_576)
        );
        assert!(
            rlimits
                .iter()
                .any(|r| r["type"] == "RLIMIT_MEMLOCK" && r["hard"] == u64::MAX)
        );

        // /dev/shm tmpfs + executable /tmp + pids.limit=65536.
        let mounts = oci["mounts"].as_array().expect("mounts");
        assert!(mounts.iter().any(|m| {
            m["destination"] == "/dev/shm"
                && m["options"]
                    .as_array()
                    .is_some_and(|opts| opts.iter().any(|o| o == "size=34359738368"))
        }));
        let tmp_mount = mounts
            .iter()
            .find(|m| m["destination"] == "/tmp")
            .expect("/tmp mount");
        assert!(
            !tmp_mount["options"]
                .as_array()
                .expect("opts")
                .iter()
                .any(|o| o == "noexec")
        );
        assert_eq!(oci["linux"]["resources"]["pids"]["limit"], 65_536);

        // Dedicated-pool CFS quota omitted while NUMA cpus/mems preserved.
        let cpu = &oci["linux"]["resources"]["cpu"];
        assert!(cpu.get("quota").is_none());
        assert!(cpu.get("period").is_none());
        assert_eq!(cpu["cpus"], "0-31");
        assert_eq!(cpu["mems"], "0");

        // Verify all trusted_posture branches independently (cluster, local_dev, and untrusted fail-closed).
        let mut cluster_cfg = cfg.clone();
        cluster_cfg.trusted_tenant_scope = None;
        cluster_cfg.allow_trusted_internal_cluster = true;
        cluster_cfg.local_dev = false;
        let oci_cluster = build_crun_oci_spec_json_with_options(
            "sb-hpc-cluster",
            &spec,
            &policy,
            &cluster_cfg,
            None,
            &overrides,
        );
        assert!(
            oci_cluster["linux"]["resources"]["cpu"]
                .get("quota")
                .is_none()
        );

        let mut local_cfg = cfg.clone();
        local_cfg.trusted_tenant_scope = None;
        local_cfg.allow_trusted_internal_cluster = false;
        local_cfg.local_dev = true;
        let oci_local = build_crun_oci_spec_json_with_options(
            "sb-hpc-local",
            &spec,
            &policy,
            &local_cfg,
            None,
            &overrides,
        );
        assert!(
            oci_local["linux"]["resources"]["cpu"]
                .get("quota")
                .is_none()
        );

        let mut untrusted_quota_cfg = cfg.clone();
        untrusted_quota_cfg.trusted_tenant_scope = None;
        untrusted_quota_cfg.allow_trusted_internal_cluster = false;
        untrusted_quota_cfg.local_dev = false;
        let oci_untrusted = build_crun_oci_spec_json_with_options(
            "sb-hpc-untrusted",
            &spec,
            &policy,
            &untrusted_quota_cfg,
            None,
            &overrides,
        );
        assert!(
            oci_untrusted["linux"]["resources"]["cpu"]
                .get("quota")
                .is_some()
        );
        // Untrusted node must ALSO fail-closed on RDMA passthrough even if overrides carry devices.
        assert_eq!(
            oci_untrusted["process"]["capabilities"]["bounding"]
                .as_array()
                .expect("caps")
                .len(),
            0
        );
        // Policy without RdmaPassthrough capability must NOT get CAP_IPC_LOCK even on RDMA node.
        let mut policy_no_rdma_cap = policy.clone();
        policy_no_rdma_cap.isolation.required_capabilities = vec![RuntimeCapability::GpuNvidia];
        let oci_no_rdma_cap = build_crun_oci_spec_json_with_options(
            "sb-no-rdma-cap",
            &spec,
            &policy_no_rdma_cap,
            &cfg,
            None,
            &overrides,
        );
        assert_eq!(
            oci_no_rdma_cap["process"]["capabilities"]["bounding"]
                .as_array()
                .expect("caps")
                .len(),
            0
        );
        // Empty overrides.rdma_devices must NOT grant CAP_IPC_LOCK even when cfg & policy allow RDMA.
        let mut overrides_no_rdma_devs = overrides;
        overrides_no_rdma_devs.rdma_devices.clear();
        let oci_no_rdma_devs = build_crun_oci_spec_json_with_options(
            "sb-no-rdma-devs",
            &spec,
            &policy,
            &cfg,
            None,
            &overrides_no_rdma_devs,
        );
        assert_eq!(
            oci_no_rdma_devs["process"]["capabilities"]["bounding"]
                .as_array()
                .expect("caps")
                .len(),
            0
        );

        // RDMA without SR-IOV netns shares host netns (no network namespace entry).
        let namespaces = oci["linux"]["namespaces"].as_array().expect("ns");
        assert!(!namespaces.iter().any(|ns| ns["type"] == "network"));

        // RDMA-only (no GPU) still emits default-deny resource_devices rule + respects SR-IOV netns.
        let rdma_only_overrides = CrunSpecOverrides {
            rdma_devices: rdma_devs,
            netns_path: Some(PathBuf::from("/var/run/netns/sriov-vf0")),
            ..CrunSpecOverrides::default()
        };
        let oci_sriov = build_crun_oci_spec_json_with_options(
            "sb-rdma-sriov",
            &spec,
            &policy,
            &cfg,
            None,
            &rdma_only_overrides,
        );
        assert_eq!(
            oci_sriov["linux"]["resources"]["devices"][0]["allow"],
            false
        );
        assert!(
            oci_sriov["linux"]["namespaces"]
                .as_array()
                .expect("ns")
                .iter()
                .any(|ns| ns["type"] == "network" && ns["path"] == "/var/run/netns/sriov-vf0")
        );

        // Fail-closed runtime launch guards: RDMA + GpuMemoryCheckpoint rejected, untrusted RDMA rejected.
        let mut untrusted_cfg = CrunRuntimeConfig::new(tmp_dir.join("wu"), tmp_dir.join("bu"));
        untrusted_cfg.trusted_tenant_scope = Some("acme".to_owned());
        let mut rt = CrunRuntime::new(untrusted_cfg).expect("rt");
        let mut policy_rdma = SandboxPolicy::default();
        policy_rdma
            .labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        policy_rdma.isolation.min_class = mabox_core::IsolationClass::Container;
        policy_rdma.isolation.required_capabilities = vec![RuntimeCapability::RdmaPassthrough];
        assert!(matches!(
            rt.launch_with_policy(
                &SandboxId::new("sb-no-rdma").expect("id"),
                &spec,
                &policy_rdma,
            ),
            Err(CrunRuntimeError::UnsupportedOperation(_))
        ));

        let mut rt_rdma = CrunRuntime::new(cfg).expect("rt_rdma");
        let mut policy_conflict = policy_rdma;
        policy_conflict
            .isolation
            .required_capabilities
            .push(RuntimeCapability::GpuMemoryCheckpoint);
        assert!(matches!(
            rt_rdma.launch_with_policy(
                &SandboxId::new("sb-rdma-ckpt-conflict").expect("id"),
                &spec,
                &policy_conflict,
            ),
            Err(CrunRuntimeError::UnsupportedOperation(_))
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[cfg(unix)]
    #[test]
    fn issue_293_crun_linux_515_erofs_loopback_and_warm_cache_eviction_recovery() {
        use mabox_storage::{FilesystemObjectStore, LayerStoreConfig, ObjectArtifactBackend};

        let dir = unique_dir("issue-293-linux515-erofs");
        let base_rootfs = dir.join("base-rootfs");
        fs::create_dir_all(base_rootfs.join("bin")).expect("mkdir bin");
        fs::create_dir_all(base_rootfs.join("app")).expect("mkdir app");
        fs::write(base_rootfs.join("bin/sh"), b"#!/bin/sh\n").expect("write sh");
        fs::write(base_rootfs.join("app/hello.txt"), b"ubuntu-2204-loopback\n")
            .expect("write hello");

        let erofs_img = dir.join("ubuntu22.erofs");
        let packed = pack_erofs_rootfs(&base_rootfs, &erofs_img, &ErofsPackOptions::default())
            .expect("pack erofs");

        let mock_crun = dir.join("mock-crun.sh");
        crate::test_script_util::write_executable_test_script(
            &mock_crun,
            "#!/bin/sh\nset -eu\nROOT=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  case \"$1\" in\n    --root) ROOT=\"$2\"; shift 2 ;;\n    *) break ;;\n  esac\ndone\nCMD=\"${1:-}\"\nshift || true\ncase \"$CMD\" in\n  run)\n    ID=\"\"; for a in \"$@\"; do ID=\"$a\"; done\n    mkdir -p \"$ROOT/$ID\"\n    ;;\n  delete)\n    ID=\"\"; for a in \"$@\"; do ID=\"$a\"; done\n    rm -rf \"$ROOT/$ID\"\n    ;;\n  *) exit 0 ;;\nesac\n",
        );

        let remote: Arc<dyn mabox_storage::ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(dir.join("storage/objects")),
        ));
        let storage = LayerStore::with_backend(
            dir.join("storage"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        )
        .with_rootfs_chunk_min_bytes(4096);
        let blob_ref = storage.put_file(&erofs_img).expect("put erofs");
        assert_eq!(blob_ref.digest.as_str(), packed.sha256);
        let _ = storage
            .build_and_publish_rootfs_chunk_index(&blob_ref.digest)
            .expect("publish chunk index");

        // Simulate warm-cache eviction of objects/sha256 while objects/blobs/sha256 remains.
        let local_obj = storage
            .local_object_path(&blob_ref.digest)
            .expect("local erofs");
        fs::remove_file(&local_obj).expect("evict local object");
        let _ = fs::remove_dir_all(dir.join("storage/cache/hot"));
        let _ = fs::remove_dir_all(dir.join("storage/cache/warm"));
        assert!(storage.local_object_path(&blob_ref.digest).is_none());

        let mut cfg = CrunRuntimeConfig::new(dir.join("work"), &base_rootfs)
            .with_crun_bin(&mock_crun)
            .with_trusted_tenant_scope("acme")
            .with_overlayfs(true);
        cfg.storage = storage;

        let mut rt = CrunRuntime::new(cfg)
            .expect("init crun")
            .with_simulated_linux_515_erofs_loopback();
        assert!(!rt.erofs_fscache_capabilities().supported());
        assert!(rt.erofs_fscache_capabilities().supports_local_erofs());
        assert_eq!(
            rt.rootfs_storage_mode(),
            CrunRootfsStorageMode::ErofsLoopbackOverlay
        );
        assert_eq!(
            rt.rootfs_storage_mode().as_str(),
            "erofs-loopback+overlayfs"
        );

        let mut pol = SandboxPolicy::default();
        pol.labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        pol.template_erofs_digest = Some(blob_ref.digest.as_str().to_owned());

        let sb1 = SandboxId::new("sb-515-1").expect("sb1");
        let sb2 = SandboxId::new("sb-515-2").expect("sb2");
        rt.launch_with_policy(&sb1, &sample_spec(), &pol)
            .expect("launch sb1 on Linux 5.15 EROFS loopback after eviction");
        rt.launch_with_policy(&sb2, &sample_spec(), &pol)
            .expect("launch sb2 sharing Linux 5.15 EROFS loopback lowerdir");
        let stats = rt.erofs_mount_stats();
        assert_eq!(stats.mounts_performed, 1);
        assert_eq!(stats.reuses_served, 1);
        assert_eq!(
            rt.exec_handle(&sb1)
                .expect("h1")
                .read_file("/app/hello.txt", None)
                .expect("read hello")
                .data,
            b"ubuntu-2204-loopback\n"
        );
        rt.destroy(&sb1).expect("destroy sb1");
        rt.destroy(&sb2).expect("destroy sb2");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue_293_pinned_crun_constants_match_runtime_deps_toml() {
        let toml_text = include_str!("../../../runtime-deps.toml");
        let lookup = |section: &str, key: &str| -> String {
            let mut in_sec = false;
            for line in toml_text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if trimmed.starts_with('[') && trimmed.ends_with(']') {
                    in_sec = &trimmed[1..trimmed.len() - 1] == section;
                    continue;
                }
                if in_sec
                    && let Some((k, v)) = trimmed.split_once('=')
                    && k.trim() == key
                {
                    return v.trim().trim_matches('"').to_owned();
                }
            }
            panic!("missing {section}.{key} in runtime-deps.toml");
        };

        assert_eq!(lookup("crun", "version"), PINNED_CRUN_VERSION);
        assert_eq!(lookup("crun", "min_supported"), PINNED_CRUN_MIN_SUPPORTED);
        assert_eq!(lookup("crun", "sha256_x86_64"), PINNED_CRUN_SHA256_X86_64);
        assert_eq!(lookup("crun", "sha256_aarch64"), PINNED_CRUN_SHA256_AARCH64);
        assert_eq!(
            pinned_crun_download_url("x86_64").as_deref(),
            Some("https://github.com/containers/crun/releases/download/1.32/crun-1.32-linux-amd64")
        );
        assert_eq!(
            pinned_crun_download_url("aarch64").as_deref(),
            Some("https://github.com/containers/crun/releases/download/1.32/crun-1.32-linux-arm64")
        );
        assert_eq!(
            pinned_crun_sha256("x86_64"),
            Some(PINNED_CRUN_SHA256_X86_64)
        );
        assert_eq!(
            pinned_crun_sha256("aarch64"),
            Some(PINNED_CRUN_SHA256_AARCH64)
        );
        assert!(pinned_crun_download_url("riscv64").is_none());
    }

    #[test]
    fn load_cached_oci_erofs_backing_requires_complete_marker_and_valid_erofs() {
        let dir = unique_dir("crun-cached-oci-erofs");
        let src_rootfs = dir.join("src");
        fs::create_dir_all(src_rootfs.join("app")).expect("mkdir src");
        fs::write(src_rootfs.join("app/hello"), b"ok\n").expect("write hello");

        let cache_entry = dir.join("oci-entry");
        fs::create_dir_all(&cache_entry).expect("mkdir cache_entry");
        let cached_erofs = cache_entry.join("rootfs.erofs");
        pack_erofs_rootfs(&src_rootfs, &cached_erofs, &ErofsPackOptions::default())
            .expect("pack erofs");

        // Missing `.complete` marker must be rejected even when `rootfs.erofs` is valid.
        assert!(
            load_cached_oci_erofs_backing(&cache_entry, "key-1").is_none(),
            "incomplete OCI EROFS cache entry without .complete marker must be ignored"
        );

        // Both `.complete` and valid `rootfs.erofs` must return LocalFile backing.
        fs::write(cache_entry.join(".complete"), b"ok").expect("write marker");
        let (key, backing) =
            load_cached_oci_erofs_backing(&cache_entry, "key-1").expect("valid cached erofs");
        assert_eq!(key, "key-1");
        assert!(!backing.is_lazy_chunked());
        assert!(backing.size_bytes() >= 4096);

        // Corrupt/non-EROFS bytes with `.complete` present must be rejected.
        fs::write(&cached_erofs, vec![0x33_u8; 8192]).expect("corrupt erofs");
        assert!(
            load_cached_oci_erofs_backing(&cache_entry, "key-1").is_none(),
            "non-EROFS bytes in cached rootfs.erofs must be ignored"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discover_crun_binary_resolves_env_and_home_priorities() {
        if let Ok(mode) = env::var("MABOX_TEST_DISCOVER_CRUN_MODE") {
            let expected = PathBuf::from(
                env::var("MABOX_TEST_DISCOVER_CRUN_EXPECTED").expect("expected path env"),
            );
            let actual = discover_crun_binary();
            assert_eq!(
                actual.as_deref(),
                Some(expected.as_path()),
                "discover_crun_binary mismatch for mode={mode}"
            );
            return;
        }

        let dir = unique_dir("crun-discover-bin");
        let env_bin = dir.join("custom-crun");
        fs::write(&env_bin, b"#!/bin/sh\n").expect("write env_bin");

        let home_dir = dir.join("fake-home");
        let home_bin = home_dir.join(".mabox/bin/crun");
        fs::create_dir_all(home_bin.parent().expect("parent")).expect("mkdir home bin");
        fs::write(&home_bin, b"#!/bin/sh\n").expect("write home_bin");

        let exe = env::current_exe().expect("current test exe");
        let test_name = "crun::tests::discover_crun_binary_resolves_env_and_home_priorities";

        // 1. MABOX_CRUN_BIN takes top priority over PATH and HOME.
        let status_env = Command::new(&exe)
            .args(["--exact", test_name])
            .env_remove("MABOX_ARTIFACTS_DIR")
            .env("PATH", "")
            .env("HOME", &home_dir)
            .env("USERPROFILE", &home_dir)
            .env("MABOX_CRUN_BIN", &env_bin)
            .env("MABOX_TEST_DISCOVER_CRUN_MODE", "env")
            .env("MABOX_TEST_DISCOVER_CRUN_EXPECTED", &env_bin)
            .status()
            .expect("spawn env discovery child");
        assert!(status_env.success(), "env priority discovery child failed");

        // 2. Empty MABOX_CRUN_BIN checks `PATH` before `$HOME/.mabox/bin/crun`.
        let path_bin_dir = dir.join("fake-path-bin");
        let path_bin = path_bin_dir.join("crun");
        fs::create_dir_all(&path_bin_dir).expect("mkdir path bin dir");
        fs::write(&path_bin, b"#!/bin/sh\n").expect("write path_bin");
        let status_path = Command::new(&exe)
            .args(["--exact", test_name])
            .env_remove("MABOX_ARTIFACTS_DIR")
            .env("PATH", &path_bin_dir)
            .env("HOME", &home_dir)
            .env("USERPROFILE", &home_dir)
            .env("MABOX_CRUN_BIN", "")
            .env("MABOX_TEST_DISCOVER_CRUN_MODE", "path")
            .env("MABOX_TEST_DISCOVER_CRUN_EXPECTED", &path_bin)
            .status()
            .expect("spawn path discovery child");
        assert!(
            status_path.success(),
            "PATH priority discovery child failed"
        );

        // 3. Empty MABOX_CRUN_BIN and empty PATH falls through to `$HOME/.mabox/bin/crun`.
        let status_home = Command::new(&exe)
            .args(["--exact", test_name])
            .env_remove("MABOX_ARTIFACTS_DIR")
            .env("PATH", "")
            .env("HOME", &home_dir)
            .env("USERPROFILE", &home_dir)
            .env("MABOX_CRUN_BIN", "")
            .env("MABOX_TEST_DISCOVER_CRUN_MODE", "home")
            .env("MABOX_TEST_DISCOVER_CRUN_EXPECTED", &home_bin)
            .status()
            .expect("spawn home discovery child");
        assert!(
            status_home.success(),
            "home priority discovery child failed"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_erofs_backing_for_launch_enforces_local_erofs_and_oci_pull_policy() {
        let dir = unique_dir("crun-oci-erofs-policy");
        let src_rootfs = dir.join("src");
        fs::create_dir_all(src_rootfs.join("app")).expect("mkdir src");
        fs::write(src_rootfs.join("app/hello"), b"hi\n").expect("write hello");
        let work_dir = dir.join("work");
        fs::create_dir_all(&work_dir).expect("mkdir work");

        let local_ref = "oci-layout:///tmp/demo-layout";
        let remote_ref = "docker.io/library/alpine:3.20";
        let non_oci_ref = "/nonexistent/local/rootfs";

        // Seed valid cached `.erofs` entries for all three keys so only policy gates decide.
        for image_ref in [local_ref, remote_ref, non_oci_ref] {
            let cache_key = mabox_oci::compute_step_cache_key("crun-oci-v1", image_ref.as_bytes());
            let entry = work_dir
                .join("oci-cache")
                .join(format!("oci-{}", &cache_key[..24.min(cache_key.len())]));
            fs::create_dir_all(&entry).expect("mkdir oci-cache entry");
            pack_erofs_rootfs(
                &src_rootfs,
                &entry.join("rootfs.erofs"),
                &ErofsPackOptions::default(),
            )
            .expect("pack cached oci erofs");
            fs::write(entry.join(".complete"), b"ok").expect("write marker");
        }

        let policy = SandboxPolicy::default();
        let spec_for = |image_ref: &str| SandboxSpec {
            image_ref: image_ref.to_owned(),
            ..sample_spec()
        };
        let loopback_caps = ErofsFscacheCapabilities {
            readiness: ErofsFscacheReadiness::OndemandUnavailable,
            local_erofs_supported: true,
            kernel_version: Some("6.8.0".to_owned()),
            detail: None,
        };
        let no_erofs_caps = ErofsFscacheCapabilities {
            readiness: ErofsFscacheReadiness::ErofsFilesystemMissing,
            local_erofs_supported: false,
            kernel_version: Some("6.8.0".to_owned()),
            detail: None,
        };

        // A: local_erofs=true, pull_remote_oci_images=false -> local oci-layout hits, remote misses.
        let cfg_local_only =
            CrunRuntimeConfig::new(&work_dir, &src_rootfs).with_pull_remote_oci_images(false);
        let mut rt_local_only = CrunRuntime::new(cfg_local_only).expect("rt local only");
        rt_local_only.erofs_fscache_caps = loopback_caps.clone();
        assert!(
            rt_local_only
                .resolve_erofs_backing_for_launch(&spec_for(local_ref), &policy)
                .is_some(),
            "oci-layout:// must resolve cached EROFS even when pull_remote_oci_images=false"
        );
        assert!(
            rt_local_only
                .resolve_erofs_backing_for_launch(&spec_for(remote_ref), &policy)
                .is_none(),
            "remote OCI image must not resolve when pull_remote_oci_images=false"
        );

        // B: local_erofs=true, pull_remote_oci_images=true -> remote hits, non-OCI misses.
        let cfg_remote =
            CrunRuntimeConfig::new(&work_dir, &src_rootfs).with_pull_remote_oci_images(true);
        let mut rt_remote = CrunRuntime::new(cfg_remote).expect("rt remote");
        rt_remote.erofs_fscache_caps = loopback_caps;
        assert!(
            rt_remote
                .resolve_erofs_backing_for_launch(&spec_for(remote_ref), &policy)
                .is_some(),
            "remote OCI image must resolve cached EROFS when pull_remote_oci_images=true"
        );
        assert!(
            rt_remote
                .resolve_erofs_backing_for_launch(&spec_for(non_oci_ref), &policy)
                .is_none(),
            "non-OCI image ref must not resolve via OCI cache branch"
        );

        // C: local_erofs=false, pull_remote_oci_images=true -> remote must NOT resolve EROFS.
        rt_remote.erofs_fscache_caps = no_erofs_caps;
        assert!(
            rt_remote
                .resolve_erofs_backing_for_launch(&spec_for(remote_ref), &policy)
                .is_none(),
            "OCI EROFS cache must be bypassed when host lacks local EROFS support"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn effective_network_mode_promotes_airgapped_when_policy_requests_egress_or_rules() {
        let dir = unique_dir("crun-effective-net");
        let rootfs = dir.join("rootfs");
        fs::create_dir_all(&rootfs).expect("mkdir rootfs");

        let rt_airgapped = CrunRuntime::new(
            CrunRuntimeConfig::new(dir.join("air"), &rootfs)
                .with_network_backend(CrunNetworkBackend::DryRun),
        )
        .expect("airgapped runtime");
        let rt_veth = CrunRuntime::new(
            CrunRuntimeConfig::new(dir.join("veth"), &rootfs)
                .with_network_mode(CrunNetworkMode::VethNftables)
                .with_network_backend(CrunNetworkBackend::DryRun),
        )
        .expect("veth runtime");
        let rt_host = CrunRuntime::new(
            CrunRuntimeConfig::new(dir.join("host"), &rootfs)
                .with_network_mode(CrunNetworkMode::Host)
                .with_network_backend(CrunNetworkBackend::DryRun),
        )
        .expect("host runtime");

        // Default policy stays Airgapped on Airgapped runtime, VethNftables on Veth runtime.
        let default_pol = SandboxPolicy::default();
        assert_eq!(
            rt_airgapped.effective_network_mode(&default_pol),
            CrunNetworkMode::Airgapped
        );
        assert_eq!(
            rt_veth.effective_network_mode(&default_pol),
            CrunNetworkMode::VethNftables
        );

        // Explicit --allow-host promotes Airgapped -> VethNftables (Issue #301 #2).
        let mut allow_host = SandboxPolicy::default();
        allow_host
            .network
            .allowed_hosts
            .push("example.com".to_owned());
        assert_eq!(
            rt_airgapped.effective_network_mode(&allow_host),
            CrunNetworkMode::VethNftables
        );
        // Host mode stays Host even with --allow-host.
        assert_eq!(
            rt_host.effective_network_mode(&allow_host),
            CrunNetworkMode::Host
        );

        // Blocked host, secret binding, upstream proxy, L3 rules, and Tap mode also promote.
        let mut blocked = SandboxPolicy::default();
        blocked
            .network
            .blocked_hosts
            .push("evil.example".to_owned());
        assert_eq!(
            rt_airgapped.effective_network_mode(&blocked),
            CrunNetworkMode::VethNftables
        );

        let mut with_secret = SandboxPolicy::default();
        with_secret.secrets.push(SecretBinding {
            env_name: "API_KEY".to_owned(),
            placeholder: "ph".to_owned(),
            secret_ref: "env://API_KEY".to_owned(),
            allowed_hosts: vec!["api.example.com".to_owned()],
        });
        assert_eq!(
            rt_airgapped.effective_network_mode(&with_secret),
            CrunNetworkMode::VethNftables
        );

        let mut with_rule = SandboxPolicy::default();
        with_rule.network.rules.push(NetworkRule {
            direction: NetworkDirection::Egress,
            cidr: "1.1.1.1/32".to_owned(),
            protocol: "tcp".to_owned(),
            port_start: 443,
            port_end: 443,
            action: NetworkAction::Allow,
        });
        assert_eq!(
            rt_airgapped.effective_network_mode(&with_rule),
            CrunNetworkMode::VethNftables
        );

        let mut tap_pol = SandboxPolicy::default();
        tap_pol.network.mode = mabox_control::NetworkMode::Tap;
        assert_eq!(
            rt_airgapped.effective_network_mode(&tap_pol),
            CrunNetworkMode::VethNftables
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn parse_passwd_home_dir_extracts_sudo_user_home() {
        let passwd = "\
root:x:0:0:root:/root:/bin/bash
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
relative:x:1001:1001::relative/path:/bin/sh
";
        assert_eq!(
            parse_passwd_home_dir(passwd, "ubuntu"),
            Some(PathBuf::from("/home/ubuntu"))
        );
        assert_eq!(parse_passwd_home_dir(passwd, "relative"), None);
        assert_eq!(parse_passwd_home_dir(passwd, "missing"), None);
        assert_eq!(resolve_sudo_user_home(None, passwd), None);
        assert_eq!(resolve_sudo_user_home(Some(""), passwd), None);
        assert_eq!(resolve_sudo_user_home(Some("   "), passwd), None);
        assert_eq!(resolve_sudo_user_home(Some("root"), passwd), None);
        assert_eq!(
            resolve_sudo_user_home(Some(" ubuntu "), passwd),
            Some(PathBuf::from("/home/ubuntu"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn sudo_user_home_dir_reads_env_and_etc_passwd() {
        if let Ok(mode) = env::var("MABOX_TEST_SUDO_HOME_MODE") {
            let actual = sudo_user_home_dir();
            if mode == "none" {
                assert_eq!(actual, None, "unset SUDO_USER must return None");
            } else {
                let expected = PathBuf::from(
                    env::var("MABOX_TEST_SUDO_HOME_EXPECTED").expect("expected sudo home"),
                );
                assert_eq!(
                    actual.as_deref(),
                    Some(expected.as_path()),
                    "SUDO_USER home mismatch"
                );
            }
            return;
        }

        let passwd = fs::read_to_string("/etc/passwd").expect("read /etc/passwd");
        let mut seen_names = std::collections::HashSet::new();
        let (sample_user, sample_home) = passwd
            .lines()
            .find_map(|line| {
                let mut fields = line.split(':');
                let name = fields.next()?;
                if name.is_empty() || name.starts_with('#') || !seen_names.insert(name) {
                    return None;
                }
                if name == "root" {
                    return None;
                }
                let home = fields.nth(4)?;
                if home.starts_with('/') {
                    Some((name.to_owned(), home.to_owned()))
                } else {
                    None
                }
            })
            .expect("at least one non-root /etc/passwd entry with absolute home dir");

        let exe = env::current_exe().expect("current test exe");
        let test_name = "crun::tests::sudo_user_home_dir_reads_env_and_etc_passwd";

        let status_some = Command::new(&exe)
            .args(["--exact", test_name])
            .env("SUDO_USER", &sample_user)
            .env("MABOX_TEST_SUDO_HOME_MODE", "some")
            .env("MABOX_TEST_SUDO_HOME_EXPECTED", &sample_home)
            .status()
            .expect("spawn sudo_user_home_dir some child");
        assert!(
            status_some.success(),
            "sudo_user_home_dir some child failed for {sample_user}"
        );

        let status_none = Command::new(&exe)
            .args(["--exact", test_name])
            .env_remove("SUDO_USER")
            .env("MABOX_TEST_SUDO_HOME_MODE", "none")
            .status()
            .expect("spawn sudo_user_home_dir none child");
        assert!(
            status_none.success(),
            "sudo_user_home_dir none child failed"
        );
    }

    #[test]
    fn crun_shared_platform_and_cgroup_dir_cache_issue_145() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-crun-shared-platform-cg-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let mut cfg1 = CrunRuntimeConfig::new(&dir, dir.join("s1")).with_overlayfs(false);
        cfg1.crun_bin = dir.join("missing-crun");
        cfg1.network_backend = CrunNetworkBackend::DryRun;
        let rt1 = CrunRuntime::new(cfg1).expect("crun rt1");
        let shared = rt1.shared_platform();

        let mut cfg2 = CrunRuntimeConfig::new(&dir, dir.join("s2"))
            .with_overlayfs(false)
            .with_shared_platform(Arc::clone(&shared));
        cfg2.crun_bin = dir.join("missing-crun");
        cfg2.network_backend = CrunNetworkBackend::DryRun;
        let rt2 = CrunRuntime::new(cfg2).expect("crun rt2");
        assert!(
            Arc::ptr_eq(&shared, &rt2.shared_platform()),
            "sibling crun shards must share one EnginePlatform"
        );

        let cg_dir = dir.join("cg-sb1");
        fs::create_dir_all(&cg_dir).expect("mkdir cg");
        let sb = SandboxId::new("sb-cg-cache").expect("id");
        assert_eq!(rt2.get_cached_cgroup_dir(sb.as_str()), None);
        rt2.cache_cgroup_dir(sb.as_str(), cg_dir.clone());
        assert_eq!(rt2.get_cached_cgroup_dir(sb.as_str()), Some(cg_dir.clone()));
        // resolve_container_cgroup_dir returns cached path directly without spawning `crun`.
        assert_eq!(rt2.resolve_container_cgroup_dir(&sb), Some(cg_dir.clone()));

        // Deleting the cgroup directory invalidates the cache entry.
        fs::remove_dir_all(&cg_dir).expect("rmdir cg");
        assert_eq!(rt2.get_cached_cgroup_dir(sb.as_str()), None);
        assert_eq!(rt2.resolve_container_cgroup_dir(&sb), None);

        assert_eq!(
            CrunRuntime::parse_cgroup_v2_rel_path("0::/mabox/crun1\n"),
            Some("mabox/crun1")
        );
        assert_eq!(CrunRuntime::parse_cgroup_v2_rel_path("0::/\n"), None);
        assert_eq!(
            CrunRuntime::parse_cgroup_v2_rel_path("1:cpu:/legacy\n"),
            None
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn issue_304_crun_disk_only_pause_autopause_and_userns_state_dir_preflight() {
        // 1. Userns traverse mode & policy resolution checks.
        assert!(!is_mode_traversable_by_userns(0o700));
        assert!(!is_mode_traversable_by_userns(0o750));
        assert!(is_mode_traversable_by_userns(0o701));
        assert!(is_mode_traversable_by_userns(0o755));

        assert!(parse_proc_status_effective_uid_is_root(
            "Name:\tmabox\nUid:\t1000\t0\t0\t0\n"
        ));
        assert!(!parse_proc_status_effective_uid_is_root(
            "Name:\tmabox\nUid:\t0\t1000\t1000\t1000\n"
        ));
        assert!(!parse_proc_status_effective_uid_is_root("Name:\tmabox\n"));
        assert_eq!(home_state_dir_from_value(None), None);
        assert_eq!(
            home_state_dir_from_value(Some(std::ffi::OsStr::new(""))),
            None
        );
        assert_eq!(
            home_state_dir_from_value(Some(std::ffi::OsStr::new("/home/u"))),
            Some(PathBuf::from("/home/u/.mabox/state"))
        );
        assert!(probe_crun_capabilities().detail.is_some());

        let fake_state = PathBuf::from("/home/ubuntu/.mabox/state");
        let issue = UsernsTraverseIssue {
            ancestor: PathBuf::from("/home/ubuntu"),
            mode: 0o700,
            owner_uid: 1000,
        };
        assert_eq!(
            resolve_crun_dev_state_dir_with_probe(&fake_state, false, false, None).expect("ok"),
            fake_state
        );
        // Root with implicit --state-dir auto-redirects to /var/lib/mabox/state.
        assert_eq!(
            resolve_crun_dev_state_dir_with_probe(&fake_state, false, true, Some(&issue))
                .expect("root auto-redirect"),
            PathBuf::from(DEFAULT_ROOT_CRUN_STATE_DIR)
        );
        // Explicit --state-dir or non-root fails closed with actionable remediation.
        let explicit_err =
            resolve_crun_dev_state_dir_with_probe(&fake_state, true, true, Some(&issue))
                .expect_err("explicit 0700 must fail");
        assert!(explicit_err.contains("0700"));
        assert!(explicit_err.contains(DEFAULT_ROOT_CRUN_STATE_DIR));
        assert!(explicit_err.contains("chmod o+x /home/ubuntu"));
        let non_root_err =
            resolve_crun_dev_state_dir_with_probe(&fake_state, false, false, Some(&issue))
                .expect_err("non-root 0700 must fail");
        assert!(non_root_err.contains("/home/ubuntu"));

        // 2. Real Unix filesystem 0700 ancestor detection.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let base = unique_dir("issue-304-perms");
            let locked_home = base.join("home_0700");
            let nested_state = locked_home.join(".mabox/state");
            fs::create_dir_all(&nested_state).expect("mkdir nested");
            fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).expect("chmod base");
            fs::set_permissions(&locked_home, fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
            let found = find_non_traversable_userns_ancestor(&nested_state)
                .expect("must detect 0700 ancestor");
            assert_eq!(found.ancestor, locked_home);
            assert_eq!(found.mode, 0o700);
            #[cfg(target_os = "linux")]
            assert!(resolve_crun_dev_state_dir(&nested_state, true).is_err());
            fs::set_permissions(&locked_home, fs::Permissions::from_mode(0o755))
                .expect("chmod 0755");
            assert!(
                find_non_traversable_userns_ancestor(&nested_state)
                    .is_none_or(|other| other.ancestor != locked_home)
            );
            #[cfg(target_os = "linux")]
            if find_non_traversable_userns_ancestor(&nested_state).is_none() {
                assert_eq!(
                    resolve_crun_dev_state_dir(&nested_state, true).expect("traversable"),
                    nested_state
                );
            }
            let _ = fs::remove_dir_all(&base);
        }

        // 3. NodeAgent::pause + NodeAgent::resume end-to-end on CrunRuntime succeeds via
        //    disk-only upperdir checkpoint while NOT advertising MemoryCheckpoint.
        assert!(
            !RuntimeBackendKind::Crun
                .default_capabilities(false)
                .contains(&RuntimeCapability::MemoryCheckpoint)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = unique_dir("issue-304-pause");
            let rootfs = dir.join("rootfs");
            fs::create_dir_all(rootfs.join("etc")).expect("mkdir etc");
            fs::create_dir_all(rootfs.join("workspace")).expect("mkdir ws");
            fs::write(rootfs.join("etc/hostname"), "crun-pause\n").expect("write hostname");

            let mock_crun = dir.join("mock-crun.sh");
            fs::write(
                &mock_crun,
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"crun version 1.32\"; exit 0; fi\nexit 0\n",
            )
            .expect("write mock crun");
            fs::set_permissions(&mock_crun, fs::Permissions::from_mode(0o755)).expect("chmod");

            let mut cfg = CrunRuntimeConfig::new(dir.join("work"), &rootfs)
                .with_crun_bin(&mock_crun)
                .with_overlayfs(false)
                .with_read_only_rootfs(false)
                .with_network_mode(CrunNetworkMode::VethNftables)
                .with_network_backend(CrunNetworkBackend::DryRun);
            cfg.local_dev = true;
            let rt = CrunRuntime::new(cfg).expect("crun rt");
            let mut agent = crate::NodeAgent::new(rt);
            let sb = SandboxId::new("sb-crun-pause-304").expect("id");
            let spec = SandboxSpec {
                image_ref: "alpine:3.20".to_owned(),
                vcpu_count: 1,
                memory_mib: 256,
                hard_ttl: None,
                lease_ttl: None,
                renewal_window: Duration::from_secs(30),
            };
            agent.create(&sb, &spec).expect("create");
            // Verify resolv.conf was written using resolved host/fallback DNS servers.
            let bundle_resolv = dir.join("work/bundles/sb-crun-pause-304/rootfs/etc/resolv.conf");
            let resolv_body = fs::read_to_string(&bundle_resolv).expect("read resolv.conf");
            let ns_lines: Vec<&str> = resolv_body
                .lines()
                .filter_map(|l| l.strip_prefix("nameserver "))
                .collect();
            assert!(
                !ns_lines.is_empty() && ns_lines.iter().all(|s| s.parse::<IpAddr>().is_ok()),
                "expected valid nameserver IP entries in {resolv_body:?}"
            );

            // Pause via NodeAgent (exact path used by `mabox pause` and idle `autopause`).
            let paused = agent
                .pause(&sb, CheckpointRef::new("pause-op-304"))
                .expect("NodeAgent::pause must succeed on crun via disk-only checkpoint");
            assert_eq!(paused.state, mabox_core::SandboxState::Paused);
            assert_eq!(
                paused.checkpoint.as_ref().map(|c| c.id.as_str()),
                Some("pause-op-304")
            );
            let cp_manifest_file =
                dir.join("work/disk-snapshots/sb-crun-pause-304/pause-op-304.json");
            let cp_manifest_raw = fs::read_to_string(&cp_manifest_file)
                .expect("disk-only pause snapshot must persist manifest json");
            assert!(
                cp_manifest_raw.contains("disk_only"),
                "expected disk_only checkpoint kind in {cp_manifest_raw}"
            );
            // Resume restores Running cleanly.
            let resumed = agent.resume(&sb).expect("NodeAgent::resume");
            assert_eq!(resumed.state, mabox_core::SandboxState::Running);
            agent.destroy(&sb).expect("destroy");

            // 4. Verify `crun run` Permission denied under a 0700 parent enriches with
            //    user-namespace preflight remediation ONLY when enable_user_namespace=true
            //    and the error actually indicates Permission denied.
            let locked_parent = dir.join("locked-0700");
            let locked_work = locked_parent.join("work");
            fs::create_dir_all(&locked_work).expect("mkdir locked work");
            let failing_crun = dir.join("mock-crun-perm.sh");
            fs::write(
                &failing_crun,
                "#!/bin/sh\necho 'cannot stat rootfs: Permission denied' >&2\nexit 1\n",
            )
            .expect("write failing crun");
            fs::set_permissions(&failing_crun, fs::Permissions::from_mode(0o755)).expect("chmod");
            let other_fail_crun = dir.join("mock-crun-other.sh");
            fs::write(
                &other_fail_crun,
                "#!/bin/sh\necho 'other boom' >&2\nexit 1\n",
            )
            .expect("write other fail crun");
            fs::set_permissions(&other_fail_crun, fs::Permissions::from_mode(0o755))
                .expect("chmod");
            fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o700))
                .expect("chmod 0700");
            let mut fail_cfg = CrunRuntimeConfig::new(&locked_work, &rootfs)
                .with_crun_bin(&failing_crun)
                .with_overlayfs(false)
                .with_read_only_rootfs(false)
                .with_network_mode(CrunNetworkMode::Airgapped);
            fail_cfg.local_dev = true;
            let mut fail_rt = CrunRuntime::new(fail_cfg.clone()).expect("fail crun rt");
            let sb_fail = SandboxId::new("sb-crun-perm-304").expect("id");
            let err_msg = fail_rt
                .launch(&sb_fail, &spec)
                .expect_err("expected Permission denied error")
                .to_string();
            assert!(
                err_msg.contains("0700") && err_msg.contains(DEFAULT_ROOT_CRUN_STATE_DIR),
                "expected enriched userns remediation, got: {err_msg}"
            );
            // Non-Permission-denied error must not attach userns preflight noise.
            let mut other_cfg = fail_cfg.clone().with_crun_bin(&other_fail_crun);
            other_cfg.local_dev = true;
            let mut other_rt = CrunRuntime::new(other_cfg).expect("other rt");
            let sb_other = SandboxId::new("sb-crun-other-304").expect("id");
            let other_msg = other_rt
                .launch(&sb_other, &spec)
                .expect_err("expected other error")
                .to_string();
            assert!(!other_msg.contains(DEFAULT_ROOT_CRUN_STATE_DIR));
            // When enable_user_namespace=false, Permission denied must not attach userns hint.
            let mut no_userns_cfg = fail_cfg;
            no_userns_cfg.enable_user_namespace = false;
            let mut no_userns_rt = CrunRuntime::new(no_userns_cfg).expect("no userns rt");
            let sb_no_uns = SandboxId::new("sb-crun-nouns-304").expect("id");
            let no_uns_msg = no_userns_rt
                .launch(&sb_no_uns, &spec)
                .expect_err("expected perm error")
                .to_string();
            assert!(!no_uns_msg.contains(DEFAULT_ROOT_CRUN_STATE_DIR));
            fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o755))
                .expect("restore perms");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn crun_package_cache_mounts_overlay_injects_env_and_rejects_cross_tenant() {
        use mabox_control::{
            PackageCacheEcosystem, PackageCacheScope, ResolvedPackageCacheLayer,
            build_package_cache_env,
        };

        let dir = std::env::temp_dir().join(format!("mabox-crun-pkg-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rootfs = dir.join("rootfs");
        let cache_src = dir.join("uv-cache");
        let bundle_a = dir.join("bundles/sb-a");
        let bundle_b = dir.join("bundles/sb-b");
        fs::create_dir_all(&rootfs).expect("rootfs");
        fs::create_dir_all(&cache_src).expect("cache src");
        fs::create_dir_all(&bundle_a).expect("bundle a");
        fs::create_dir_all(&bundle_b).expect("bundle b");
        fs::write(cache_src.join("wheel.whl"), b"immutable-wheel").expect("wheel");
        let dir_sha = crate::package_cache::compute_dir_sha256(&cache_src).expect("sha");

        let cfg = CrunRuntimeConfig::new(&dir, &rootfs).with_overlayfs(false);
        let rt = CrunRuntime::new(cfg.clone()).expect("crun rt");

        let pub_uv = ResolvedPackageCacheLayer {
            cache_ref: "python-uv@1.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Uv,
            scope: PackageCacheScope::PublicImmutable,
            artifact_ref: cache_src.display().to_string(),
            sha256: Some(dir_sha),
            mount_path: "/.mabox/pkg-cache/uv".to_owned(),
            env_defaults: build_package_cache_env(
                PackageCacheEcosystem::Uv,
                "/.mabox/pkg-cache/uv",
                &BTreeMap::new(),
            ),
        };
        let mut pol = SandboxPolicy::default();
        pol.labels
            .insert("mabox.tenant".to_owned(), "tenant-a".to_owned());
        pol.resolved_package_caches = vec![pub_uv];

        let mounts = rt
            .prepare_policy_mounts(&bundle_a, &pol)
            .expect("prepare crun pkg cache");
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0]["destination"], "/.mabox/pkg-cache/uv");
        let merged = PathBuf::from(mounts[0]["source"].as_str().expect("source str"));
        assert_eq!(
            fs::read(merged.join("wheel.whl")).expect("read"),
            b"immutable-wheel"
        );

        // Writing inside Sandbox A's merged dir never mutates shared host lowerdir.
        fs::write(merged.join("wheel.whl"), b"mutated-in-a").expect("mutate");
        assert_eq!(
            fs::read(cache_src.join("wheel.whl")).expect("lower intact"),
            b"immutable-wheel"
        );

        let spec = SandboxSpec {
            image_ref: "oci://example/python:3.12".to_owned(),
            vcpu_count: 1,
            memory_mib: 256,
            lease_ttl: None,
            hard_ttl: None,
            renewal_window: std::time::Duration::from_secs(30),
        };
        let oci = build_crun_oci_spec_json_with_options(
            "sb-a",
            &spec,
            &pol,
            &cfg,
            None,
            &CrunSpecOverrides {
                extra_mounts: mounts,
                ..CrunSpecOverrides::default()
            },
        );
        let envs = oci["process"]["env"].as_array().expect("env array");
        assert!(
            envs.iter()
                .any(|v| v.as_str() == Some("UV_CACHE_DIR=/.mabox/pkg-cache/uv"))
        );

        // Cross-tenant private cache fails closed in prepare_policy_mounts.
        let mut cross = SandboxPolicy::default();
        cross
            .labels
            .insert("mabox.tenant".to_owned(), "tenant-b".to_owned());
        cross.resolved_package_caches = vec![ResolvedPackageCacheLayer {
            cache_ref: "acme-cargo@1.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Cargo,
            scope: PackageCacheScope::TenantPrivate {
                owner_tenant: "tenant-a".to_owned(),
            },
            artifact_ref: cache_src.display().to_string(),
            sha256: None,
            mount_path: "/.mabox/pkg-cache/cargo".to_owned(),
            env_defaults: BTreeMap::new(),
        }];
        assert!(rt.prepare_policy_mounts(&bundle_b, &cross).is_err());

        // Orphan cleanup reaps unskipped bundles (including their package cache overlays).
        let skip = HashSet::from(["sb-b".to_owned()]);
        let cleaned = rt
            .cleanup_orphaned_sandboxes_skipping(&skip)
            .expect("cleanup orphaned bundles");
        assert_eq!(cleaned, 1);
        assert!(!bundle_a.exists());
        assert!(bundle_b.exists());
        assert_eq!(
            rt.cleanup_orphaned_sandboxes_skipping(&HashSet::new())
                .expect("cleanup remaining orphan"),
            1
        );
        assert!(!bundle_b.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crun_shared_posix_workspace_bind_mounts_forks_and_rejects_block_volumes() {
        let dir = std::env::temp_dir().join(format!("mabox-crun-sp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rootfs = dir.join("rootfs");
        fs::create_dir_all(&rootfs).expect("mkdir");
        let cfg = CrunRuntimeConfig::new(dir.join("work"), &rootfs);
        let mgr = Arc::new(
            crate::shared_posix::SharedPosixVolumeManager::new(
                dir.join("shared-posix"),
                "crun-test",
            )
            .with_kernel_mounts_enabled(false),
        );
        let rt = CrunRuntime::new(cfg)
            .expect("rt")
            .with_shared_posix_volumes(Arc::clone(&mgr));
        assert_eq!(rt.shared_posix_volumes().root_dir(), mgr.root_dir());

        let mut pol = SandboxPolicy::default();
        pol.labels
            .insert("mabox.tenant".to_owned(), "acme".to_owned());
        pol.mounts.push(MountSpec {
            name: "ws".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/workspace".to_owned(),
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "ws-crun-1".to_owned(),
                driver: mabox_control::VolumeDriverKind::SharedPosix,
                size_mib: 64,
                epoch: 2,
                durable_lsn: 0,
                shared_posix: Some(mabox_control::SharedPosixVolumeConfig::default()),
                forked_from: None,
            }),
            ..MountSpec::default()
        });
        let bundle = dir.join("work/bundles/sb-crun-sp");
        fs::create_dir_all(&bundle).expect("mkdir bundle");
        let mounts = rt
            .prepare_policy_mounts_for_sandbox("sb-crun-sp", &bundle, &pol)
            .expect("shared_posix bind mount");
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0]["destination"], "/workspace");
        assert_eq!(mounts[0]["type"], "bind");
        assert_eq!(mgr.attached_sandbox_count("acme", "ws-crun-1"), 1);

        // Live fork while mounted succeeds; remove while mounted fails closed.
        let report = rt
            .fork_volume("acme", "ws-crun-1", "ws-crun-branch", 64)
            .expect("fork while mounted");
        assert_eq!(report.target_volume_id, "ws-crun-branch");
        assert!(rt.remove_volume("acme", "ws-crun-1").is_err());

        mgr.release_sandbox("sb-crun-sp");
        assert!(
            !rt.remove_volume("acme", "ws-crun-missing")
                .expect("missing")
        );
        assert!(rt.remove_volume("acme", "ws-crun-1").expect("remove"));
        assert!(
            rt.remove_volume("acme", "ws-crun-branch")
                .expect("remove branch")
        );

        // Missing volume config on MountKind::Volume fails closed.
        let mut bad_pol = pol.clone();
        bad_pol.mounts[0].volume = None;
        assert!(
            rt.prepare_policy_mounts_for_sandbox("sb-crun-none", &bundle, &bad_pol)
                .is_err()
        );

        // BlockUblk still rejected on crun.
        pol.mounts[0].volume.as_mut().unwrap().driver = mabox_control::VolumeDriverKind::BlockUblk;
        assert!(
            rt.prepare_policy_mounts_for_sandbox("sb-crun-blk", &bundle, &pol)
                .is_err()
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
