//! Pre-allocated `netns` + `veth` slot pool and single-table host `nftables`
//! firewall for Linux container & sandbox engines (`crun`, `gVisor`, future
//! OCI engines — migrating ADR-013 PR D off the Firecracker-only TAP path).
//!
//! ## Why a shared slot pool + single host `nftables` table?
//! Creating a fresh `netns` + `veth` pair + per-sandbox `nftables` table on
//! every cold start incurs 7–9 synchronous `ip`/`nft` process spawns (~20–35 ms)
//! and serializes on the Linux netlink/nftables transaction lock under burst
//! concurrency.
//!
//! [`VethSlotPool`] eliminates that hot-path overhead for **every** engine:
//! 1. **Single host `nftables` table** (`table inet <nft_table>`): initialized
//!    once with unconditional cloud IMDS (`169.254.169.254`, `169.254.0.0/16`,
//!    `fe80::/10`) drops across the entire engine `/16` subnet, plus per-slot
//!    named chains (`in_<slot>` / `fwd_<slot>`) jumped from the base chains.
//! 2. **Pre-warmed `(netns, hveth, cveth)` slot pool**: a background worker
//!    maintains `prewarm_target` ready slots with default-deny rules already
//!    wired; `acquire()` pops a ready slot in **O(1)** and performs at most one
//!    atomic per-slot `nft` chain update (or **zero** `nft` invocations for
//!    default-deny airgapped policies without custom rules or proxy).
//! 3. **Async recycle**: `release()` immediately resets the slot's rules to
//!    default-deny and returns it asynchronously to the warm pool so `destroy()`
//!    never stalls on netns teardown.
//! 4. **Track A Reattach safety**: `reserve_slot(slot)` marks slots owned by
//!    live reattached containers as in-use so new launches never collide.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use mabox_control::{NetworkAction, NetworkDirection, NetworkPolicy, validate_network_rule};
use mabox_core::fsm::node::resource_pool::NetworkSlotPoolState;
use mabox_ebpf::{EbpfFirewallPlane, EbpfFirewallStats, FirewallBackendMode, MAX_EBPF_SLOT_RULES};
use serde::{Deserialize, Serialize};

/// Returns `true` when [`VethSlotPool::acquire_with_transparent`] can enforce
/// `policy` purely via O(1) eBPF `TCX` + `BPF_MAP_TYPE_HASH` with zero
/// per-sandbox `nftables` netlink mutations (standard L3/L4 policies with
/// `<= MAX_EBPF_SLOT_RULES` egress rules and no transparent L7 TPROXY steering).
#[must_use]
pub const fn can_enforce_veth_policy_via_ebpf_only(
    ebpf_active: bool,
    has_transparent_egress: bool,
    egress_rule_count: usize,
) -> bool {
    ebpf_active && !has_transparent_egress && egress_rule_count <= MAX_EBPF_SLOT_RULES
}

#[must_use]
const fn should_apply_linux_veth_slot_nft(ebpf_enforced_only: bool) -> bool {
    !ebpf_enforced_only
}

#[must_use]
const fn should_record_veth_vmap_slot(attach_vmap: bool, ebpf_enforced_only: bool) -> bool {
    attach_vmap && !ebpf_enforced_only
}

#[must_use]
const fn should_flush_linux_veth_nft_on_release(
    backend: VethPoolBackend,
    ebpf_reset_ok: bool,
    has_vmap_nft: bool,
) -> bool {
    matches!(backend, VethPoolBackend::LinuxSystem) && (!ebpf_reset_ok || has_vmap_nft)
}

#[must_use]
const fn should_destroy_linux_veth_nft_on_release(
    backend: VethPoolBackend,
    had_vmap: bool,
) -> bool {
    matches!(backend, VethPoolBackend::LinuxSystem) && had_vmap
}

#[must_use]
const fn should_teardown_linux_veth_slot(backend: VethPoolBackend) -> bool {
    matches!(backend, VethPoolBackend::LinuxSystem)
}

/// Marker file written in `<bundle_dir>` while a slot's L2/L3 egress is fenced (PR #68).
pub const EGRESS_FENCED_MARKER_FILENAME: &str = "egress-fenced";

/// Last-resort public DNS fallback used only when `MABOX_DNS_SERVERS` is unset
/// and neither `/etc/resolv.conf` nor `/run/systemd/resolve/resolv.conf`
/// contains any usable non-loopback IPv4 resolver (#304).
pub const DEFAULT_CONTAINER_DNS_SERVERS: &[&str] = &["1.1.1.1", "8.8.8.8"];

const fn is_cgnat_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && b >= 64 && b <= 127
}

const fn is_usable_container_ipv4_dns(ip: Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
}

fn is_usable_override_dns(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_usable_container_ipv4_dns(v4),
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

/// Parses usable non-loopback, non-link-local IPv4 `nameserver` entries from a
/// `resolv.conf` file body, deduplicating while preserving declaration order (#304).
#[must_use]
pub fn parse_usable_container_dns_servers(resolv_conf: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in resolv_conf.lines() {
        let body = line.split(['#', ';']).next().unwrap_or("");
        let mut tokens = body.split_whitespace();
        let Some(keyword) = tokens.next() else {
            continue;
        };
        if !keyword.eq_ignore_ascii_case("nameserver") {
            continue;
        }
        let Some(raw_ip) = tokens.next() else {
            continue;
        };
        if let Ok(v4) = raw_ip.parse::<Ipv4Addr>()
            && is_usable_container_ipv4_dns(v4)
        {
            let formatted = v4.to_string();
            if !out.contains(&formatted) {
                out.push(formatted);
            }
        }
    }
    out
}

/// Parses an explicit `MABOX_DNS_SERVERS` override (comma- or whitespace-separated
/// IP addresses), rejecting loopback, unspecified, and link-local/IMDS addresses (#304).
#[must_use]
pub fn parse_dns_servers_override(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        if let Ok(ip) = token.parse::<IpAddr>()
            && is_usable_override_dns(ip)
        {
            let formatted = ip.to_string();
            if !out.contains(&formatted) {
                out.push(formatted);
            }
        }
    }
    out
}

/// Resolves container DNS resolvers in priority order (#304):
/// 1. Explicit `MABOX_DNS_SERVERS` override;
/// 2. Non-loopback IPv4 `nameserver` entries in host `/etc/resolv.conf`;
/// 3. Non-loopback IPv4 `nameserver` entries in `/run/systemd/resolve/resolv.conf`
///    (when `/etc/resolv.conf` only holds the `127.0.0.53` systemd-resolved stub);
/// 4. Last-resort public fallback (`1.1.1.1`, `8.8.8.8`).
#[must_use]
pub fn resolve_container_dns_servers_from_sources(
    env_override: Option<&str>,
    primary_resolv_conf: Option<&str>,
    systemd_resolv_conf: Option<&str>,
) -> Vec<String> {
    if let Some(raw) = env_override {
        let parsed = parse_dns_servers_override(raw);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    if let Some(primary) = primary_resolv_conf {
        let parsed = parse_usable_container_dns_servers(primary);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    if let Some(systemd) = systemd_resolv_conf {
        let parsed = parse_usable_container_dns_servers(systemd);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    DEFAULT_CONTAINER_DNS_SERVERS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// Resolves host DNS servers for containers from `MABOX_DNS_SERVERS`,
/// `/etc/resolv.conf`, `/run/systemd/resolve/resolv.conf`, and finally
/// [`DEFAULT_CONTAINER_DNS_SERVERS`] (#304).
#[must_use]
pub fn resolve_host_container_dns_servers() -> Vec<String> {
    let env_override = std::env::var("MABOX_DNS_SERVERS").ok();
    let primary = fs::read_to_string("/etc/resolv.conf").ok();
    let systemd = fs::read_to_string("/run/systemd/resolve/resolv.conf").ok();
    resolve_container_dns_servers_from_sources(
        env_override.as_deref(),
        primary.as_deref(),
        systemd.as_deref(),
    )
}

/// Filters resolved DNS server strings to non-IMDS private/CGNAT IPv4 resolvers
/// that require explicit port-53 allow rules in direct-egress `nftables` chains
/// when `policy.allow_private_ips == false` (#304).
#[must_use]
pub fn extract_private_ipv4_dns_servers(servers: &[String]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for raw in servers {
        if let Ok(v4) = raw.parse::<Ipv4Addr>()
            && (v4.is_private() || is_cgnat_ipv4(v4))
            && !out.contains(&v4)
        {
            out.push(v4);
        }
    }
    out
}

/// Observed state of Docker's `table ip filter` `FORWARD` policy and
/// `DOCKER-USER` extension chain on a Linux host (#304).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum DockerForwardPosture {
    /// Host `ip filter FORWARD` does not drop packets by default (or table is absent).
    #[default]
    AllowOrAbsent,
    /// `ip filter FORWARD` has `policy drop`, and `DOCKER-USER` already has scoped pass-through rules.
    DropWithPassthrough,
    /// `ip filter FORWARD` has `policy drop`, `DOCKER-USER` exists, pass-through not yet installed.
    DropNeedsDockerUserPassthrough,
    /// `ip filter FORWARD` has `policy drop`, and no `DOCKER-USER` chain exists.
    DropWithoutDockerUserChain,
}

/// Canonical `nftables` rule comment tag used to identify and clean up
/// `mabox`-managed pass-through rules in `ip filter DOCKER-USER` (#304).
#[must_use]
pub fn docker_user_comment_tag(iface_prefix: &str) -> String {
    format!("mabox-docker-user-{iface_prefix}")
}

/// Parses `nft list table ip filter` output to classify whether Docker (or host
/// firewall policy) sets `chain FORWARD` to `policy drop`, whether `chain
/// DOCKER-USER` exists, and whether scoped pass-through rules for
/// `<iface_prefix>*` are already installed (#304).
#[must_use]
pub fn parse_ip_filter_forward_posture(
    nft_table_output: &str,
    iface_prefix: &str,
) -> DockerForwardPosture {
    let mut forward_policy_drop = false;
    let mut docker_user_chain_present = false;
    let mut mbx_passthrough_installed = false;
    let tag = format!("comment \"{}\"", docker_user_comment_tag(iface_prefix));
    let iif_pat = format!("iifname \"{iface_prefix}*\"");
    let oif_pat = format!("oifname \"{iface_prefix}*\"");
    let mut current_chain: Option<&str> = None;
    let mut saw_ingress_accept = false;
    let mut saw_egress_accept = false;

    for raw_line in nft_table_output.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("chain ") {
            let name = rest.split_whitespace().next().unwrap_or("");
            if name == "DOCKER-USER" {
                docker_user_chain_present = true;
                current_chain = Some("DOCKER-USER");
            } else if name == "FORWARD" {
                current_chain = Some("FORWARD");
            } else {
                current_chain = None;
            }
            continue;
        }
        if line == "}" {
            current_chain = None;
            continue;
        }
        match current_chain {
            Some("FORWARD") => {
                if line.contains("hook forward") && line.contains("policy drop") {
                    forward_policy_drop = true;
                }
            }
            Some("DOCKER-USER") => {
                if line.contains(&tag) && line.contains("accept") {
                    mbx_passthrough_installed = true;
                }
                if line.contains(&iif_pat) && line.contains("accept") {
                    saw_ingress_accept = true;
                }
                if line.contains(&oif_pat) && line.contains("accept") {
                    saw_egress_accept = true;
                }
            }
            _ => {}
        }
    }
    if saw_ingress_accept && saw_egress_accept {
        mbx_passthrough_installed = true;
    }
    if !forward_policy_drop {
        DockerForwardPosture::AllowOrAbsent
    } else if mbx_passthrough_installed {
        DockerForwardPosture::DropWithPassthrough
    } else if docker_user_chain_present {
        DockerForwardPosture::DropNeedsDockerUserPassthrough
    } else {
        DockerForwardPosture::DropWithoutDockerUserChain
    }
}

/// Renders atomic `nft` `insert` commands placing scoped `<iface_prefix>*`
/// pass-through rules at the top of `ip filter DOCKER-USER` (ahead of Docker's
/// trailing `return`) so `table inet <nft_table>` remains authoritative for
/// IMDS/SSRF/egress enforcement without Docker's `FORWARD policy drop`
/// blackholing direct-egress sandbox traffic (#304).
#[must_use]
pub fn render_docker_user_passthrough_rules(iface_prefix: &str) -> String {
    let tag = docker_user_comment_tag(iface_prefix);
    format!(
        "insert rule ip filter DOCKER-USER oifname \"{iface_prefix}*\" ct state established,related accept comment \"{tag}\"\n\
insert rule ip filter DOCKER-USER iifname \"{iface_prefix}*\" accept comment \"{tag}\"\n"
    )
}

/// Extracts `nft` rule handles tagged with [`docker_user_comment_tag`] from
/// `nft -a list chain ip filter DOCKER-USER` output (#304).
#[must_use]
pub fn parse_docker_user_rule_handles(
    nft_chain_with_handles: &str,
    iface_prefix: &str,
) -> Vec<u64> {
    let tag = format!("comment \"{}\"", docker_user_comment_tag(iface_prefix));
    let mut handles = Vec::new();
    for line in nft_chain_with_handles.lines() {
        if !line.contains(&tag) {
            continue;
        }
        if let Some((_, after)) = line.rsplit_once("# handle ")
            && let Ok(handle) = after.trim().parse::<u64>()
            && !handles.contains(&handle)
        {
            handles.push(handle);
        }
    }
    handles
}

/// Renders `nft` rule deletion statements for previously installed
/// `DOCKER-USER` handles (#304).
#[must_use]
pub fn render_docker_user_cleanup_rules(handles: &[u64]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for handle in handles {
        let _ = writeln!(out, "delete rule ip filter DOCKER-USER handle {handle}");
    }
    out
}

/// Returns whether automatic `ip filter DOCKER-USER` pass-through rule
/// management is enabled (`MABOX_DOCKER_USER_AUTO_BYPASS`, default `true`) (#304).
#[must_use]
pub fn docker_user_auto_bypass_enabled(env_val: Option<&str>) -> bool {
    !env_val.is_some_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        )
    })
}

/// Pure decision for Docker `ip filter DOCKER-USER` coexistence (#304).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DockerUserReconcileAction {
    /// No action required (either `FORWARD` policy is not `drop` or pass-through is already present).
    NoOp,
    /// Install the rendered atomic `nft` pass-through rules at the top of `ip filter DOCKER-USER`.
    InstallRules(String),
    /// `FORWARD` policy is `drop`, but `DOCKER-USER` chain does not exist; emit warning.
    WarnNoDockerUserChain,
    /// `FORWARD` policy is `drop` and `DOCKER-USER` exists, but auto-bypass is explicitly disabled.
    WarnAutoBypassDisabled,
}

/// Computes the deterministic reconciliation action for Docker `FORWARD`
/// coexistence without performing host I/O (#304).
#[must_use]
pub fn plan_docker_user_reconcile(
    posture: DockerForwardPosture,
    iface_prefix: &str,
    auto_enabled: bool,
) -> DockerUserReconcileAction {
    match posture {
        DockerForwardPosture::AllowOrAbsent | DockerForwardPosture::DropWithPassthrough => {
            DockerUserReconcileAction::NoOp
        }
        DockerForwardPosture::DropWithoutDockerUserChain => {
            DockerUserReconcileAction::WarnNoDockerUserChain
        }
        DockerForwardPosture::DropNeedsDockerUserPassthrough => {
            if auto_enabled {
                DockerUserReconcileAction::InstallRules(render_docker_user_passthrough_rules(
                    iface_prefix,
                ))
            } else {
                DockerUserReconcileAction::WarnAutoBypassDisabled
            }
        }
    }
}

/// Returns `true` when `VethSlotPool::shutdown` may remove `DOCKER-USER`
/// pass-through rules (only when zero live Track A slots remain in use) (#304).
#[must_use]
pub const fn should_cleanup_docker_user_on_shutdown(remaining_in_use: usize) -> bool {
    remaining_in_use == 0
}

fn apply_nft_ruleset_with_bin(nft_bin: &str, ruleset: &str) -> Result<(), String> {
    let mut child = Command::new(nft_bin)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("spawn {nft_bin}: {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(ruleset.as_bytes())
            .map_err(|err| format!("write nft ruleset: {err}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|err| format!("wait {nft_bin}: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "{nft_bin} -f - failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Probes `nft list table ip filter` using `nft_bin` for Docker `FORWARD`
/// policy and `DOCKER-USER` pass-through status (#304).
#[must_use]
pub fn probe_docker_forward_posture_with_bin(
    nft_bin: &str,
    iface_prefix: &str,
) -> DockerForwardPosture {
    let Ok(out) = Command::new(nft_bin)
        .args(["list", "table", "ip", "filter"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return DockerForwardPosture::AllowOrAbsent;
    };
    if !out.status.success() {
        return DockerForwardPosture::AllowOrAbsent;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_ip_filter_forward_posture(&text, iface_prefix)
}

fn reconcile_docker_user_passthrough_with_bin(
    nft_bin: &str,
    config: &VethPoolConfig,
    auto_enabled: bool,
) -> Result<bool, String> {
    let posture = probe_docker_forward_posture_with_bin(nft_bin, &config.iface_prefix);
    let iface_glob = format!("{}*", config.iface_prefix);
    match plan_docker_user_reconcile(posture, &config.iface_prefix, auto_enabled) {
        DockerUserReconcileAction::NoOp => Ok(false),
        DockerUserReconcileAction::WarnNoDockerUserChain => {
            tracing::warn!(
                engine = %config.engine_tag,
                iface_glob = %iface_glob,
                "host `table ip filter` chain `FORWARD` has `policy drop` without `DOCKER-USER`; direct-egress sandbox traffic may be dropped unless forwarded explicitly"
            );
            Ok(false)
        }
        DockerUserReconcileAction::WarnAutoBypassDisabled => {
            tracing::warn!(
                engine = %config.engine_tag,
                iface_glob = %iface_glob,
                "host `ip filter FORWARD` has `policy drop` (Docker) and MABOX_DOCKER_USER_AUTO_BYPASS=false; direct egress requires: nft insert rule ip filter DOCKER-USER iifname \"{iface_glob}\" accept && nft insert rule ip filter DOCKER-USER oifname \"{iface_glob}\" ct state established,related accept"
            );
            Ok(false)
        }
        DockerUserReconcileAction::InstallRules(rules) => {
            apply_nft_ruleset_with_bin(nft_bin, &rules)?;
            tracing::info!(
                engine = %config.engine_tag,
                iface_glob = %iface_glob,
                nft_table = %config.nft_table,
                "installed scoped ip filter DOCKER-USER pass-through rules for direct-egress sandbox traffic (IMDS/egress enforcement remains in inet table)"
            );
            Ok(true)
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn cleanup_docker_user_passthrough_with_bin(nft_bin: &str, config: &VethPoolConfig) -> usize {
    let Ok(out) = Command::new(nft_bin)
        .args(["-a", "list", "chain", "ip", "filter", "DOCKER-USER"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return 0;
    };
    if !out.status.success() {
        return 0;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let handles = parse_docker_user_rule_handles(&text, &config.iface_prefix);
    if handles.is_empty() {
        return 0;
    }
    let cleanup = render_docker_user_cleanup_rules(&handles);
    if apply_nft_ruleset_with_bin(nft_bin, &cleanup).is_ok() {
        handles.len()
    } else {
        0
    }
}

/// Execution backend for [`VethSlotPool`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VethPoolBackend {
    /// Real Linux `ip netns` + `ip link` + `nft -f -` invocations.
    #[default]
    LinuxSystem,
    /// Deterministic non-root test backend (renders and persists all `nftables`
    /// rulesets without invoking privileged `ip` or `nft` binaries).
    DryRun,
}

/// Configuration for one engine's [`VethSlotPool`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VethPoolConfig {
    /// Short lowercase identifier for this engine (`"crun"`, `"gv"`, `"kata"`).
    pub engine_tag: String,
    /// Short host interface prefix (max 4 chars so `<prefix><slot>h` fits IFNAMSIZ=15,
    /// e.g. `"mbxc"` for `crun`, `"mbxg"` for `gVisor`).
    pub iface_prefix: String,
    /// First two IPv4 octets for the engine's `/16` subnet (e.g. `(10, 200)` -> `10.200.0.0/16`).
    pub subnet_prefix: (u8, u8),
    /// Single shared host `nftables` table name (e.g. `"mbx_crun_fw"`, `"mbx_gv_fw"`).
    pub nft_table: String,
    /// Target number of pre-created `(netns, veth)` slots kept ready off the hot path.
    /// `0` disables background pre-warming (falls back to on-demand provisioning inside
    /// the same single-table `nftables` layout).
    pub prewarm_target: usize,
    /// Maximum slot index (`1..=max_slots`, at most `16_383` for a `/16` of `/30`s).
    pub max_slots: u32,
    /// Linux vs dry-run execution backend.
    pub backend: VethPoolBackend,
}

impl VethPoolConfig {
    /// Standard L1 `crun` pool (`10.200.0.0/16`, `mbxc<slot>h`, `mbx_crun_fw`).
    #[must_use]
    pub fn for_crun(backend: VethPoolBackend, prewarm_target: usize) -> Self {
        Self {
            engine_tag: "crun".to_owned(),
            iface_prefix: "mbxc".to_owned(),
            subnet_prefix: (10, 200),
            nft_table: "mbx_crun_fw".to_owned(),
            prewarm_target,
            max_slots: 16_383,
            backend,
        }
    }

    /// Standard L2 `gVisor` pool (`10.201.0.0/16`, `mbxg<slot>h`, `mbx_gv_fw`).
    #[must_use]
    pub fn for_gvisor(backend: VethPoolBackend, prewarm_target: usize) -> Self {
        Self {
            engine_tag: "gv".to_owned(),
            iface_prefix: "mbxg".to_owned(),
            subnet_prefix: (10, 201),
            nft_table: "mbx_gv_fw".to_owned(),
            prewarm_target,
            max_slots: 16_383,
            backend,
        }
    }

    /// Canonical `/16` CIDR string for this pool (e.g. `"10.200.0.0/16"`).
    #[must_use]
    pub fn subnet_cidr(&self) -> String {
        format!("{}.{}.0.0/16", self.subnet_prefix.0, self.subnet_prefix.1)
    }

    /// Computes deterministic `(host_ip, container_ip)` `/30` pair for `slot` (`1..=max_slots`).
    ///
    /// # Errors
    ///
    /// Returns an error if `slot == 0` or `slot > self.max_slots`.
    pub fn slot_ips(&self, slot: u32) -> Result<(Ipv4Addr, Ipv4Addr), String> {
        if slot == 0 || slot > self.max_slots.min(16_383) {
            return Err(format!(
                "{} network slot {slot} out of range 1..={}",
                self.engine_tag,
                self.max_slots.min(16_383)
            ));
        }
        let base = slot * 4;
        let oct3 = u8::try_from((base >> 8) & 0xff).unwrap_or(0);
        let oct4 = u8::try_from(base & 0xff).unwrap_or(0);
        Ok((
            Ipv4Addr::new(self.subnet_prefix.0, self.subnet_prefix.1, oct3, oct4 + 1),
            Ipv4Addr::new(self.subnet_prefix.0, self.subnet_prefix.1, oct3, oct4 + 2),
        ))
    }

    /// Builds canonical names `(netns_name, netns_path, host_veth, container_veth)` for `slot`.
    #[must_use]
    pub fn slot_names(&self, slot: u32) -> (String, PathBuf, String, String) {
        let netns_name = format!("mbx_{}_{slot}", self.engine_tag);
        let netns_path = PathBuf::from("/var/run/netns").join(&netns_name);
        let host_veth = format!("{}{slot}h", self.iface_prefix);
        let container_veth = format!("{}{slot}c", self.iface_prefix);
        (netns_name, netns_path, host_veth, container_veth)
    }
}

fn default_tproxy_fwmark() -> u32 {
    crate::egress_proxy::MABOX_TPROXY_FWMARK
}

fn default_tproxy_route_table() -> u32 {
    crate::egress_proxy::MABOX_TPROXY_ROUTE_TABLE
}

/// Host-wide shared transparent L7 egress ports (`IP_TRANSPARENT` `TPROXY` TCP
/// listener for arbitrary ports + managed UDP/TCP DNS responder) and Linux
/// fwmark routing metadata (`Issue #286`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransparentEgressPorts {
    pub dns_port: u16,
    pub tproxy_port: u16,
    #[serde(default = "default_tproxy_fwmark")]
    pub fwmark: u32,
    #[serde(default = "default_tproxy_route_table")]
    pub route_table: u32,
}

/// Live `veth` + `netns` attachment leased from [`VethSlotPool`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VethSlotAttachment {
    pub slot: u32,
    pub netns_name: String,
    pub netns_path: PathBuf,
    pub host_veth: String,
    pub container_veth: String,
    pub host_ip: Ipv4Addr,
    pub container_ip: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_port: Option<u16>,
    /// Optional host transparent L7 DNS/HTTP/TLS interception ports (`nftables`
    /// `prerouting` DNAT + `udp dport 443 drop`, Issue #286).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transparent_egress: Option<TransparentEgressPorts>,
    pub imds_blocked: bool,
    pub nft_table: String,
    pub ruleset_path: PathBuf,
    /// `true` when this slot came from the pre-warmed pool (zero `ip` syscalls on acquire).
    #[serde(default)]
    pub from_prewarm_pool: bool,
}

/// Live telemetry counters for a [`VethSlotPool`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VethSlotPoolStats {
    pub prewarmed_ready: usize,
    pub in_use: usize,
    pub pending_recycle: usize,
    pub total_acquired: u64,
    pub pool_hits: u64,
    pub cold_allocations: u64,
}

#[derive(Clone, Debug)]
struct PrewarmedSlot {
    slot: u32,
    host_ip: Ipv4Addr,
    container_ip: Ipv4Addr,
    netns_name: String,
    netns_path: PathBuf,
    host_veth: String,
    container_veth: String,
}

struct PoolState {
    /// Authoritative pure Sans-I/O bounded slot pool FSM (`NetworkSlotPoolFsm`).
    /// Tracks `Provisioning | Ready | InUse | QueuedRecycle | Recycling` so a
    /// slot undergoing off-lock reset can NEVER be double-allocated or reclaimed.
    fsm: NetworkSlotPoolState,
    descriptors: BTreeMap<u32, PrewarmedSlot>,
    vmap_attached_slots: std::collections::BTreeSet<u32>,
    base_table_initialized: bool,
    total_acquired: u64,
    pool_hits: u64,
    cold_allocations: u64,
}

impl PoolState {
    fn new(max_slots: u32) -> Self {
        Self {
            fsm: NetworkSlotPoolState::new(max_slots.min(16_383)),
            descriptors: BTreeMap::new(),
            vmap_attached_slots: std::collections::BTreeSet::new(),
            base_table_initialized: false,
            total_acquired: 0,
            pool_hits: 0,
            cold_allocations: 0,
        }
    }
}

struct PoolInner {
    config: VethPoolConfig,
    ebpf: EbpfFirewallPlane,
    state: Mutex<PoolState>,
    cv: Condvar,
}

/// Engine-agnostic pre-allocated `netns` + `veth` slot pool backed by one
/// shared host `nftables` table with unconditional cloud IMDS blocking.
pub struct VethSlotPool {
    inner: Arc<PoolInner>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for VethSlotPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VethSlotPool")
            .field("engine_tag", &self.inner.config.engine_tag)
            .field("nft_table", &self.inner.config.nft_table)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl Drop for VethSlotPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

type SharedVethPoolMap = BTreeMap<(String, String), Weak<VethSlotPool>>;
static SHARED_LINUX_VETH_POOLS: OnceLock<Mutex<SharedVethPoolMap>> = OnceLock::new();

impl VethSlotPool {
    /// Returns a process-wide shared [`VethSlotPool`] for `(engine_tag, nft_table)`
    /// when `config.backend == VethPoolBackend::LinuxSystem` so multi-shard
    /// runtimes (e.g., 16 worker shards in `mabox dev` / `mabox-node-agent`)
    /// share one slot allocator, one pre-warmer thread, and one host `nftables`
    /// table instead of colliding on identical `mbx_<tag>_<slot>` netns/veth
    /// names (`RTNETLINK answers: No such device`).
    ///
    /// Uses [`Weak`] entries so the pool shuts down and releases automatically
    /// once all shards drop. [`VethPoolBackend::DryRun`] always returns an
    /// isolated pool for deterministic unit tests.
    #[must_use]
    pub fn shared_or_new(config: VethPoolConfig) -> Arc<Self> {
        if config.backend != VethPoolBackend::LinuxSystem {
            return Arc::new(Self::new(config));
        }
        let key = (config.engine_tag.clone(), config.nft_table.clone());
        let registry = SHARED_LINUX_VETH_POOLS.get_or_init(|| Mutex::new(BTreeMap::new()));
        let mut guard = registry.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        let pool = Arc::new(Self::new(config));
        guard.insert(key, Arc::downgrade(&pool));
        pool
    }

    /// Creates a new [`VethSlotPool`], auto-negotiates eBPF `TCX` enforcement
    /// (falling back seamlessly to `nftables`), initializes the single host
    /// `nftables` base table (on [`VethPoolBackend::LinuxSystem`]), and starts
    /// the background pre-warmer / recycler thread when `prewarm_target > 0`.
    #[must_use]
    pub fn new(config: VethPoolConfig) -> Self {
        let ebpf = if config.backend == VethPoolBackend::LinuxSystem {
            EbpfFirewallPlane::new_auto(&config.engine_tag)
        } else {
            EbpfFirewallPlane::new_dry_run(FirewallBackendMode::Nftables)
        };
        Self::new_with_ebpf_plane(config, ebpf)
    }

    /// Creates a new [`VethSlotPool`] with an explicit [`EbpfFirewallPlane`]
    /// (used for deterministic eBPF `TCX` vs `nftables` dry-run testing).
    #[must_use]
    pub fn new_with_ebpf_plane(config: VethPoolConfig, ebpf: EbpfFirewallPlane) -> Self {
        let max_slots = config.max_slots;
        let inner = Arc::new(PoolInner {
            config,
            ebpf,
            state: Mutex::new(PoolState::new(max_slots)),
            cv: Condvar::new(),
        });

        // Pre-initialize the single host nftables table once and reconcile
        // Docker `ip filter DOCKER-USER` coexistence when `FORWARD` defaults to drop (#304).
        if inner.config.backend == VethPoolBackend::LinuxSystem {
            let base_rules = render_base_host_nft_table(&inner.config);
            if apply_nft_ruleset(&base_rules).is_ok()
                && let Ok(mut guard) = inner.state.lock()
            {
                guard.base_table_initialized = true;
            }
            let auto_enabled = docker_user_auto_bypass_enabled(
                std::env::var("MABOX_DOCKER_USER_AUTO_BYPASS")
                    .ok()
                    .as_deref(),
            );
            if let Err(err) =
                reconcile_docker_user_passthrough_with_bin("nft", &inner.config, auto_enabled)
            {
                tracing::warn!(
                    engine = %inner.config.engine_tag,
                    error = %err,
                    "failed to install ip filter DOCKER-USER pass-through rules; direct egress may be dropped by Docker FORWARD policy"
                );
            }
        } else if let Ok(mut guard) = inner.state.lock() {
            guard.base_table_initialized = true;
        }

        let worker_handle = if inner.config.prewarm_target > 0 {
            let bg = Arc::clone(&inner);
            thread::Builder::new()
                .name(format!("mabox-veth-pool-{}", inner.config.engine_tag))
                .spawn(move || pool_worker_loop(&bg))
                .ok()
        } else {
            None
        };

        // Kick the background thread to immediately pre-warm `prewarm_target` slots.
        inner.cv.notify_all();

        Self {
            inner,
            worker: Mutex::new(worker_handle),
        }
    }

    /// Returns this pool's immutable configuration.
    #[must_use]
    pub fn config(&self) -> &VethPoolConfig {
        &self.inner.config
    }

    /// Returns the active negotiated firewall backend (`EbpfTc` vs `Nftables`).
    #[must_use]
    pub fn firewall_backend(&self) -> FirewallBackendMode {
        self.inner.ebpf.mode()
    }

    /// Returns live O(1) eBPF `TCX` map update telemetry for this pool.
    #[must_use]
    pub fn ebpf_stats(&self) -> EbpfFirewallStats {
        self.inner.ebpf.stats()
    }

    /// Returns a point-in-time snapshot of pool utilization and hit counters.
    #[must_use]
    pub fn stats(&self) -> VethSlotPoolStats {
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        VethSlotPoolStats {
            prewarmed_ready: guard.fsm.ready_count(),
            in_use: guard.fsm.in_use_count(),
            pending_recycle: guard.fsm.pending_recycle_count(),
            total_acquired: guard.total_acquired,
            pool_hits: guard.pool_hits,
            cold_allocations: guard.cold_allocations,
        }
    }

    /// Reserves an already-live slot index discovered during Track A reattach
    /// so future `acquire()` calls never collide with reattached containers.
    pub fn reserve_slot(&self, slot: u32) -> bool {
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let reserved = guard.fsm.reserve_reattached(slot);
        if reserved {
            guard.descriptors.remove(&slot);
        }
        reserved
    }

    /// Waits up to `timeout` for at least `target` pre-warmed slots to become ready.
    pub fn wait_until_ready(&self, target: usize, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while guard.fsm.ready_count() < target && !guard.fsm.shutdown {
            let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
                break;
            };
            let (next, _) = self
                .inner
                .cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            guard = next;
        }
        guard.fsm.ready_count() >= target
    }

    /// Returns all slot IDs currently owned by this pool (`in_use`, `ready`,
    /// `recycle`, `provisioning`, and mid-reset `recycling`) so startup orphan
    /// reclaim never deletes live pre-warmed, recycling, or Track A reattached
    /// slots (migrating PR #69).
    #[must_use]
    pub fn active_slot_ids(&self) -> BTreeSet<u32> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fsm
            .active_slot_ids()
    }

    fn pop_healthy_ready_slot(&self) -> Option<PrewarmedSlot> {
        loop {
            let candidate = {
                let mut guard = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let slot = guard.fsm.pop_ready_for_use()?;
                let desc = guard
                    .descriptors
                    .remove(&slot)
                    .or_else(|| build_slot_descriptor(&self.inner.config, slot).ok())?;
                self.inner.cv.notify_all();
                desc
            };
            if self.inner.config.backend == VethPoolBackend::LinuxSystem
                && !slot_kernel_healthy(&candidate)
            {
                teardown_linux_veth_slot(&candidate);
                let mut guard = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                guard.fsm.release_direct(candidate.slot);
                self.inner.cv.notify_all();
                continue;
            }
            return Some(candidate);
        }
    }

    /// Acquires one isolated `/30` `(netns, veth)` slot with atomic per-slot
    /// `nftables` rules enforcing `policy` and unconditional cloud IMDS denial.
    ///
    /// Pops a pre-warmed healthy slot in **O(1)** when available (skipping all
    /// `ip` syscalls on the hot path); otherwise allocates a fresh slot on demand.
    ///
    /// # Errors
    ///
    /// Returns an error if the pool is exhausted, a network rule is invalid,
    /// or Linux `ip`/`nft` provisioning fails.
    pub fn acquire(
        &self,
        policy: &NetworkPolicy,
        proxy_port: Option<u16>,
        bundle_dir: &Path,
    ) -> Result<VethSlotAttachment, String> {
        self.acquire_with_transparent(policy, proxy_port, None, bundle_dir)
    }

    /// Acquires one isolated `/30` `(netns, veth)` slot with optional
    /// transparent L7 DNS/HTTP/TLS `nftables` DNAT + QUIC-block rules (Issue #286).
    /// Acquires a slot with optional transparent L7 DNS/HTTP/TLS interception
    /// (`Issue #286`), delegating to [`Self::acquire_with_transparent_and_dns`]
    /// with no private host DNS allowlist.
    ///
    /// # Errors
    ///
    /// Returns an error if the pool is exhausted, a network rule is invalid,
    /// or Linux `ip`/`nft` provisioning fails.
    pub fn acquire_with_transparent(
        &self,
        policy: &NetworkPolicy,
        proxy_port: Option<u16>,
        transparent_egress: Option<TransparentEgressPorts>,
        bundle_dir: &Path,
    ) -> Result<VethSlotAttachment, String> {
        self.acquire_with_transparent_and_dns(
            policy,
            proxy_port,
            transparent_egress,
            &[],
            bundle_dir,
        )
    }

    /// Acquires a slot with optional transparent L7 DNS/HTTP/TLS interception
    /// (`Issue #286`) and explicit direct-egress UDP/TCP port-53 pass-through
    /// for inherited private/VPC IPv4 resolvers (`Issue #304`).
    ///
    /// # Errors
    ///
    /// Returns an error if the pool is exhausted, a network rule is invalid,
    /// or Linux `ip`/`nft` provisioning fails.
    #[allow(clippy::too_many_lines)]
    pub fn acquire_with_transparent_and_dns(
        &self,
        policy: &NetworkPolicy,
        proxy_port: Option<u16>,
        transparent_egress: Option<TransparentEgressPorts>,
        direct_dns_servers: &[Ipv4Addr],
        bundle_dir: &Path,
    ) -> Result<VethSlotAttachment, String> {
        let (slot_entry, from_prewarm) = if let Some(ready) = self.pop_healthy_ready_slot() {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.total_acquired = guard.total_acquired.saturating_add(1);
            guard.pool_hits = guard.pool_hits.saturating_add(1);
            (ready, true)
        } else {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let slot = guard.fsm.allocate_cold_skipping(|_| false).ok_or_else(|| {
                format!(
                    "{} network slot pool exhausted",
                    self.inner.config.engine_tag
                )
            })?;
            guard.total_acquired = guard.total_acquired.saturating_add(1);
            guard.cold_allocations = guard.cold_allocations.saturating_add(1);
            let built = build_slot_descriptor(&self.inner.config, slot)?;
            (built, false)
        };

        if !from_prewarm
            && self.inner.config.backend == VethPoolBackend::LinuxSystem
            && let Err(err) = provision_linux_veth_slot(&slot_entry)
        {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.fsm.release_direct(slot_entry.slot);
            return Err(err);
        }

        let ruleset_path = bundle_dir.join("nftables.conf");
        let attachment = VethSlotAttachment {
            slot: slot_entry.slot,
            netns_name: slot_entry.netns_name.clone(),
            netns_path: slot_entry.netns_path.clone(),
            host_veth: slot_entry.host_veth.clone(),
            container_veth: slot_entry.container_veth.clone(),
            host_ip: slot_entry.host_ip,
            container_ip: slot_entry.container_ip,
            proxy_port,
            transparent_egress,
            imds_blocked: true,
            nft_table: self.inner.config.nft_table.clone(),
            ruleset_path: ruleset_path.clone(),
            from_prewarm_pool: from_prewarm,
        };

        let attach_vmap = {
            let guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            !guard.vmap_attached_slots.contains(&attachment.slot)
        };
        let slot_rules = match render_slot_nftables_rules_with_dns(
            &self.inner.config,
            &attachment,
            policy,
            attach_vmap,
            direct_dns_servers,
        ) {
            Ok(r) => r,
            Err(err) => {
                self.release_failed_slot(slot_entry, from_prewarm);
                return Err(err);
            }
        };
        if let Err(err) = fs::write(&ruleset_path, &slot_rules) {
            self.release_failed_slot(slot_entry, from_prewarm);
            return Err(format!("write {}: {err}", ruleset_path.display()));
        }

        let egress_rule_count = policy
            .rules
            .iter()
            .filter(|r| r.direction == NetworkDirection::Egress)
            .count();
        let ebpf_only_candidate = can_enforce_veth_policy_via_ebpf_only(
            self.inner.ebpf.is_ebpf_active(),
            transparent_egress.is_some(),
            egress_rule_count,
        );
        let mut ebpf_enforced_only = false;
        if self.inner.ebpf.is_ebpf_active() {
            if ebpf_only_candidate {
                if self
                    .inner
                    .ebpf
                    .apply_slot_policy(
                        &attachment.host_veth,
                        policy,
                        attachment.container_ip,
                        attachment.host_ip,
                        attachment.proxy_port,
                        Some(53),
                    )
                    .is_ok()
                {
                    ebpf_enforced_only = true;
                }
            } else {
                // Transparent L7 TPROXY or >16-rule policies still retain O(1) eBPF
                // IMDS blocking, anti-spoofing, and atomic `fenced = 1` cutover while
                // delegating TPROXY / extended rule sets to `nftables`.
                let passthrough_policy = NetworkPolicy {
                    allow_private_ips: true,
                    ..NetworkPolicy::default()
                };
                let _ = self.inner.ebpf.apply_slot_policy(
                    &attachment.host_veth,
                    &passthrough_policy,
                    attachment.container_ip,
                    attachment.host_ip,
                    attachment.proxy_port,
                    Some(53),
                );
            }
        }

        if self.inner.config.backend == VethPoolBackend::LinuxSystem {
            // Ensure the shared base table exists (in case `nft flush ruleset` ran externally).
            let needs_base = !self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .base_table_initialized;
            if needs_base {
                let base_rules = render_base_host_nft_table(&self.inner.config);
                if let Err(err) = apply_nft_ruleset(&base_rules) {
                    self.release_failed_slot(slot_entry, from_prewarm);
                    return Err(err);
                }
                self.inner
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .base_table_initialized = true;
            }
            if should_apply_linux_veth_slot_nft(ebpf_enforced_only)
                && let Err(err) = apply_nft_ruleset(&slot_rules)
            {
                self.release_failed_slot(slot_entry, from_prewarm);
                return Err(err);
            }
        }
        if should_record_veth_vmap_slot(attach_vmap, ebpf_enforced_only) {
            self.inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .vmap_attached_slots
                .insert(attachment.slot);
        }

        Ok(attachment)
    }

    fn release_failed_slot(&self, slot_entry: PrewarmedSlot, from_prewarm: bool) {
        if self.inner.config.backend == VethPoolBackend::LinuxSystem && !from_prewarm {
            self.inner.ebpf.detach_interface(&slot_entry.host_veth);
            teardown_linux_veth_slot(&slot_entry);
        }
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let slot = slot_entry.slot;
        if guard.fsm.release_to_recycle(slot, from_prewarm) {
            guard.descriptors.insert(slot, slot_entry);
            self.inner.cv.notify_all();
        }
    }

    /// Immediately fences a sandbox's L2/L3 `veth` egress channel prior to
    /// `pause`, migration, preemption drain, or `destroy` (migrating PR #68):
    /// when eBPF `TCX` is active, flips `fenced = 1` in the per-slot BPF
    /// `HashMap` in O(1) microseconds (zero netlink reload); otherwise brings
    /// `<host_veth>` `DOWN`, flushes slot `conntrack`, and writes
    /// `<bundle_dir>/egress-fenced`.
    ///
    /// # Errors
    ///
    /// Returns an error string if fencing the host interface fails.
    pub fn fence_slot(&self, att: &VethSlotAttachment, bundle_dir: &Path) -> Result<(), String> {
        if bundle_dir.exists() {
            let state_label = if self.inner.ebpf.is_ebpf_active() {
                "ebpf_fenced"
            } else {
                "down"
            };
            let _ = fs::write(
                bundle_dir.join(EGRESS_FENCED_MARKER_FILENAME),
                format!("iface={} state={state_label}\n", att.host_veth),
            );
        }
        if self.inner.ebpf.try_fence_interface(&att.host_veth) {
            return Ok(());
        }
        if self.inner.config.backend == VethPoolBackend::LinuxSystem {
            let link_res = set_linux_veth_state(&att.host_veth, false);
            flush_linux_veth_conntrack(att.container_ip);
            link_res?;
        }
        Ok(())
    }

    /// Lifts a previous [`Self::fence_slot`] on a live same-node `resume`:
    /// restores `fenced = 0` in the eBPF `HashMap` in O(1) when active (or
    /// brings `<host_veth>` back `UP`) and removes `<bundle_dir>/egress-fenced`.
    ///
    /// # Errors
    ///
    /// Returns an error string if lifting the fence fails.
    pub fn unfence_slot(&self, att: &VethSlotAttachment, bundle_dir: &Path) -> Result<(), String> {
        if self.inner.ebpf.try_unfence_interface(&att.host_veth) {
            let _ = fs::remove_file(bundle_dir.join(EGRESS_FENCED_MARKER_FILENAME));
            return Ok(());
        }
        if self.inner.config.backend == VethPoolBackend::LinuxSystem {
            set_linux_veth_state(&att.host_veth, true)?;
        }
        let _ = fs::remove_file(bundle_dir.join(EGRESS_FENCED_MARKER_FILENAME));
        Ok(())
    }

    /// Releases a leased slot, immediately resetting its eBPF map entry to
    /// fail-closed (or stripping its dynamic `nftables` allow rules) and
    /// returning it to the warm recycle pool (or tearing it down when pooling
    /// is disabled).
    pub fn release(&self, att: &VethSlotAttachment) {
        let ebpf_reset_ok = self
            .inner
            .ebpf
            .try_reset_interface_fail_closed(&att.host_veth);
        let has_vmap_nft = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .vmap_attached_slots
            .contains(&att.slot);
        if should_flush_linux_veth_nft_on_release(
            self.inner.config.backend,
            ebpf_reset_ok,
            has_vmap_nft,
        ) {
            let flush = render_slot_nftables_remove(&self.inner.config, att);
            let _ = apply_nft_ruleset(&flush);
        }

        let slot_entry = PrewarmedSlot {
            slot: att.slot,
            host_ip: att.host_ip,
            container_ip: att.container_ip,
            netns_name: att.netns_name.clone(),
            netns_path: att.netns_path.clone(),
            host_veth: att.host_veth.clone(),
            container_veth: att.container_veth.clone(),
        };

        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let keep_for_pool = self.inner.config.prewarm_target > 0;
        if guard.fsm.release_to_recycle(att.slot, keep_for_pool) {
            guard.descriptors.insert(att.slot, slot_entry);
            self.inner.cv.notify_all();
        } else {
            let had_vmap = guard.vmap_attached_slots.remove(&att.slot);
            drop(guard);
            self.inner.ebpf.detach_interface(&slot_entry.host_veth);
            if should_destroy_linux_veth_nft_on_release(self.inner.config.backend, had_vmap) {
                let remove = render_slot_nftables_destroy(&self.inner.config, att);
                let _ = apply_nft_ruleset(&remove);
            }
            if should_teardown_linux_veth_slot(self.inner.config.backend) {
                teardown_linux_veth_slot(&slot_entry);
            }
        }
    }

    /// Shuts down the background pre-warmer thread and tears down all idle
    /// pre-warmed slots (leaving any live in-use slots untouched for Track A).
    pub fn shutdown(&self) {
        let (idle_slots, remaining_in_use): (Vec<PrewarmedSlot>, usize) = {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.fsm.shutdown {
                return;
            }
            let drained_ids = guard.fsm.shutdown_drain_idle();
            let in_use = guard.fsm.in_use_count();
            self.inner.cv.notify_all();
            let slots = drained_ids
                .into_iter()
                .filter_map(|slot| {
                    guard
                        .descriptors
                        .remove(&slot)
                        .or_else(|| build_slot_descriptor(&self.inner.config, slot).ok())
                })
                .collect();
            (slots, in_use)
        };
        if let Ok(mut handle_guard) = self.worker.lock()
            && let Some(handle) = handle_guard.take()
        {
            let _ = handle.join();
        }
        for slot in &idle_slots {
            self.inner.ebpf.detach_interface(&slot.host_veth);
        }
        if self.inner.config.backend == VethPoolBackend::LinuxSystem {
            for slot in &idle_slots {
                teardown_linux_veth_slot(slot);
            }
            #[cfg(target_os = "linux")]
            if should_cleanup_docker_user_on_shutdown(remaining_in_use) {
                let _ = cleanup_docker_user_passthrough_with_bin("nft", &self.inner.config);
            }
            #[cfg(not(target_os = "linux"))]
            let _ = remaining_in_use;
        }
    }
}

fn build_slot_descriptor(config: &VethPoolConfig, slot: u32) -> Result<PrewarmedSlot, String> {
    let (host_ip, container_ip) = config.slot_ips(slot)?;
    let (netns_name, netns_path, host_veth, container_veth) = config.slot_names(slot);
    Ok(PrewarmedSlot {
        slot,
        host_ip,
        container_ip,
        netns_name,
        netns_path,
        host_veth,
        container_veth,
    })
}

fn handle_post_prewarm_backoff(
    inner: &Arc<PoolInner>,
    ok: bool,
    consecutive_errors: &mut u32,
    slot_id: u32,
) {
    if ok {
        *consecutive_errors = 0;
        return;
    }
    let backoff_ms = mabox_core::fsm::node::compute_jittered_backoff_ms(
        *consecutive_errors,
        100,
        5_000,
        u64::from(slot_id),
    );
    *consecutive_errors = consecutive_errors.saturating_add(1);
    let guard = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
    if guard.fsm.shutdown {
        return;
    }
    let _ = inner
        .cv
        .wait_timeout(guard, Duration::from_millis(backoff_ms));
}

fn pool_worker_loop(inner: &Arc<PoolInner>) {
    let mut consecutive_provision_errors: u32 = 0;
    loop {
        let (to_recycle, should_prewarm) = {
            let mut guard = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
            // Park cleanly whenever no recycles are pending AND either ready target
            // is satisfied OR the pool is exhausted at `max_slots` (INV-S41, zero CPU spin).
            while guard.fsm.worker_should_wait(inner.config.prewarm_target) {
                guard = inner.cv.wait(guard).unwrap_or_else(PoisonError::into_inner);
            }
            if guard.fsm.shutdown {
                return;
            }
            let recycle = guard.fsm.begin_recycle().and_then(|slot| {
                guard
                    .descriptors
                    .remove(&slot)
                    .or_else(|| build_slot_descriptor(&inner.config, slot).ok())
            });
            let reserved = if recycle.is_none() {
                guard
                    .fsm
                    .begin_prewarm(inner.config.prewarm_target)
                    .and_then(|slot| build_slot_descriptor(&inner.config, slot).ok())
            } else {
                None
            };
            (recycle, reserved)
        };

        if let Some(recycled) = to_recycle {
            let slot_id = recycled.slot;
            let keep = {
                let guard = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
                !guard.fsm.shutdown && guard.fsm.ready_count() < inner.config.prewarm_target
            };
            let ok = if keep {
                if inner.config.backend == VethPoolBackend::LinuxSystem {
                    reset_linux_veth_slot(&recycled).is_ok()
                } else {
                    true
                }
            } else {
                false
            };
            let (kept_in_ready, should_teardown) = {
                let mut guard = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
                let below_target = guard.fsm.ready_count() < inner.config.prewarm_target;
                let kept = guard.fsm.finish_recycle(slot_id, ok, below_target);
                if kept {
                    guard.descriptors.insert(slot_id, recycled.clone());
                    inner.cv.notify_all();
                    (true, false)
                } else {
                    // Only tear down host netns/veth if the slot wasn't stolen by Track A reattach!
                    let owned_by_reattach = guard.fsm.active_slot_ids().contains(&slot_id);
                    (false, !owned_by_reattach)
                }
            };
            if !kept_in_ready
                && should_teardown
                && inner.config.backend == VethPoolBackend::LinuxSystem
            {
                inner.ebpf.detach_interface(&recycled.host_veth);
                teardown_linux_veth_slot(&recycled);
            }
            continue;
        }

        if let Some(new_slot) = should_prewarm {
            let slot_id = new_slot.slot;
            let ok = if inner.config.backend == VethPoolBackend::LinuxSystem {
                provision_linux_veth_slot(&new_slot).is_ok()
            } else {
                true
            };
            if ok {
                let _ = inner.ebpf.ensure_interface_attached(&new_slot.host_veth);
            }
            let (kept_in_ready, should_teardown) = {
                let mut guard = inner.state.lock().unwrap_or_else(PoisonError::into_inner);
                let kept = guard.fsm.finish_prewarm(slot_id, ok);
                if kept {
                    guard.descriptors.insert(slot_id, new_slot.clone());
                    inner.cv.notify_all();
                    (true, false)
                } else {
                    let owned_by_reattach = guard.fsm.active_slot_ids().contains(&slot_id);
                    (false, ok && !owned_by_reattach)
                }
            };
            #[allow(clippy::collapsible_if)]
            if !kept_in_ready {
                if should_teardown && inner.config.backend == VethPoolBackend::LinuxSystem {
                    inner.ebpf.detach_interface(&new_slot.host_veth);
                    teardown_linux_veth_slot(&new_slot);
                }
            }
            handle_post_prewarm_backoff(inner, ok, &mut consecutive_provision_errors, slot_id);
        }
    }
}

/// Renders the one-time base host `nftables` table enforcing unconditional
/// cloud IMDS denial across the entire engine `/16` subnet, O(1) `vmap`
/// dispatch for `input`/`forward`/`dnat`/`tproxy`, and shared host `TPROXY`
/// socket fast-path marking.
#[must_use]
pub fn render_base_host_nft_table(config: &VethPoolConfig) -> String {
    let tbl = &config.nft_table;
    let subnet = config.subnet_cidr();
    let iface_glob = format!("{}*", config.iface_prefix);
    let fwmark = crate::egress_proxy::MABOX_TPROXY_FWMARK;
    format!(
        "add table inet {tbl}\n\
table inet {tbl} {{\n\
  map in_dispatch {{\n\
    type ifname : verdict\n\
  }}\n\
  map fwd_in_dispatch {{\n\
    type ifname : verdict\n\
  }}\n\
  map fwd_out_dispatch {{\n\
    type ifname : verdict\n\
  }}\n\
  map dnat_dispatch {{\n\
    type ifname : verdict\n\
  }}\n\
  map tproxy_dispatch {{\n\
    type ifname : verdict\n\
  }}\n\
  chain tproxy_prerouting {{\n\
    type filter hook prerouting priority mangle; policy accept;\n\
  }}\n\
  chain input {{\n\
    type filter hook input priority 0; policy accept;\n\
  }}\n\
  chain forward {{\n\
    type filter hook forward priority 0; policy accept;\n\
  }}\n\
  chain prerouting {{\n\
    type nat hook prerouting priority dstnat; policy accept;\n\
  }}\n\
  chain postrouting {{\n\
    type nat hook postrouting priority srcnat; policy accept;\n\
  }}\n\
}}\n\
flush chain inet {tbl} tproxy_prerouting\n\
add rule inet {tbl} tproxy_prerouting iifname \"{iface_glob}\" ip daddr 169.254.169.254 drop\n\
add rule inet {tbl} tproxy_prerouting iifname \"{iface_glob}\" ip daddr 169.254.0.0/16 drop\n\
add rule inet {tbl} tproxy_prerouting iifname \"{iface_glob}\" meta l4proto tcp socket transparent 1 meta mark set {fwmark:#x} accept\n\
add rule inet {tbl} tproxy_prerouting iifname vmap @tproxy_dispatch\n\
flush chain inet {tbl} input\n\
add rule inet {tbl} input iifname \"{iface_glob}\" ip daddr 169.254.169.254 drop\n\
add rule inet {tbl} input iifname \"{iface_glob}\" ip daddr 169.254.0.0/16 drop\n\
add rule inet {tbl} input iifname \"{iface_glob}\" ip6 daddr fe80::/10 drop\n\
add rule inet {tbl} input iifname \"{iface_glob}\" ct state established,related accept\n\
add rule inet {tbl} input iifname vmap @in_dispatch\n\
flush chain inet {tbl} forward\n\
add rule inet {tbl} forward ip saddr {subnet} ip daddr 169.254.169.254 drop\n\
add rule inet {tbl} forward ip saddr {subnet} ip daddr 169.254.0.0/16 drop\n\
add rule inet {tbl} forward iifname \"{iface_glob}\" ip6 daddr fe80::/10 drop\n\
add rule inet {tbl} forward iifname \"{iface_glob}\" ct state established,related accept\n\
add rule inet {tbl} forward oifname \"{iface_glob}\" ct state established,related accept\n\
add rule inet {tbl} forward iifname vmap @fwd_in_dispatch\n\
add rule inet {tbl} forward oifname vmap @fwd_out_dispatch\n\
flush chain inet {tbl} prerouting\n\
add rule inet {tbl} prerouting iifname vmap @dnat_dispatch\n\
flush chain inet {tbl} postrouting\n\
add rule inet {tbl} postrouting ip saddr {subnet} oifname != \"{iface_glob}\" masquerade\n"
    )
}

/// Renders the atomic per-slot `nftables` update inside the shared engine table
/// (always enforcing unconditional IMDS drop + anti-spoofing + optional proxy
/// port + transparent DNAT + explicit L3/L4 rules + `DirectTcp` ingress).
///
/// # Errors
///
/// Returns an error if any explicit rule in `policy.rules` fails validation.
pub fn render_slot_nftables_rules(
    config: &VethPoolConfig,
    att: &VethSlotAttachment,
    policy: &NetworkPolicy,
) -> Result<String, String> {
    render_slot_nftables_rules_with_vmap(config, att, policy, true)
}

/// Renders an atomic per-slot `nftables` update, emitting O(1) `vmap` element
/// registrations only when `attach_vmap` is `true` so slot recycling never
/// duplicates jump rules.
///
/// # Errors
///
/// Returns an error if any explicit rule in `policy.rules` fails validation.
pub fn render_slot_nftables_rules_with_vmap(
    config: &VethPoolConfig,
    att: &VethSlotAttachment,
    policy: &NetworkPolicy,
    attach_vmap: bool,
) -> Result<String, String> {
    render_slot_nftables_rules_with_dns(config, att, policy, attach_vmap, &[])
}

/// Renders an atomic per-slot `nftables` update with optional UDP/TCP port-53
/// pass-through rules for inherited private/VPC IPv4 resolvers when direct
/// egress is enabled (`Issue #304`). Unconditional cloud IMDS (`169.254.0.0/16`)
/// drops are ALWAYS evaluated first and can never be bypassed.
///
/// # Errors
///
/// Returns an error if any explicit rule in `policy.rules` fails validation.
#[allow(clippy::too_many_lines)]
pub fn render_slot_nftables_rules_with_dns(
    config: &VethPoolConfig,
    att: &VethSlotAttachment,
    policy: &NetworkPolicy,
    attach_vmap: bool,
    direct_dns_servers: &[Ipv4Addr],
) -> Result<String, String> {
    use std::fmt::Write as _;

    for rule in &policy.rules {
        validate_network_rule(rule).map_err(|e| e.to_string())?;
    }

    let tbl = &config.nft_table;
    let in_chain = format!("in_{}", att.slot);
    let fwd_chain = format!("fwd_{}", att.slot);
    let dnat_chain = format!("dnat_{}", att.slot);
    let tproxy_chain = format!("tproxy_{}", att.slot);
    let mut out = String::new();

    // Ensure shared table + per-slot chains exist and flush stale slot rules atomically.
    let _ = writeln!(out, "table inet {tbl} {{");
    let _ = writeln!(out, "  chain {in_chain} {{");
    let _ = writeln!(
        out,
        "    iifname \"{}\" ip saddr != {} drop",
        att.host_veth, att.container_ip
    );
    let _ = writeln!(out, "    ip daddr 169.254.169.254 drop");
    let _ = writeln!(out, "    ip daddr 169.254.0.0/16 drop");
    let _ = writeln!(out, "    ip6 daddr fe80::/10 drop");
    if let Some(port) = att.proxy_port {
        let _ = writeln!(
            out,
            "    iifname \"{}\" ip saddr {} ip daddr {} tcp dport {port} accept",
            att.host_veth, att.container_ip, att.host_ip
        );
    }
    if let Some(tp) = att.transparent_egress {
        let _ = writeln!(
            out,
            "    iifname \"{}\" ip saddr {} meta l4proto tcp meta mark {:#x} accept",
            att.host_veth, att.container_ip, tp.fwmark
        );
        let _ = writeln!(
            out,
            "    iifname \"{}\" ip saddr {} ip daddr {} udp dport {} accept",
            att.host_veth, att.container_ip, att.host_ip, tp.dns_port
        );
        let _ = writeln!(
            out,
            "    iifname \"{}\" ip saddr {} ip daddr {} tcp dport {} accept",
            att.host_veth, att.container_ip, att.host_ip, tp.dns_port
        );
    }
    let _ = writeln!(
        out,
        "    iifname \"{}\" ct state established,related accept",
        att.host_veth
    );
    let _ = writeln!(out, "    iifname \"{}\" drop", att.host_veth);
    let _ = writeln!(out, "  }}");

    let _ = writeln!(out, "  chain {tproxy_chain} {{");
    if let Some(tp) = att.transparent_egress {
        // Always drop spoofed source IPs and IMDS / link-local BEFORE TPROXY.
        let _ = writeln!(
            out,
            "    iifname \"{}\" ip saddr != {} drop",
            att.host_veth, att.container_ip
        );
        let _ = writeln!(out, "    ip daddr 169.254.169.254 drop");
        let _ = writeln!(out, "    ip daddr 169.254.0.0/16 drop");
        // Transparently steer ALL non-DNS outbound TCP (any destination port)
        // into the host-wide IP_TRANSPARENT socket without rewriting dst_ip/port.
        let _ = writeln!(
            out,
            "    iifname \"{}\" ip saddr {} ip daddr != {} tcp dport != 53 meta mark set {:#x} tproxy ip to 127.0.0.1:{} accept",
            att.host_veth, att.container_ip, att.host_ip, tp.fwmark, tp.tproxy_port
        );
    }
    let _ = writeln!(out, "  }}");

    let _ = writeln!(out, "  chain {dnat_chain} {{");
    if let Some(tp) = att.transparent_egress {
        // Always drop IMDS / link-local BEFORE managed DNS DNAT.
        let _ = writeln!(out, "    ip daddr 169.254.169.254 drop");
        let _ = writeln!(out, "    ip daddr 169.254.0.0/16 drop");
        let _ = writeln!(
            out,
            "    iifname \"{}\" ip saddr {} udp dport 53 dnat ip to {}:{}",
            att.host_veth, att.container_ip, att.host_ip, tp.dns_port
        );
        let _ = writeln!(
            out,
            "    iifname \"{}\" ip saddr {} tcp dport 53 dnat ip to {}:{}",
            att.host_veth, att.container_ip, att.host_ip, tp.dns_port
        );
    }
    let _ = writeln!(out, "  }}");

    let _ = writeln!(out, "  chain {fwd_chain} {{");
    if att.transparent_egress.is_some() {
        // Prevent IPv6 egress from bypassing IPv4 transparent L7 DNAT.
        let _ = writeln!(
            out,
            "    iifname \"{}\" meta nfproto != ipv4 drop",
            att.host_veth
        );
    }
    let _ = writeln!(
        out,
        "    iifname \"{}\" ip saddr != {} drop",
        att.host_veth, att.container_ip
    );
    // Unconditional cloud IMDS / link-local drop even if allow_private_ips=true.
    let _ = writeln!(out, "    ip daddr 169.254.169.254 drop");
    let _ = writeln!(out, "    ip daddr 169.254.0.0/16 drop");
    let _ = writeln!(out, "    ip6 daddr fe80::/10 drop");
    if att.transparent_egress.is_some() {
        // Block QUIC/HTTP3 bypass over UDP 443/80 so all HTTPS/HTTP traffic
        // flows through TCP SNI / MITM interception (Issue #286).
        let _ = writeln!(out, "    iifname \"{}\" udp dport 443 drop", att.host_veth);
        let _ = writeln!(out, "    iifname \"{}\" udp dport 80 drop", att.host_veth);
    }
    let l7_enforced = att.transparent_egress.is_some()
        || !policy.allowed_hosts.is_empty()
        || !policy.blocked_hosts.is_empty()
        || policy.upstream_proxy.is_some();
    if !l7_enforced && policy.default_egress == NetworkAction::Allow && !policy.allow_private_ips {
        for dns_ip in direct_dns_servers {
            if dns_ip.is_private() || is_cgnat_ipv4(*dns_ip) {
                let _ = writeln!(
                    out,
                    "    iifname \"{}\" ip daddr {dns_ip} udp dport 53 accept",
                    att.host_veth
                );
                let _ = writeln!(
                    out,
                    "    iifname \"{}\" ip daddr {dns_ip} tcp dport 53 accept",
                    att.host_veth
                );
            }
        }
    }
    if !policy.allow_private_ips {
        for cidr in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "127.0.0.0/8",
            "100.64.0.0/10",
        ] {
            let _ = writeln!(
                out,
                "    iifname \"{}\" ip daddr {cidr} drop",
                att.host_veth
            );
        }
    }
    let _ = writeln!(
        out,
        "    iifname \"{}\" ct state established,related accept",
        att.host_veth
    );
    let _ = writeln!(
        out,
        "    oifname \"{}\" ct state established,related accept",
        att.host_veth
    );
    // Allow host -> container DirectTcp ingress (HTTP/WS Serverless & proxy).
    let _ = writeln!(
        out,
        "    oifname \"{}\" ip daddr {} accept",
        att.host_veth, att.container_ip
    );

    for rule in &policy.rules {
        if rule.direction != NetworkDirection::Egress {
            continue;
        }
        let verdict = match rule.action {
            NetworkAction::Allow => "accept",
            NetworkAction::Deny => "drop",
        };
        let proto = rule.protocol.trim().to_ascii_lowercase();
        let port_clause = if (proto == "tcp" || proto == "udp") && rule.port_start > 0 {
            if rule.port_start == rule.port_end || rule.port_end == 0 {
                format!(" {proto} dport {}", rule.port_start)
            } else {
                format!(" {proto} dport {}-{}", rule.port_start, rule.port_end)
            }
        } else if proto == "icmp" {
            " ip protocol icmp".to_owned()
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "    iifname \"{}\" ip daddr {}{port_clause} {verdict}",
            att.host_veth, rule.cidr
        );
    }

    // When L7 egress interception or domain allowlist/blocklist/upstream proxy
    // is active, drop non-intercepted direct L3 forward traffic by default
    // (explicit L3 `policy.rules` above still take precedence).
    let default_verdict = if l7_enforced {
        "drop"
    } else {
        match policy.default_egress {
            NetworkAction::Allow => "accept",
            NetworkAction::Deny => "drop",
        }
    };
    let _ = writeln!(out, "    iifname \"{}\" {default_verdict}", att.host_veth);
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}");

    // Atomic flush + repopulate hooks cleanly on re-acquire.
    let mut atomic = String::new();
    let _ = writeln!(atomic, "add table inet {tbl}");
    let _ = writeln!(atomic, "add chain inet {tbl} {in_chain}");
    let _ = writeln!(atomic, "flush chain inet {tbl} {in_chain}");
    let _ = writeln!(atomic, "add chain inet {tbl} {fwd_chain}");
    let _ = writeln!(atomic, "flush chain inet {tbl} {fwd_chain}");
    let _ = writeln!(atomic, "add chain inet {tbl} {dnat_chain}");
    let _ = writeln!(atomic, "flush chain inet {tbl} {dnat_chain}");
    let _ = writeln!(atomic, "add chain inet {tbl} {tproxy_chain}");
    let _ = writeln!(atomic, "flush chain inet {tbl} {tproxy_chain}");
    atomic.push_str(&out);
    if attach_vmap {
        let _ = writeln!(
            atomic,
            "add element inet {tbl} in_dispatch {{ \"{}\" : jump {in_chain} }}",
            att.host_veth
        );
        let _ = writeln!(
            atomic,
            "add element inet {tbl} fwd_in_dispatch {{ \"{}\" : jump {fwd_chain} }}",
            att.host_veth
        );
        let _ = writeln!(
            atomic,
            "add element inet {tbl} fwd_out_dispatch {{ \"{}\" : jump {fwd_chain} }}",
            att.host_veth
        );
        let _ = writeln!(
            atomic,
            "add element inet {tbl} dnat_dispatch {{ \"{}\" : jump {dnat_chain} }}",
            att.host_veth
        );
        let _ = writeln!(
            atomic,
            "add element inet {tbl} tproxy_dispatch {{ \"{}\" : jump {tproxy_chain} }}",
            att.host_veth
        );
    }
    Ok(atomic)
}

/// Renders an atomic per-slot `nftables` reset (flushing dynamic rules back to
/// default-deny when a container stops and the slot enters async recycle).
#[must_use]
pub fn render_slot_nftables_remove(config: &VethPoolConfig, att: &VethSlotAttachment) -> String {
    let tbl = &config.nft_table;
    let in_chain = format!("in_{}", att.slot);
    let fwd_chain = format!("fwd_{}", att.slot);
    let dnat_chain = format!("dnat_{}", att.slot);
    let tproxy_chain = format!("tproxy_{}", att.slot);
    format!(
        "flush chain inet {tbl} {in_chain}\n\
add rule inet {tbl} {in_chain} iifname \"{}\" drop\n\
flush chain inet {tbl} {fwd_chain}\n\
add rule inet {tbl} {fwd_chain} iifname \"{}\" drop\n\
flush chain inet {tbl} {dnat_chain}\n\
flush chain inet {tbl} {tproxy_chain}\n",
        att.host_veth, att.host_veth
    )
}

/// Renders the full vmap + chain teardown when a non-pooled slot is permanently destroyed.
#[must_use]
pub fn render_slot_nftables_destroy(config: &VethPoolConfig, att: &VethSlotAttachment) -> String {
    let tbl = &config.nft_table;
    let in_chain = format!("in_{}", att.slot);
    let fwd_chain = format!("fwd_{}", att.slot);
    let dnat_chain = format!("dnat_{}", att.slot);
    let tproxy_chain = format!("tproxy_{}", att.slot);
    let iface = &att.host_veth;
    format!(
        "delete element inet {tbl} in_dispatch {{ \"{iface}\" }}\n\
delete element inet {tbl} fwd_in_dispatch {{ \"{iface}\" }}\n\
delete element inet {tbl} fwd_out_dispatch {{ \"{iface}\" }}\n\
delete element inet {tbl} dnat_dispatch {{ \"{iface}\" }}\n\
delete element inet {tbl} tproxy_dispatch {{ \"{iface}\" }}\n\
flush chain inet {tbl} {in_chain}\n\
delete chain inet {tbl} {in_chain}\n\
flush chain inet {tbl} {fwd_chain}\n\
delete chain inet {tbl} {fwd_chain}\n\
flush chain inet {tbl} {dnat_chain}\n\
delete chain inet {tbl} {dnat_chain}\n\
flush chain inet {tbl} {tproxy_chain}\n\
delete chain inet {tbl} {tproxy_chain}\n"
    )
}

fn run_ip(args: &[&str]) -> Result<(), String> {
    let out = Command::new("ip")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|err| format!("spawn ip {args:?}: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "ip {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn run_ip_batch(netns: Option<&str>, force: bool, script: &str) -> Result<(), String> {
    let mut cmd = Command::new("ip");
    if let Some(ns) = netns {
        cmd.args(["-n", ns]);
    }
    if force {
        cmd.arg("-force");
    }
    cmd.args(["-batch", "-"]);
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("spawn ip -batch - (netns={netns:?}): {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|err| format!("write ip -batch - script: {err}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|err| format!("wait ip -batch -: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "ip -batch - (netns={netns:?}) failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn render_veth_host_ip_batch(slot: &PrewarmedSlot, host_cidr: &str) -> String {
    format!(
        "netns add {}\n\
link add {} type veth peer name {} netns {}\n\
addr add {host_cidr} dev {}\n\
link set dev {} up\n",
        slot.netns_name,
        slot.host_veth,
        slot.container_veth,
        slot.netns_name,
        slot.host_veth,
        slot.host_veth
    )
}

fn render_veth_netns_ip_batch(slot: &PrewarmedSlot, container_cidr: &str, gw: &str) -> String {
    format!(
        "link set lo up\n\
link set {} name eth0\n\
addr add {container_cidr} dev eth0\n\
link set dev eth0 up\n\
route add default via {gw} dev eth0\n",
        slot.container_veth
    )
}

fn render_veth_teardown_ip_batch(slot: &PrewarmedSlot) -> String {
    format!(
        "link del dev {}\nnetns delete {}\n",
        slot.host_veth, slot.netns_name
    )
}

fn apply_nft_ruleset(ruleset: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("spawn nft: {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(ruleset.as_bytes())
            .map_err(|err| format!("write nft ruleset: {err}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|err| format!("wait nft: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "nft -f - failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn provision_linux_veth_slot(slot: &PrewarmedSlot) -> Result<(), String> {
    let host_cidr = format!("{}/30", slot.host_ip);
    let container_cidr = format!("{}/30", slot.container_ip);
    let gw = slot.host_ip.to_string();

    // Only spawn cleanup if a leftover netns/veth actually exists from a prior crash.
    #[cfg(target_os = "linux")]
    let has_leftover = Path::new(&format!("/sys/class/net/{}", slot.host_veth)).exists()
        || slot.netns_path.exists()
        || Path::new(&format!("/run/netns/{}", slot.netns_name)).exists();
    #[cfg(not(target_os = "linux"))]
    let has_leftover = true;
    if has_leftover {
        teardown_linux_veth_slot(slot);
    }

    let res: Result<(), String> = (|| {
        let host_batch = render_veth_host_ip_batch(slot, &host_cidr);
        run_ip_batch(None, false, &host_batch)?;
        let netns_batch = render_veth_netns_ip_batch(slot, &container_cidr, &gw);
        run_ip_batch(Some(&slot.netns_name), false, &netns_batch)?;
        Ok(())
    })();
    if let Err(err) = res {
        teardown_linux_veth_slot(slot);
        return Err(err);
    }
    Ok(())
}

fn reset_linux_veth_slot(slot: &PrewarmedSlot) -> Result<(), String> {
    // Re-verify the netns + veth pair is healthy and ensure host_veth is UP
    // (restoring carrier if the previous sandbox was egress-fenced before destroy).
    if slot_kernel_healthy(slot)
        && run_ip(&["link", "set", &slot.host_veth, "up"]).is_ok()
        && run_ip(&["-n", &slot.netns_name, "link", "show", "eth0"]).is_ok()
    {
        return Ok(());
    }
    provision_linux_veth_slot(slot)
}

fn slot_kernel_healthy(slot: &PrewarmedSlot) -> bool {
    #[cfg(target_os = "linux")]
    {
        let ns_ok = slot.netns_path.exists()
            || Path::new(&format!("/run/netns/{}", slot.netns_name)).exists();
        let veth_ok = Path::new(&format!("/sys/class/net/{}", slot.host_veth)).exists();
        ns_ok && veth_ok
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = slot;
        true
    }
}

#[allow(clippy::unnecessary_wraps)]
fn set_linux_veth_state(host_veth: &str, up: bool) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let state = if up { "up" } else { "down" };
        run_ip(&["link", "set", host_veth, state])
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (host_veth, up);
        Ok(())
    }
}

fn flush_linux_veth_conntrack(container_ip: Ipv4Addr) {
    #[cfg(target_os = "linux")]
    {
        let ip = container_ip.to_string();
        for flag in ["-s", "-d"] {
            let _ = Command::new("conntrack")
                .args(["-D", flag, &ip])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = container_ip;
    }
}

/// Parses orphaned slot IDs for a [`VethPoolConfig`] from observed host netns
/// names (`mbx_<engine_tag>_<slot>`) and host veth names (`<iface_prefix><slot>h`),
/// strictly sparing every slot listed in `preserve_slots` (live pre-warmed,
/// in-use, and Track A reattached slots — migrating PR #69).
#[must_use]
pub fn parse_orphan_veth_slot_ids(
    config: &VethPoolConfig,
    netns_names: &[String],
    netdev_names: &[String],
    preserve_slots: &BTreeSet<u32>,
) -> Vec<u32> {
    let ns_prefix = format!("mbx_{}_", config.engine_tag);
    let dev_prefix = &config.iface_prefix;
    let mut found = BTreeSet::new();
    for ns in netns_names {
        if let Some(raw) = ns.strip_prefix(&ns_prefix)
            && let Ok(slot) = raw.parse::<u32>()
            && slot > 0
            && !preserve_slots.contains(&slot)
        {
            found.insert(slot);
        }
    }
    for dev in netdev_names {
        if let Some(rest) = dev.strip_prefix(dev_prefix)
            && let Some(raw) = rest.strip_suffix('h')
            && let Ok(slot) = raw.parse::<u32>()
            && slot > 0
            && !preserve_slots.contains(&slot)
        {
            found.insert(slot);
        }
    }
    found.into_iter().collect()
}

fn teardown_linux_veth_slot(slot: &PrewarmedSlot) {
    let batch = render_veth_teardown_ip_batch(slot);
    let _ = run_ip_batch(None, true, &batch);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn veth_slot_pool_prewarms_acquires_in_o1_reserves_reattach_and_blocks_imds() {
        let dir = std::env::temp_dir().join(format!("mabox-veth-pool-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let cfg = VethPoolConfig::for_crun(VethPoolBackend::DryRun, 3);
        let pool = VethSlotPool::new(cfg.clone());
        assert!(
            pool.wait_until_ready(3, Duration::from_secs(2)),
            "prewarm worker must populate 3 ready slots"
        );
        assert_eq!(pool.stats().prewarmed_ready, 3);

        // Reserve slot 10 as if Track A reattached a live container on slot 10.
        assert!(pool.reserve_slot(10));

        // First acquire must hit the pre-warmed pool (O(1), zero cold alloc).
        let net_policy = NetworkPolicy {
            allow_private_ips: true,
            ..NetworkPolicy::default()
        };
        let att1 = pool
            .acquire(&net_policy, Some(18443), &dir)
            .expect("acquire pooled slot");
        assert!(att1.from_prewarm_pool);
        assert_ne!(att1.slot, 10);
        assert!(att1.imds_blocked);
        let rules = fs::read_to_string(&att1.ruleset_path).expect("read rendered nft");
        assert!(rules.contains("table inet mbx_crun_fw"));
        assert!(rules.contains("ip daddr 169.254.169.254 drop"));
        assert!(rules.contains("ip daddr 169.254.0.0/16 drop"));
        assert!(rules.contains("ip6 daddr fe80::/10 drop"));
        assert!(rules.contains("tcp dport 18443 accept"));
        // O(1) vmap dispatch replaces per-slot linear input/forward jump rules
        // and preserves the #292 regression guard against invalid `comment ... jump`.
        let slot = att1.slot;
        assert!(
            rules.contains(&format!(
                "add element inet mbx_crun_fw in_dispatch {{ \"{}\" : jump in_{slot} }}",
                att1.host_veth
            )),
            "input vmap dispatch must target in_{slot}: {rules}"
        );
        assert!(
            rules.contains(&format!(
                "add element inet mbx_crun_fw fwd_in_dispatch {{ \"{}\" : jump fwd_{slot} }}",
                att1.host_veth
            )),
            "forward iifname vmap dispatch must target fwd_{slot}: {rules}"
        );
        assert!(
            rules.contains(&format!(
                "add element inet mbx_crun_fw fwd_out_dispatch {{ \"{}\" : jump fwd_{slot} }}",
                att1.host_veth
            )),
            "forward oifname vmap dispatch must target fwd_{slot}: {rules}"
        );
        assert!(
            !rules.contains(&format!("comment \"slot:{slot}\" jump")),
            "nftables v1.0.2 rejects `comment` before `jump`: {rules}"
        );

        let base = render_base_host_nft_table(&cfg);
        assert!(base.contains("table inet mbx_crun_fw"));
        assert!(base.contains("ip saddr 10.200.0.0/16 ip daddr 169.254.169.254 drop"));

        assert_eq!(pool.stats().pool_hits, 1);
        assert_eq!(pool.stats().cold_allocations, 0);

        // Egress fencing writes the audit marker and unfence clears it cleanly.
        pool.fence_slot(&att1, &dir).expect("fence slot");
        assert!(dir.join(EGRESS_FENCED_MARKER_FILENAME).is_file());
        pool.unfence_slot(&att1, &dir).expect("unfence slot");
        assert!(!dir.join(EGRESS_FENCED_MARKER_FILENAME).exists());

        // Startup orphan reclaim preserves live active & pre-warmed slots (PR #69).
        let active = pool.active_slot_ids();
        assert!(active.contains(&att1.slot));
        assert!(active.contains(&10));
        let mut netns: Vec<String> = active.iter().map(|s| format!("mbx_crun_{s}")).collect();
        netns.push("mbx_crun_99".to_owned());
        let mut netdevs: Vec<String> = active.iter().map(|s| format!("mbxc{s}h")).collect();
        netdevs.push("mbxc99h".to_owned());
        assert_eq!(
            parse_orphan_veth_slot_ids(&cfg, &netns, &netdevs, &active),
            vec![99]
        );

        // Releasing recycles the slot back into the ready pool asynchronously.
        pool.release(&att1);
        assert!(pool.wait_until_ready(3, Duration::from_secs(2)));

        pool.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn transparent_egress_slot_renders_dns_http_tls_dnat_and_blocks_quic_udp_443() {
        let cfg = VethPoolConfig::for_gvisor(VethPoolBackend::DryRun, 0);
        let pool = VethSlotPool::new(cfg.clone());
        let dir = std::env::temp_dir().join(format!(
            "mabox-veth-transparent-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let net_policy = NetworkPolicy {
            default_egress: NetworkAction::Allow,
            allowed_hosts: vec!["api.github.com".to_owned()],
            ..NetworkPolicy::default()
        };
        let tp = TransparentEgressPorts {
            dns_port: 15353,
            tproxy_port: 15001,
            fwmark: crate::egress_proxy::MABOX_TPROXY_FWMARK,
            route_table: crate::egress_proxy::MABOX_TPROXY_ROUTE_TABLE,
        };
        let att = pool
            .acquire_with_transparent(&net_policy, None, Some(tp), &dir)
            .expect("acquire transparent slot");
        assert!(att.proxy_port.is_none());
        assert_eq!(att.transparent_egress, Some(tp));

        let rules = fs::read_to_string(&att.ruleset_path).expect("read nftables.conf");
        let imds_pos = rules
            .find("ip daddr 169.254.0.0/16 drop")
            .expect("imds drop in rules");
        let tproxy_pos = rules
            .find("tcp dport != 53 meta mark set 0x4d420000 tproxy ip to 127.0.0.1:15001 accept")
            .expect("tproxy rule in rules");
        assert!(imds_pos < tproxy_pos, "IMDS drop must precede TPROXY");
        let dnat_pos = rules
            .find("udp dport 53 dnat ip to")
            .expect("dns dnat in rules");
        assert!(imds_pos < dnat_pos, "IMDS drop must precede DNS DNAT");
        assert!(rules.contains(":15353"));
        assert!(rules.contains("meta l4proto tcp meta mark 0x4d420000 accept"));
        assert!(rules.contains("udp dport 443 drop"));
        assert!(rules.contains("meta nfproto != ipv4 drop"));
        assert!(rules.contains("tproxy_dispatch"));
        assert!(rules.contains("dnat_dispatch"));
        assert!(rules.contains(&format!("iifname \"{}\" drop", att.host_veth)));

        // Re-rendering for a recycled slot (`attach_vmap = false`) must not duplicate vmap entries.
        let recycled =
            render_slot_nftables_rules_with_vmap(&cfg, &att, &net_policy, false).expect("recycle");
        assert!(!recycled.contains("add element"));

        let destroyed = render_slot_nftables_destroy(&cfg, &att);
        assert!(destroyed.contains("delete element inet mbx_gv_fw tproxy_dispatch"));
        assert!(destroyed.contains("delete chain inet mbx_gv_fw tproxy_1"));

        pool.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn veth_slot_pool_shared_or_new_isolates_dry_run_and_shares_linux_system() {
        let dry_cfg = VethPoolConfig::for_crun(VethPoolBackend::DryRun, 0);
        let d1 = VethSlotPool::shared_or_new(dry_cfg.clone());
        let d2 = VethSlotPool::shared_or_new(dry_cfg);
        assert!(
            !Arc::ptr_eq(&d1, &d2),
            "DryRun backend must return isolated pools for deterministic unit tests"
        );

        let mut linux_cfg = VethPoolConfig::for_crun(VethPoolBackend::LinuxSystem, 0);
        linux_cfg.engine_tag = "muttest".to_owned();
        linux_cfg.nft_table = "mbx_muttest_fw".to_owned();
        let l1 = VethSlotPool::shared_or_new(linux_cfg.clone());
        let l2 = VethSlotPool::shared_or_new(linux_cfg.clone());
        assert!(
            Arc::ptr_eq(&l1, &l2),
            "LinuxSystem pools sharing (engine_tag, nft_table) must reuse one VethSlotPool"
        );
        drop(l1);
        drop(l2);
        let l3 = VethSlotPool::shared_or_new(linux_cfg);
        assert_eq!(
            Arc::strong_count(&l3),
            1,
            "expired Weak entry must be replaced cleanly once all holders drop"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn transparent_egress_ports_serde_defaults_l7_fwd_truth_table_and_release_cleanup() {
        // 1. Serde defaults for `fwmark` and `route_table` when omitted from JSON.
        let parsed: TransparentEgressPorts =
            serde_json::from_str(r#"{"dns_port":15353,"tproxy_port":15001}"#)
                .expect("deserialize transparent ports with defaults");
        assert_eq!(parsed.dns_port, 15353);
        assert_eq!(parsed.tproxy_port, 15001);
        assert_eq!(parsed.fwmark, crate::egress_proxy::MABOX_TPROXY_FWMARK);
        assert_eq!(
            parsed.route_table,
            crate::egress_proxy::MABOX_TPROXY_ROUTE_TABLE
        );

        let dir =
            std::env::temp_dir().join(format!("mabox-veth-l7-truth-table-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // 2. Non-pooled acquire -> direct render helpers -> release removes slot synchronously.
        let cfg = VethPoolConfig::for_crun(VethPoolBackend::DryRun, 0);
        let pool = VethSlotPool::new(cfg.clone());
        let plain_allow = NetworkPolicy {
            default_egress: NetworkAction::Allow,
            ..NetworkPolicy::default()
        };
        let mut att = pool
            .acquire(&plain_allow, None, &dir)
            .expect("acquire slot");
        assert!(pool.active_slot_ids().contains(&att.slot));

        // Direct 3-arg `render_slot_nftables_rules` wrapper must render full rules + vmap.
        let direct_rules =
            render_slot_nftables_rules(&cfg, &att, &plain_allow).expect("direct render");
        assert!(direct_rules.contains("add element inet mbx_crun_fw in_dispatch"));
        assert!(direct_rules.contains("ip daddr 169.254.169.254 drop"));

        // Direct `render_slot_nftables_remove` must flush input, forward, dnat, and tproxy chains.
        let removed = render_slot_nftables_remove(&cfg, &att);
        assert!(removed.contains(&format!("flush chain inet mbx_crun_fw in_{}", att.slot)));
        assert!(removed.contains(&format!("flush chain inet mbx_crun_fw fwd_{}", att.slot)));
        assert!(removed.contains(&format!("flush chain inet mbx_crun_fw dnat_{}", att.slot)));
        assert!(removed.contains(&format!("flush chain inet mbx_crun_fw tproxy_{}", att.slot)));

        // Helper extracting ONLY the `chain fwd_<slot> { ... }` body so `in_<slot>`'s
        // unconditional `iifname "<veth>" drop` never masks the forward default verdict.
        let fwd_default_is_accept = |att_ref: &VethSlotAttachment, pol: &NetworkPolicy| -> bool {
            let rendered = render_slot_nftables_rules_with_vmap(&cfg, att_ref, pol, false)
                .expect("render slot rules");
            let fwd_marker = format!("chain fwd_{} {{", att_ref.slot);
            let fwd_body = rendered
                .split(&fwd_marker)
                .nth(1)
                .expect("fwd chain section")
                .split('}')
                .next()
                .expect("fwd chain close");
            let accept_line = format!("iifname \"{}\" accept", att_ref.host_veth);
            let drop_line = format!("iifname \"{}\" drop", att_ref.host_veth);
            let has_accept = fwd_body.contains(&accept_line);
            let has_drop = fwd_body.contains(&drop_line);
            assert_ne!(
                has_accept, has_drop,
                "fwd chain must have exactly one default verdict: {fwd_body}"
            );
            has_accept
        };

        // Truth table over all 4 `l7_enforced` disjuncts:
        // Case 0: none active + default_egress Allow -> accept.
        att.transparent_egress = None;
        assert!(
            fwd_default_is_accept(&att, &plain_allow),
            "plain Allow with no L7 rules must accept forwarded traffic"
        );

        // Case 1: ONLY transparent_egress active -> drop.
        att.transparent_egress = Some(parsed);
        assert!(
            !fwd_default_is_accept(&att, &plain_allow),
            "transparent_egress alone must drop direct forwarded traffic"
        );
        att.transparent_egress = None;

        // Case 2: ONLY allowed_hosts active -> drop.
        let mut allowed_only = plain_allow.clone();
        allowed_only.allowed_hosts = vec!["api.example.com".to_owned()];
        assert!(
            !fwd_default_is_accept(&att, &allowed_only),
            "allowed_hosts alone must drop direct forwarded traffic"
        );

        // Case 3: ONLY blocked_hosts active -> drop.
        let mut blocked_only = plain_allow.clone();
        blocked_only.blocked_hosts = vec!["evil.example.com".to_owned()];
        assert!(
            !fwd_default_is_accept(&att, &blocked_only),
            "blocked_hosts alone must drop direct forwarded traffic"
        );

        // Case 4: ONLY upstream_proxy active -> drop.
        let mut upstream_only = plain_allow.clone();
        upstream_only.upstream_proxy = Some(mabox_control::UpstreamProxyPolicy {
            endpoint: "http://proxy.internal:8080".to_owned(),
            ..mabox_control::UpstreamProxyPolicy::default()
        });
        assert!(
            !fwd_default_is_accept(&att, &upstream_only),
            "upstream_proxy alone must drop direct forwarded traffic"
        );

        // Releasing a non-pooled slot MUST clear it from `active_slot_ids`.
        pool.release(&att);
        assert!(
            !pool.active_slot_ids().contains(&att.slot),
            "release must remove non-pooled slot from active set"
        );
        pool.shutdown();

        // 3. Pooled recycle attaches vmap on first acquire and omits `add element` on reuse.
        let recycle_cfg = VethPoolConfig::for_crun(VethPoolBackend::DryRun, 1);
        let recycle_pool = VethSlotPool::new(recycle_cfg);
        assert!(recycle_pool.wait_until_ready(1, Duration::from_secs(2)));
        let first = recycle_pool
            .acquire(&plain_allow, None, &dir)
            .expect("first pooled acquire");
        let first_rules = fs::read_to_string(&first.ruleset_path).expect("read first rules");
        assert!(first_rules.contains("add element inet mbx_crun_fw in_dispatch"));
        let first_slot = first.slot;
        recycle_pool.release(&first);
        assert!(recycle_pool.wait_until_ready(1, Duration::from_secs(2)));
        let second = recycle_pool
            .acquire(&plain_allow, None, &dir)
            .expect("second pooled acquire");
        if second.slot == first_slot {
            let second_rules = fs::read_to_string(&second.ruleset_path).expect("read second rules");
            assert!(
                !second_rules.contains("add element"),
                "recycled slot must not duplicate vmap entries: {second_rules}"
            );
        }
        recycle_pool.release(&second);
        recycle_pool.shutdown();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn veth_slot_pool_exhausted_parks_without_busy_spin_issue_145() {
        let dir =
            std::env::temp_dir().join(format!("mabox-veth-exhausted-145-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let mut cfg = VethPoolConfig::for_crun(VethPoolBackend::DryRun, 1);
        cfg.max_slots = 2;
        let pool = VethSlotPool::new(cfg);
        assert!(pool.wait_until_ready(1, Duration::from_secs(2)));

        let policy = NetworkPolicy::default();
        let a1 = pool.acquire(&policy, None, &dir).expect("acquire slot 1");
        let a2 = pool.acquire(&policy, None, &dir).expect("acquire slot 2");
        // Pool is now exhausted (2/2 in-use, ready == 0 < target 1).
        // Worker must park cleanly on cv.wait rather than spinning.
        assert!(pool.acquire(&policy, None, &dir).is_err());
        thread::sleep(Duration::from_millis(20));

        // Releasing a slot wakes the parked worker and recycles back into ready.
        pool.release(&a1);
        assert!(pool.wait_until_ready(1, Duration::from_secs(2)));
        pool.release(&a2);

        // Direct test of `handle_post_prewarm_backoff`: resets counter on `ok`,
        // increments + sleeps bounded backoff on `!ok` while running, and returns
        // immediately on `!ok` once shut down.
        let mut errs = 3_u32;
        super::handle_post_prewarm_backoff(&pool.inner, true, &mut errs, 1);
        assert_eq!(errs, 0);
        let t_err = std::time::Instant::now();
        super::handle_post_prewarm_backoff(&pool.inner, false, &mut errs, 1);
        assert_eq!(errs, 1);
        assert!(t_err.elapsed() >= Duration::from_millis(50));
        pool.shutdown();
        let t_shut = std::time::Instant::now();
        super::handle_post_prewarm_backoff(&pool.inner, false, &mut errs, 1);
        assert_eq!(errs, 2);
        assert!(t_shut.elapsed() < Duration::from_millis(50));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn issue_304_host_dns_inheritance_override_and_private_dns_nft_rules() {
        // 1. Boundary checks for CGNAT and IPv4/IPv6 usability filters.
        assert!(super::is_cgnat_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(super::is_cgnat_ipv4(Ipv4Addr::new(100, 127, 255, 254)));
        assert!(!super::is_cgnat_ipv4(Ipv4Addr::new(100, 63, 255, 255)));
        assert!(!super::is_cgnat_ipv4(Ipv4Addr::new(100, 128, 0, 1)));
        assert!(!super::is_cgnat_ipv4(Ipv4Addr::new(99, 64, 0, 1)));

        assert!(!super::is_usable_container_ipv4_dns(Ipv4Addr::new(
            127, 0, 0, 53
        )));
        assert!(!super::is_usable_container_ipv4_dns(Ipv4Addr::UNSPECIFIED));
        assert!(!super::is_usable_container_ipv4_dns(Ipv4Addr::new(
            169, 254, 169, 254
        )));
        assert!(!super::is_usable_container_ipv4_dns(Ipv4Addr::new(
            224, 0, 0, 1
        )));
        assert!(!super::is_usable_container_ipv4_dns(Ipv4Addr::BROADCAST));
        assert!(super::is_usable_container_ipv4_dns(Ipv4Addr::new(
            10, 0, 0, 2
        )));

        // 2. Parse resolv.conf filtering comments, systemd stub, link-local IMDS, IPv6, duplicates.
        let resolv = "\
# generated by systemd-resolved
; ignored semicolon comment
search corp.internal
nameserver
nameserver 127.0.0.53
nameserver 169.254.169.254
nameserver 0.0.0.0
nameserver 224.0.0.1
nameserver 255.255.255.255
nameserver fe80::1
nameserver 2606:4700:4700::1111
NAMESERVER 10.0.0.2 # vpc dns
nameserver 10.0.0.2
nameserver 100.100.2.136 ; aliyun vpc dns
nameserver not-an-ip
";
        assert_eq!(
            parse_usable_container_dns_servers(resolv),
            vec!["10.0.0.2".to_owned(), "100.100.2.136".to_owned()]
        );

        // 3. Env override accepts valid IPv4 + global IPv6 and rejects loopback/link-local/multicast.
        let env_parsed = parse_dns_servers_override(
            " 127.0.0.1,::1,0.0.0.0,::,169.254.169.254,fe80::1,febf::1,ff02::1,10.1.0.2,2606:4700:4700::1111,fe00::1 10.1.0.2 ",
        );
        assert_eq!(
            env_parsed,
            vec![
                "10.1.0.2".to_owned(),
                "2606:4700:4700::1111".to_owned(),
                "fe00::1".to_owned(),
            ]
        );
        let host_dns = resolve_host_container_dns_servers();
        assert_ne!(host_dns, Vec::<String>::new());
        assert!(
            host_dns.iter().all(|s| s.parse::<IpAddr>().is_ok()),
            "resolved host DNS must contain valid IPs: {host_dns:?}"
        );

        // 4. Resolution priority: env -> primary /etc/resolv.conf -> systemd -> public fallback.
        let stub_only = "nameserver 127.0.0.53\noptions edns0\n";
        let systemd_upstream = "nameserver 172.31.0.2\nnameserver 8.8.4.4\n";
        assert_eq!(
            resolve_container_dns_servers_from_sources(
                Some("9.9.9.9, 10.9.0.2"),
                Some("nameserver 10.0.0.2\n"),
                Some(systemd_upstream),
            ),
            vec!["9.9.9.9".to_owned(), "10.9.0.2".to_owned()]
        );
        // Invalid/loopback-only env override falls through cleanly to primary.
        assert_eq!(
            resolve_container_dns_servers_from_sources(
                Some("127.0.0.53, 169.254.169.254"),
                Some("nameserver 10.0.0.2\n"),
                Some(systemd_upstream),
            ),
            vec!["10.0.0.2".to_owned()]
        );
        // Stub-only /etc/resolv.conf falls through to /run/systemd/resolve/resolv.conf.
        assert_eq!(
            resolve_container_dns_servers_from_sources(
                None,
                Some(stub_only),
                Some(systemd_upstream)
            ),
            vec!["172.31.0.2".to_owned(), "8.8.4.4".to_owned()]
        );
        // Empty/missing all sources falls back to public resolvers.
        assert_eq!(
            resolve_container_dns_servers_from_sources(None, Some(stub_only), None),
            vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()]
        );

        // 5. extract_private_ipv4_dns_servers keeps only non-IMDS private/CGNAT IPv4s.
        let extracted = extract_private_ipv4_dns_servers(&[
            "10.0.0.2".to_owned(),
            "10.0.0.2".to_owned(),
            "100.100.2.136".to_owned(),
            "1.1.1.1".to_owned(),
            "169.254.169.254".to_owned(),
            "127.0.0.53".to_owned(),
            "2606:4700:4700::1111".to_owned(),
        ]);
        assert_eq!(
            extracted,
            vec![Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(100, 100, 2, 136)]
        );

        // 6. Direct-egress nftables allows ONLY UDP/TCP 53 to private/CGNAT DNS after IMDS drop
        //    and before private-CIDR SSRF drop, while never allowing IMDS or L7-enforced bypass.
        let cfg = VethPoolConfig::for_crun(VethPoolBackend::DryRun, 0);
        let att = VethSlotAttachment {
            slot: 7,
            netns_name: "mbx_crun_7".to_owned(),
            netns_path: PathBuf::from("/var/run/netns/mbx_crun_7"),
            host_veth: "mbxc7h".to_owned(),
            container_veth: "mbxc7c".to_owned(),
            host_ip: Ipv4Addr::new(10, 200, 0, 29),
            container_ip: Ipv4Addr::new(10, 200, 0, 30),
            proxy_port: None,
            transparent_egress: None,
            imds_blocked: true,
            nft_table: "mbx_crun_fw".to_owned(),
            ruleset_path: PathBuf::from("/tmp/nft.conf"),
            from_prewarm_pool: false,
        };
        let direct_policy = NetworkPolicy::default(); // default_egress=Allow, allow_private_ips=false
        let dns_list = [
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(100, 100, 2, 136),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(169, 254, 169, 254),
        ];
        let rules =
            render_slot_nftables_rules_with_dns(&cfg, &att, &direct_policy, false, &dns_list)
                .expect("render direct dns rules");
        let imds_pos = rules
            .find("ip daddr 169.254.0.0/16 drop")
            .expect("imds drop");
        let dns_udp_pos = rules
            .find("iifname \"mbxc7h\" ip daddr 10.0.0.2 udp dport 53 accept")
            .expect("private dns udp 53");
        let dns_tcp_pos = rules
            .find("iifname \"mbxc7h\" ip daddr 10.0.0.2 tcp dport 53 accept")
            .expect("private dns tcp 53");
        let cgnat_pos = rules
            .find("iifname \"mbxc7h\" ip daddr 100.100.2.136 udp dport 53 accept")
            .expect("cgnat dns udp 53");
        let ssrf_pos = rules
            .find("iifname \"mbxc7h\" ip daddr 10.0.0.0/8 drop")
            .expect("ssrf drop");
        assert!(imds_pos < dns_udp_pos && dns_udp_pos < ssrf_pos);
        assert!(dns_tcp_pos < ssrf_pos && cgnat_pos < ssrf_pos);
        assert!(!rules.contains("1.1.1.1 udp dport 53"));
        assert!(!rules.contains("169.254.169.254 udp dport 53"));

        // L7-enforced (any of allowed_hosts, blocked_hosts, upstream_proxy, transparent_egress),
        // allow_private_ips=true, or default_egress=Deny must NOT emit direct private DNS port-53 rules.
        let mut l7_allow = NetworkPolicy::default();
        l7_allow.allowed_hosts.push("example.com".to_owned());
        assert!(
            !render_slot_nftables_rules_with_dns(&cfg, &att, &l7_allow, false, &dns_list)
                .expect("render l7 allow")
                .contains("10.0.0.2 udp dport 53")
        );
        let mut l7_block = NetworkPolicy::default();
        l7_block.blocked_hosts.push("evil.com".to_owned());
        assert!(
            !render_slot_nftables_rules_with_dns(&cfg, &att, &l7_block, false, &dns_list)
                .expect("render l7 block")
                .contains("10.0.0.2 udp dport 53")
        );
        let l7_upstream = NetworkPolicy {
            upstream_proxy: Some(mabox_control::UpstreamProxyPolicy {
                endpoint: "http://proxy.internal:3128".to_owned(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(
            !render_slot_nftables_rules_with_dns(&cfg, &att, &l7_upstream, false, &dns_list)
                .expect("render l7 upstream")
                .contains("10.0.0.2 udp dport 53")
        );
        let mut att_tp = att.clone();
        att_tp.transparent_egress = Some(TransparentEgressPorts {
            dns_port: 5353,
            tproxy_port: 15001,
            fwmark: 0x4d42_0000,
            route_table: 100,
        });
        assert!(
            !render_slot_nftables_rules_with_dns(&cfg, &att_tp, &direct_policy, false, &dns_list)
                .expect("render l7 transparent")
                .contains("10.0.0.2 udp dport 53")
        );
        let allow_priv_policy = NetworkPolicy {
            allow_private_ips: true,
            ..Default::default()
        };
        assert!(
            !render_slot_nftables_rules_with_dns(&cfg, &att, &allow_priv_policy, false, &dns_list)
                .expect("render allow_private_ips")
                .contains("10.0.0.2 udp dport 53")
        );

        let deny_policy = NetworkPolicy {
            default_egress: NetworkAction::Deny,
            ..Default::default()
        };
        let deny_rules =
            render_slot_nftables_rules_with_dns(&cfg, &att, &deny_policy, false, &dns_list)
                .expect("render deny");
        assert!(!deny_rules.contains("10.0.0.2 udp dport 53"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn issue_304_docker_forward_policy_drop_detection_render_and_handle_cleanup() {
        let docker_table = "\
table ip filter {
  chain INPUT {
    type filter hook input priority filter; policy accept;
  }
  chain FORWARD {
    type filter hook forward priority filter; policy drop;
    jump DOCKER-USER
    jump DOCKER-ISOLATION-STAGE-1
  }
  chain DOCKER-USER {
    counter packets 10 bytes 600 return
  }
}
";
        assert_eq!(
            parse_ip_filter_forward_posture(docker_table, "mbxc"),
            DockerForwardPosture::DropNeedsDockerUserPassthrough
        );

        let no_du_table = "\
table ip filter {
  chain FORWARD {
    type filter hook forward priority filter; policy drop;
  }
}
";
        assert_eq!(
            parse_ip_filter_forward_posture(no_du_table, "mbxc"),
            DockerForwardPosture::DropWithoutDockerUserChain
        );

        let accept_table = "\
table ip filter {
  chain FORWARD {
    type filter hook forward priority filter; policy accept;
  }
  chain OTHER {
    type filter hook forward priority filter; policy drop;
    iifname \"mbxc*\" accept comment \"mabox-docker-user-mbxc\"
  }
  chain DOCKER-USER {
    iifname \"mbxc*\" drop comment \"mabox-docker-user-mbxc\"
    return
  }
}
";
        assert_eq!(
            parse_ip_filter_forward_posture(accept_table, "mbxc"),
            DockerForwardPosture::AllowOrAbsent
        );

        // Partial / non-accept / unrelated-interface rules in DOCKER-USER must NOT claim installed.
        let partial_table = "\
table ip filter {
  chain FORWARD {
    type filter hook forward priority filter; policy drop;
  }
  chain DOCKER-USER {
    iifname \"mbxc*\" accept
    oifname \"mbxc*\" drop
    iifname \"other0\" accept
    return
  }
}
";
        assert_eq!(
            parse_ip_filter_forward_posture(partial_table, "mbxc"),
            DockerForwardPosture::DropNeedsDockerUserPassthrough
        );
        let reverse_partial_table = "\
table ip filter {
  chain FORWARD {
    type filter hook forward priority filter; policy drop;
  }
  chain DOCKER-USER {
    iifname \"mbxc*\" drop
    oifname \"mbxc*\" ct state established,related accept
    return
  }
}
";
        assert_eq!(
            parse_ip_filter_forward_posture(reverse_partial_table, "mbxc"),
            DockerForwardPosture::DropNeedsDockerUserPassthrough
        );

        // Both untagged iifname+oifname rules satisfy passthrough detection.
        let manual_table = "\
table ip filter {
  chain FORWARD {
    type filter hook forward priority filter; policy drop;
  }
  chain DOCKER-USER {
    iifname \"mbxc*\" accept
    oifname \"mbxc*\" ct state established,related accept
    return
  }
}
";
        assert_eq!(
            parse_ip_filter_forward_posture(manual_table, "mbxc"),
            DockerForwardPosture::DropWithPassthrough
        );

        // Tagged mabox rules render with `insert` so they run ahead of Docker's trailing `return`.
        let rendered = render_docker_user_passthrough_rules("mbxc");
        assert!(rendered.contains(
            "insert rule ip filter DOCKER-USER iifname \"mbxc*\" accept comment \"mabox-docker-user-mbxc\""
        ));
        assert!(rendered.contains(
            "insert rule ip filter DOCKER-USER oifname \"mbxc*\" ct state established,related accept comment \"mabox-docker-user-mbxc\""
        ));

        let installed_table = "\
table ip filter {
  chain FORWARD {
    type filter hook forward priority filter; policy drop;
  }
  chain DOCKER-USER {
    iifname \"mbxc*\" accept comment \"mabox-docker-user-mbxc\" # handle 42
    iifname \"mbxc*\" accept comment \"mabox-docker-user-mbxc\" # handle 42
    oifname \"mbxc*\" ct state established,related accept comment \"mabox-docker-user-mbxc\" # handle 43
    iifname \"mbxg*\" accept comment \"mabox-docker-user-mbxg\" # handle 99
    counter packets 0 bytes 0 return # handle 5
  }
}
";
        assert_eq!(
            parse_ip_filter_forward_posture(installed_table, "mbxc"),
            DockerForwardPosture::DropWithPassthrough
        );
        let handles = parse_docker_user_rule_handles(installed_table, "mbxc");
        assert_eq!(handles, vec![42, 43]);
        assert_eq!(
            render_docker_user_cleanup_rules(&handles),
            "delete rule ip filter DOCKER-USER handle 42\ndelete rule ip filter DOCKER-USER handle 43\n"
        );

        assert!(docker_user_auto_bypass_enabled(None));
        assert!(docker_user_auto_bypass_enabled(Some("")));
        assert!(docker_user_auto_bypass_enabled(Some("true")));
        assert!(docker_user_auto_bypass_enabled(Some("1")));
        assert!(!docker_user_auto_bypass_enabled(Some("false")));
        assert!(!docker_user_auto_bypass_enabled(Some("0")));
        assert!(!docker_user_auto_bypass_enabled(Some("NO")));
        assert!(!docker_user_auto_bypass_enabled(Some("Off")));

        assert!(should_cleanup_docker_user_on_shutdown(0));
        assert!(!should_cleanup_docker_user_on_shutdown(1));
        assert_eq!(
            plan_docker_user_reconcile(DockerForwardPosture::AllowOrAbsent, "mbxc", true),
            DockerUserReconcileAction::NoOp
        );
        assert_eq!(
            plan_docker_user_reconcile(DockerForwardPosture::DropWithPassthrough, "mbxc", true),
            DockerUserReconcileAction::NoOp
        );
        assert_eq!(
            plan_docker_user_reconcile(
                DockerForwardPosture::DropWithoutDockerUserChain,
                "mbxc",
                true
            ),
            DockerUserReconcileAction::WarnNoDockerUserChain
        );
        assert_eq!(
            plan_docker_user_reconcile(
                DockerForwardPosture::DropNeedsDockerUserPassthrough,
                "mbxc",
                false
            ),
            DockerUserReconcileAction::WarnAutoBypassDisabled
        );
        assert_eq!(
            plan_docker_user_reconcile(
                DockerForwardPosture::DropNeedsDockerUserPassthrough,
                "mbxc",
                true
            ),
            DockerUserReconcileAction::InstallRules(render_docker_user_passthrough_rules("mbxc"))
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir()
                .join(format!("mabox-mock-nft-docker-user-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("mkdir");
            let log_file = dir.join("nft.log");
            let mock_nft = dir.join("mock-nft.sh");
            let script = format!(
                "#!/bin/sh\n\
if [ \"$1\" = \"list\" ]; then\n\
  printf 'table ip filter {{\\n  chain FORWARD {{\\n    type filter hook forward priority filter; policy drop;\\n  }}\\n  chain DOCKER-USER {{\\n    return\\n  }}\\n}}\\n'\n\
  exit 0\n\
fi\n\
if [ \"$1\" = \"-a\" ]; then\n\
  printf 'chain DOCKER-USER {{\\n  iifname \"mbxc*\" accept comment \"mabox-docker-user-mbxc\" # handle 77\\n  oifname \"mbxc*\" ct state established,related accept comment \"mabox-docker-user-mbxc\" # handle 78\\n}}\\n'\n\
  exit 0\n\
fi\n\
if [ \"$1\" = \"-f\" ]; then\n\
  cat >> '{}'\n\
  exit 0\n\
fi\n\
exit 1\n",
                log_file.display()
            );
            fs::write(&mock_nft, script).expect("write mock nft");
            fs::set_permissions(&mock_nft, fs::Permissions::from_mode(0o755)).expect("chmod");
            let bin = mock_nft.to_str().expect("utf8 path");
            let cfg = VethPoolConfig::for_crun(VethPoolBackend::DryRun, 0);

            assert_eq!(
                probe_docker_forward_posture_with_bin(bin, "mbxc"),
                DockerForwardPosture::DropNeedsDockerUserPassthrough
            );
            assert!(
                !super::reconcile_docker_user_passthrough_with_bin(bin, &cfg, false)
                    .expect("disabled")
            );
            assert!(
                super::reconcile_docker_user_passthrough_with_bin(bin, &cfg, true)
                    .expect("install")
            );
            assert_eq!(
                super::cleanup_docker_user_passthrough_with_bin(bin, &cfg),
                2
            );
            let logged = fs::read_to_string(&log_file).expect("read nft log");
            assert!(logged.contains("insert rule ip filter DOCKER-USER iifname \"mbxc*\""));
            assert!(logged.contains("delete rule ip filter DOCKER-USER handle 77"));
            assert!(logged.contains("delete rule ip filter DOCKER-USER handle 78"));

            let fail_nft = dir.join("mock-nft-fail.sh");
            fs::write(&fail_nft, "#!/bin/sh\necho 'perm denied' >&2\nexit 1\n")
                .expect("write fail nft");
            fs::set_permissions(&fail_nft, fs::Permissions::from_mode(0o755)).expect("chmod fail");
            let fail_bin = fail_nft.to_str().expect("utf8");
            assert_eq!(
                probe_docker_forward_posture_with_bin(fail_bin, "mbxc"),
                DockerForwardPosture::AllowOrAbsent
            );
            assert!(super::apply_nft_ruleset_with_bin(fail_bin, "flush ruleset").is_err());
            assert_eq!(
                super::cleanup_docker_user_passthrough_with_bin(fail_bin, &cfg),
                0
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn veth_slot_pool_ebpf_tcx_plane_handles_acquire_fence_unfence_release_and_fallback_issue_105()
    {
        assert!(can_enforce_veth_policy_via_ebpf_only(
            true,
            false,
            MAX_EBPF_SLOT_RULES
        ));
        assert!(!can_enforce_veth_policy_via_ebpf_only(false, false, 0));
        assert!(!can_enforce_veth_policy_via_ebpf_only(true, true, 0));
        assert!(!can_enforce_veth_policy_via_ebpf_only(
            true,
            false,
            MAX_EBPF_SLOT_RULES + 1
        ));
        assert!(super::should_apply_linux_veth_slot_nft(false));
        assert!(!super::should_apply_linux_veth_slot_nft(true));
        assert!(super::should_record_veth_vmap_slot(true, false));
        assert!(!super::should_record_veth_vmap_slot(true, true));
        assert!(!super::should_record_veth_vmap_slot(false, false));
        assert!(!super::should_record_veth_vmap_slot(false, true));
        assert!(super::should_flush_linux_veth_nft_on_release(
            VethPoolBackend::LinuxSystem,
            false,
            false
        ));
        assert!(super::should_flush_linux_veth_nft_on_release(
            VethPoolBackend::LinuxSystem,
            true,
            true
        ));
        assert!(!super::should_flush_linux_veth_nft_on_release(
            VethPoolBackend::LinuxSystem,
            true,
            false
        ));
        assert!(!super::should_flush_linux_veth_nft_on_release(
            VethPoolBackend::DryRun,
            false,
            true
        ));
        assert!(super::should_destroy_linux_veth_nft_on_release(
            VethPoolBackend::LinuxSystem,
            true
        ));
        assert!(!super::should_destroy_linux_veth_nft_on_release(
            VethPoolBackend::LinuxSystem,
            false
        ));
        assert!(!super::should_destroy_linux_veth_nft_on_release(
            VethPoolBackend::DryRun,
            true
        ));
        assert!(super::should_teardown_linux_veth_slot(
            VethPoolBackend::LinuxSystem
        ));
        assert!(!super::should_teardown_linux_veth_slot(
            VethPoolBackend::DryRun
        ));

        let dir = std::env::temp_dir().join(format!("mabox-veth-ebpf-105-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // 1) Active eBPF TCX plane: acquire -> fence -> unfence -> release execute as O(1) map updates
        //    and do NOT attach nftables vmap entries on pure L3/L4 policies.
        let cfg = VethPoolConfig::for_crun(VethPoolBackend::DryRun, 0);
        let pool = VethSlotPool::new_with_ebpf_plane(
            cfg.clone(),
            EbpfFirewallPlane::new_dry_run(FirewallBackendMode::EbpfTc),
        );
        assert_eq!(pool.firewall_backend(), FirewallBackendMode::EbpfTc);

        // Policy with >16 INGRESS-only rules (0 egress rules) still runs eBPF-only (kills `direction == Egress` -> `!=`).
        let ingress_only_policy = NetworkPolicy {
            default_egress: NetworkAction::Deny,
            rules: (0..=MAX_EBPF_SLOT_RULES)
                .map(|i| mabox_control::NetworkRule {
                    direction: NetworkDirection::Ingress,
                    action: NetworkAction::Allow,
                    cidr: format!("203.0.113.{i}/32"),
                    port_start: 80,
                    port_end: 80,
                    protocol: "tcp".to_owned(),
                })
                .collect(),
            ..NetworkPolicy::default()
        };
        let att = pool
            .acquire(&ingress_only_policy, Some(18443), &dir)
            .expect("acquire with eBPF");
        assert_eq!(pool.ebpf_stats().policy_updates, 1);
        assert_eq!(pool.ebpf_stats().attached_interfaces, 1);
        let cached_in = pool
            .inner
            .ebpf
            .cached_policy(&att.host_veth)
            .expect("cached policy");
        assert_eq!(cached_in.default_egress_allow, 0);
        assert_eq!(cached_in.rule_count, 0);
        assert!(
            !pool
                .inner
                .state
                .lock()
                .unwrap()
                .vmap_attached_slots
                .contains(&att.slot)
        );

        pool.fence_slot(&att, &dir).expect("O(1) eBPF fence");
        let marker = fs::read_to_string(dir.join(EGRESS_FENCED_MARKER_FILENAME)).unwrap();
        assert!(marker.contains("state=ebpf_fenced"));
        assert_eq!(pool.ebpf_stats().fence_updates, 1);

        pool.unfence_slot(&att, &dir).expect("O(1) eBPF unfence");
        assert!(!dir.join(EGRESS_FENCED_MARKER_FILENAME).exists());
        assert_eq!(pool.ebpf_stats().unfence_updates, 1);

        // 2) Transparent egress slot uses eBPF pass-through (default_allow=1, allow_private=1, IMDS+fence)
        //    AND records vmap for nftables.
        let att_tp = pool
            .acquire_with_transparent(
                &NetworkPolicy::default(),
                None,
                Some(TransparentEgressPorts {
                    tproxy_port: 15001,
                    dns_port: 15053,
                    fwmark: 0x100,
                    route_table: 100,
                }),
                &dir,
            )
            .expect("acquire transparent with eBPF");
        assert_eq!(pool.ebpf_stats().policy_updates, 2);
        let cached_tp = pool
            .inner
            .ebpf
            .cached_policy(&att_tp.host_veth)
            .expect("cached transparent policy");
        assert_eq!(cached_tp.default_egress_allow, 1);
        assert_eq!(cached_tp.allow_private_ips, 1);
        assert!(
            pool.inner
                .state
                .lock()
                .unwrap()
                .vmap_attached_slots
                .contains(&att_tp.slot)
        );

        // Failed acquire with invalid policy releases slot cleanly back without leaking.
        let bad_policy = NetworkPolicy {
            rules: vec![mabox_control::NetworkRule {
                direction: NetworkDirection::Egress,
                action: NetworkAction::Allow,
                cidr: "not-a-cidr".to_owned(),
                port_start: 443,
                port_end: 443,
                protocol: "tcp".to_owned(),
            }],
            ..NetworkPolicy::default()
        };
        assert!(pool.acquire(&bad_policy, None, &dir).is_err());
        assert_eq!(
            pool.stats().in_use,
            2,
            "failed acquire must release slot via release_failed_slot"
        );

        // Release on unpooled config resets fail-closed and detaches eBPF interface cleanly.
        pool.release(&att);
        pool.release(&att_tp);
        assert_eq!(pool.ebpf_stats().release_resets, 2);
        assert_eq!(pool.ebpf_stats().attached_interfaces, 0);
        pool.shutdown();

        // 3) Default DryRun pool falls back to Nftables cleanly and writes `state=down` fence marker.
        let nft_pool = VethSlotPool::new(cfg);
        assert_eq!(nft_pool.firewall_backend(), FirewallBackendMode::Nftables);
        assert_eq!(
            nft_pool.ebpf_stats().backend_mode,
            FirewallBackendMode::Nftables
        );
        let nft_att = nft_pool
            .acquire(&NetworkPolicy::default(), None, &dir)
            .expect("acquire nft fallback");
        nft_pool
            .fence_slot(&nft_att, &dir)
            .expect("nft fallback fence");
        let nft_marker = fs::read_to_string(dir.join(EGRESS_FENCED_MARKER_FILENAME)).unwrap();
        assert!(nft_marker.contains("state=down"));
        nft_pool
            .unfence_slot(&nft_att, &dir)
            .expect("nft fallback unfence");
        nft_pool.release(&nft_att);
        nft_pool.shutdown();

        let _ = fs::remove_dir_all(&dir);
    }
}
