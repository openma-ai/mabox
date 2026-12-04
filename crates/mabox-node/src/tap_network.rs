//! Built-in `virtio-net`/TAP guest networking and native `nftables` L3 CIDR
//! firewalling for `FirecrackerRuntime`.
//!
//! Security & isolation invariants:
//! - Air-gapped zero-NIC mode remains the default (`NetworkMode::Airgapped`
//!   with empty `rules`); TAP interfaces are only created when a sandbox
//!   explicitly requests `NetworkMode::Tap` or L3 CIDR `NetworkRule`s.
//! - Each TAP-enabled sandbox receives an isolated `/30` point-to-point subnet
//!   (`host_ip = .1`, `guest_ip = .2`), a deterministic locally-administered
//!   unicast MAC address, and its own atomic `nftables` `inet` table
//!   (`mbx_fw_<slot>`).
//! - Anti-spoofing (`ip saddr != <guest_ip> drop`), host input isolation, and
//!   anti-SSRF private/metadata IP blocking (RFC1918, `169.254.0.0/16` cloud
//!   IMDS, loopback, CGNAT, multicast, IPv6 ULA/link-local) are enforced by
//!   default whenever `policy.allow_private_ips == false`.
//! - All CIDRs, protocols, and interface names are strictly validated before
//!   rendering `nftables` rulesets (zero shell interpolation; `nft -f -`).

use std::collections::BTreeSet;
use std::env;
use std::fmt::Write as _;
use std::fs;
#[cfg(not(target_os = "linux"))]
use std::io;
#[cfg(target_os = "linux")]
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

fn global_linux_tap_slots() -> &'static Mutex<BTreeSet<u32>> {
    static SLOTS: OnceLock<Mutex<BTreeSet<u32>>> = OnceLock::new();
    SLOTS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

fn host_tap_exists(slot: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/sys/class/net/mbxtap{slot}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = slot;
        false
    }
}

use mabox_control::{
    NetworkAction, NetworkDirection, NetworkPolicy, NetworkRule, validate_network_rule,
};
use mabox_firecracker::{NetworkInterface, RateLimiter, TokenBucket};
use serde::{Deserialize, Serialize};

/// Default parent subnet subdivided into disjoint `/30` point-to-point guest links
/// (supports 16,383 concurrent TAP sandboxes per worker node).
pub const DEFAULT_TAP_SUBNET_CIDR: &str = "172.16.0.0/16";
/// Default recursive DNS servers written to guest `/etc/resolv.conf`.
pub const DEFAULT_TAP_DNS_SERVERS: &[&str] = &["1.1.1.1", "8.8.8.8"];
/// Default MTU for guest `virtio-net` TAP devices.
pub const DEFAULT_TAP_MTU: u16 = 1500;
/// Metadata filename written inside `<sandbox_dir>` for crash/orphan recovery.
pub const TAP_METADATA_FILENAME: &str = "tap-network.json";
/// Rendered `nftables` ruleset snapshot stored in `<sandbox_dir>` for auditability.
pub const NFTABLES_RULESET_FILENAME: &str = "nftables.conf";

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

/// Host execution backend for TAP device & `nftables` provisioning.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TapBackendKind {
    /// Invokes native Linux `ip` + `nft` commands with strict rollback on failure.
    #[default]
    LinuxSystem,
    /// Deterministic dry-run backend that runs full IP/MAC/slot allocation, rule
    /// validation, and `nftables` ruleset rendering without privileged host syscalls.
    DryRun,
}

/// Worker-level configuration for optional built-in TAP + `virtio-net` networking.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TapNetworkConfig {
    /// Enables built-in TAP + `nftables` provisioning when a sandbox policy
    /// requests `NetworkMode::Tap` or L3 CIDR `NetworkRule`s.
    pub enabled: bool,
    /// Parent IPv4 CIDR subdivided into per-sandbox `/30` point-to-point subnets.
    pub subnet_cidr: String,
    /// Recursive DNS servers configured inside the guest (`/etc/resolv.conf`).
    pub dns_servers: Vec<String>,
    /// Enables `nftables` `postrouting` NAT masquerade for guest egress traffic.
    pub enable_nat: bool,
    /// Optional host upstream egress interface for NAT masquerade (`oifname`).
    pub upstream_interface: Option<String>,
    /// MTU applied to host TAP and guest `eth0` (`576..=9000`).
    pub mtu: u16,
    /// Optional `virtio-net` RX bandwidth cap in MiB/s.
    pub rx_rate_mib_s: Option<u32>,
    /// Optional `virtio-net` TX bandwidth cap in MiB/s.
    pub tx_rate_mib_s: Option<u32>,
    /// Execution backend (`LinuxSystem` in production, `DryRun` for tests).
    pub backend: TapBackendKind,
}

impl Default for TapNetworkConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            subnet_cidr: DEFAULT_TAP_SUBNET_CIDR.to_owned(),
            dns_servers: DEFAULT_TAP_DNS_SERVERS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            enable_nat: true,
            upstream_interface: None,
            mtu: DEFAULT_TAP_MTU,
            rx_rate_mib_s: None,
            tx_rate_mib_s: None,
            backend: TapBackendKind::LinuxSystem,
        }
    }
}

impl TapNetworkConfig {
    /// Parses worker TAP networking settings from `MABOX_TAP_*` environment variables.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error when subnet, DNS, interface name, or MTU values are invalid.
    pub fn from_env() -> Result<Self, String> {
        let enabled = env_bool("MABOX_TAP_NETWORKING", false);
        let subnet_cidr = env::var("MABOX_TAP_SUBNET")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_TAP_SUBNET_CIDR.to_owned());
        let dns_servers = match env::var("MABOX_TAP_DNS") {
            Ok(raw) => raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
            Err(_) => DEFAULT_TAP_DNS_SERVERS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        };
        let enable_nat = env_bool("MABOX_TAP_NAT", true);
        let upstream_interface = env::var("MABOX_TAP_UPSTREAM_IFACE")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let mtu = match env::var("MABOX_TAP_MTU") {
            Ok(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<u16>()
                .map_err(|err| format!("invalid MABOX_TAP_MTU={raw:?}: {err}"))?,
            _ => DEFAULT_TAP_MTU,
        };
        let rx_rate_mib_s = env_opt_u32("MABOX_TAP_RX_RATE_MIB_S")?;
        let tx_rate_mib_s = env_opt_u32("MABOX_TAP_TX_RATE_MIB_S")?;
        let backend = if env_bool("MABOX_TAP_DRY_RUN", false) {
            TapBackendKind::DryRun
        } else {
            TapBackendKind::LinuxSystem
        };
        let cfg = Self {
            enabled,
            subnet_cidr,
            dns_servers,
            enable_nat,
            upstream_interface,
            mtu,
            rx_rate_mib_s,
            tx_rate_mib_s,
            backend,
        };
        if cfg.enabled {
            cfg.validate()?;
        }
        Ok(cfg)
    }

    /// Validates subnet CIDR, DNS IP addresses, MTU bounds, and upstream interface name.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error on any invalid field.
    pub fn validate(&self) -> Result<(), String> {
        let (base_ip, prefix) = parse_ipv4_cidr(&self.subnet_cidr)?;
        if prefix > 28 {
            return Err(format!(
                "TAP subnet {} prefix /{prefix} is too small; must be <= /28 for /30 guest allocations",
                self.subnet_cidr
            ));
        }
        let _ = base_ip;
        if !(576..=9000).contains(&self.mtu) {
            return Err(format!(
                "TAP MTU {} out of valid range 576..=9000",
                self.mtu
            ));
        }
        for dns in &self.dns_servers {
            let _: Ipv4Addr = dns
                .parse()
                .map_err(|_| format!("invalid IPv4 DNS server address {dns:?}"))?;
        }
        if let Some(iface) = &self.upstream_interface {
            validate_linux_iface_name(iface)?;
        }
        Ok(())
    }
}

/// Active per-sandbox TAP interface and `nftables` table assignment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TapAttachment {
    pub slot: u32,
    pub tap_name: String,
    pub nft_table: String,
    pub host_ip: Ipv4Addr,
    pub guest_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub guest_mac: String,
    pub mtu: u16,
    pub dns_servers: Vec<String>,
}

impl TapAttachment {
    /// Builds the Firecracker `PUT /network-interfaces/eth0` payload.
    #[must_use]
    pub fn to_firecracker_interface(&self, config: &TapNetworkConfig) -> NetworkInterface {
        let make_limiter = |mib_s: Option<u32>| {
            mib_s.filter(|&v| v > 0).map(|v| RateLimiter {
                bandwidth: Some(TokenBucket {
                    size: u64::from(v).saturating_mul(1024 * 1024),
                    one_time_burst: None,
                    refill_time: 1_000,
                }),
                ops: None,
            })
        };
        NetworkInterface {
            iface_id: "eth0".to_owned(),
            host_dev_name: self.tap_name.clone(),
            guest_mac: Some(self.guest_mac.clone()),
            rx_rate_limiter: make_limiter(config.rx_rate_mib_s),
            tx_rate_limiter: make_limiter(config.tx_rate_mib_s),
        }
    }

    /// Encodes the kernel cmdline boot directive parsed by `mabox-guest-agent` PID 1:
    /// `mabox.net=<guest_ip>/<prefix>:<gateway_ip>:<dns_csv>:<mtu>`.
    #[must_use]
    pub fn to_guest_boot_arg(&self) -> String {
        let dns_csv = self.dns_servers.join(",");
        format!(
            "mabox.net={}/{}:{}:{}:{}",
            self.guest_ip, self.prefix_len, self.host_ip, dns_csv, self.mtu
        )
    }
}

/// Deterministic `/30` subnet slot allocator guaranteeing disjoint IPs, MACs,
/// TAP device names, and `nftables` table names across all sandboxes on a node.
#[derive(Debug)]
pub struct TapSlotAllocator {
    base_network: u32,
    max_slots: u32,
    in_use: BTreeSet<u32>,
    global_claimed: BTreeSet<u32>,
    next_hint: u32,
}

impl Drop for TapSlotAllocator {
    fn drop(&mut self) {
        if !self.global_claimed.is_empty()
            && let Ok(mut global) = global_linux_tap_slots().lock()
        {
            for slot in &self.global_claimed {
                global.remove(slot);
            }
        }
    }
}

impl TapSlotAllocator {
    /// Creates an allocator over `subnet_cidr` (e.g. `172.16.0.0/16`).
    ///
    /// # Errors
    ///
    /// Returns an error if `subnet_cidr` is not a valid IPv4 CIDR with prefix `<= 28`.
    pub fn new(subnet_cidr: &str) -> Result<Self, String> {
        let (base_ip, prefix) = parse_ipv4_cidr(subnet_cidr)?;
        if prefix > 28 {
            return Err(format!(
                "TAP subnet {subnet_cidr} must have prefix <= /28 (got /{prefix})"
            ));
        }
        let host_bits = 32 - u32::from(prefix);
        let mask = if prefix == 0 {
            0_u32
        } else {
            u32::MAX << host_bits
        };
        let base_network = u32::from(base_ip) & mask;
        // Each /30 block consumes 4 addresses; skip slot 0 to avoid network-zero ambiguity.
        let total_blocks = 1_u32.checked_shl(host_bits - 2).unwrap_or(u32::MAX);
        let max_slots = total_blocks.saturating_sub(1).min(65_535);
        Ok(Self {
            base_network,
            max_slots,
            in_use: BTreeSet::new(),
            global_claimed: BTreeSet::new(),
            next_hint: 1,
        })
    }

    /// Creates an allocator over [`DEFAULT_TAP_SUBNET_CIDR`] (`172.16.0.0/16`) without panicking.
    #[must_use]
    pub fn default_subnet() -> Self {
        Self {
            base_network: u32::from_be_bytes([172, 16, 0, 0]),
            max_slots: 16_383,
            in_use: BTreeSet::new(),
            global_claimed: BTreeSet::new(),
            next_hint: 1,
        }
    }

    /// Reserves an already-live slot during worker reattach so future
    /// allocations never collide with a reattached sandbox's `/30` subnet.
    pub fn reserve_slot(&mut self, slot: u32) -> bool {
        if slot == 0 || slot > self.max_slots {
            return false;
        }
        let inserted = self.in_use.insert(slot);
        if inserted && host_tap_exists(slot) {
            if let Ok(mut global) = global_linux_tap_slots().lock() {
                global.insert(slot);
            }
            self.global_claimed.insert(slot);
        }
        inserted
    }

    /// Allocates the next available `/30` point-to-point guest link.
    ///
    /// # Errors
    ///
    /// Returns an error when all `/30` slots in the configured subnet are exhausted.
    pub fn allocate(&mut self, config: &TapNetworkConfig) -> Result<TapAttachment, String> {
        if self.max_slots == 0 || self.in_use.len() >= self.max_slots as usize {
            return Err(format!(
                "TAP subnet {} exhausted (all {} /30 slots in use)",
                config.subnet_cidr, self.max_slots
            ));
        }
        let use_global = config.backend == TapBackendKind::LinuxSystem;
        let mut global_guard = if use_global {
            Some(
                global_linux_tap_slots()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
        } else {
            None
        };
        let mut candidate = self.next_hint.clamp(1, self.max_slots);
        for _ in 0..self.max_slots {
            let busy_global = global_guard
                .as_ref()
                .is_some_and(|g| g.contains(&candidate) || host_tap_exists(candidate));
            if !self.in_use.contains(&candidate) && !busy_global {
                self.in_use.insert(candidate);
                if let Some(ref mut g) = global_guard {
                    g.insert(candidate);
                    self.global_claimed.insert(candidate);
                }
                self.next_hint = if candidate >= self.max_slots {
                    1
                } else {
                    candidate + 1
                };
                return Ok(self.build_attachment(candidate, config));
            }
            candidate = if candidate >= self.max_slots {
                1
            } else {
                candidate + 1
            };
        }
        Err(format!(
            "TAP subnet {} exhausted (no free /30 slot)",
            config.subnet_cidr
        ))
    }

    /// Releases a previously allocated `/30` slot back into the pool.
    pub fn release(&mut self, slot: u32) {
        self.in_use.remove(&slot);
        if self.global_claimed.remove(&slot)
            && let Ok(mut global) = global_linux_tap_slots().lock()
        {
            global.remove(&slot);
        }
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.in_use.len()
    }

    fn build_attachment(&self, slot: u32, config: &TapNetworkConfig) -> TapAttachment {
        let block_base = self.base_network.saturating_add(slot.saturating_mul(4));
        let host_ip = Ipv4Addr::from(block_base.saturating_add(1));
        let guest_ip = Ipv4Addr::from(block_base.saturating_add(2));
        let oct = guest_ip.octets();
        let guest_mac = format!(
            "06:00:{:02x}:{:02x}:{:02x}:{:02x}",
            oct[0], oct[1], oct[2], oct[3]
        );
        TapAttachment {
            slot,
            tap_name: format!("mbxtap{slot}"),
            nft_table: format!("mbx_fw_{slot}"),
            host_ip,
            guest_ip,
            prefix_len: 30,
            guest_mac,
            mtu: config.mtu,
            dns_servers: config.dns_servers.clone(),
        }
    }
}

/// Parsed IPv4 or IPv6 CIDR used by both `nftables` rendering and packet evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParsedCidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl ParsedCidr {
    /// Parses an IPv4 or IPv6 CIDR (bare IP defaults to `/32` or `/128`).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error on invalid IP or out-of-range prefix.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((ip, p)) => (ip, Some(p)),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("invalid IP address in CIDR {trimmed:?}"))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_opt {
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|_| format!("invalid IPv4 prefix in CIDR {trimmed:?}"))?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(format!("IPv4 prefix /{prefix} exceeds /32 in {trimmed:?}"));
                }
                let mask = if prefix == 0 {
                    0_u32
                } else {
                    u32::MAX << (32 - u32::from(prefix))
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_opt {
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|_| format!("invalid IPv6 prefix in CIDR {trimmed:?}"))?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(format!("IPv6 prefix /{prefix} exceeds /128 in {trimmed:?}"));
                }
                let mask = if prefix == 0 {
                    0_u128
                } else {
                    u128::MAX << (128 - u32::from(prefix))
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    prefix,
                })
            }
        }
    }

    /// Returns canonical `nftables`-safe CIDR notation (`addr/prefix`).
    #[must_use]
    pub fn canonical_string(self) -> String {
        match self {
            Self::V4 { network, prefix } => format!("{}/{prefix}", Ipv4Addr::from(network)),
            Self::V6 { network, prefix } => format!("{}/{prefix}", Ipv6Addr::from(network)),
        }
    }

    /// Returns whether `ip` falls within this CIDR block.
    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, prefix }, IpAddr::V4(v4)) => {
                let mask = if prefix == 0 {
                    0_u32
                } else {
                    u32::MAX << (32 - u32::from(prefix))
                };
                (u32::from_be_bytes(v4.octets()) & mask) == network
            }
            (Self::V6 { network, prefix }, IpAddr::V6(v6)) => {
                let mask = if prefix == 0 {
                    0_u128
                } else {
                    u128::MAX << (128 - u32::from(prefix))
                };
                (u128::from_be_bytes(v6.octets()) & mask) == network
            }
            _ => false,
        }
    }
}

/// Renders an atomic per-sandbox `nftables` (`nft -f -`) ruleset enforcing
/// anti-spoofing, host isolation, anti-SSRF private/metadata IP blocking,
/// ordered L3 CIDR/port rules, default verdicts, and optional NAT masquerade.
///
/// # Errors
///
/// Returns a descriptive error if any rule CIDR, protocol, or config field is invalid.
#[allow(clippy::too_many_lines)]
pub fn render_nftables_ruleset(
    attachment: &TapAttachment,
    policy: &NetworkPolicy,
    config: &TapNetworkConfig,
) -> Result<String, String> {
    config.validate()?;
    validate_linux_iface_name(&attachment.tap_name)?;
    for rule in &policy.rules {
        validate_network_rule(rule).map_err(|e| e.to_string())?;
    }

    let table = &attachment.nft_table;
    let tap = &attachment.tap_name;
    let guest_ip = attachment.guest_ip;
    let mut out = String::with_capacity(2048);

    // Ensure idempotent atomic table replacement without failing if absent.
    let _ = writeln!(out, "add table inet {table}");
    let _ = writeln!(out, "delete table inet {table}");
    let _ = writeln!(out, "table inet {table} {{");

    // 1. Protect host services from guest TAP packets.
    let _ = writeln!(out, "  chain input {{");
    let _ = writeln!(
        out,
        "    type filter hook input priority -10; policy accept;"
    );
    let _ = writeln!(
        out,
        "    iifname \"{tap}\" ct state established,related accept"
    );
    let _ = writeln!(out, "    iifname \"{tap}\" drop");
    let _ = writeln!(out, "  }}");

    // 2. Dispatch forwarded packets entering/leaving this sandbox's TAP only.
    let _ = writeln!(out, "  chain forward {{");
    let _ = writeln!(
        out,
        "    type filter hook forward priority -10; policy accept;"
    );
    if config.enable_nat {
        let _ = writeln!(
            out,
            "    iifname \"{tap}\" tcp flags syn tcp option maxseg size set rt mtu"
        );
        let _ = writeln!(
            out,
            "    oifname \"{tap}\" tcp flags syn tcp option maxseg size set rt mtu"
        );
    }
    let _ = writeln!(out, "    iifname \"{tap}\" jump egress");
    let _ = writeln!(out, "    oifname \"{tap}\" jump ingress");
    let _ = writeln!(out, "  }}");

    // 3. Egress chain: IPv4-only + anti-spoofing -> conntrack -> anti-SSRF -> ordered rules -> default.
    let _ = writeln!(out, "  chain egress {{");
    let _ = writeln!(out, "    meta nfproto != ipv4 drop");
    let _ = writeln!(out, "    ip saddr != {guest_ip} drop");
    let _ = writeln!(out, "    ct state invalid drop");
    let _ = writeln!(out, "    ct state established,related accept");
    if !policy.allow_private_ips {
        let mut blocked_v4: Vec<String> = ANTI_SSRF_IPV4_CIDRS
            .iter()
            .map(|c| (*c).to_owned())
            .collect();
        let tap_subnet = ParsedCidr::parse(&config.subnet_cidr)?.canonical_string();
        if !blocked_v4.contains(&tap_subnet) {
            blocked_v4.push(tap_subnet);
        }
        let _ = writeln!(out, "    ip daddr {{ {} }} drop", blocked_v4.join(", "));
        let _ = writeln!(
            out,
            "    ip6 daddr {{ {} }} drop",
            ANTI_SSRF_IPV6_CIDRS.join(", ")
        );
    }
    for rule in policy
        .rules
        .iter()
        .filter(|r| r.direction == NetworkDirection::Egress)
    {
        let stmt = format_nft_rule(rule, "daddr")?;
        let _ = writeln!(out, "    {stmt}");
    }
    let _ = writeln!(out, "    {}", nft_verdict(policy.default_egress));
    let _ = writeln!(out, "  }}");

    // 4. Ingress chain: IPv4-only + dst verification -> conntrack -> ordered rules -> default.
    let _ = writeln!(out, "  chain ingress {{");
    let _ = writeln!(out, "    meta nfproto != ipv4 drop");
    let _ = writeln!(out, "    ip daddr != {guest_ip} drop");
    let _ = writeln!(out, "    ct state invalid drop");
    let _ = writeln!(out, "    ct state established,related accept");
    for rule in policy
        .rules
        .iter()
        .filter(|r| r.direction == NetworkDirection::Ingress)
    {
        let stmt = format_nft_rule(rule, "saddr")?;
        let _ = writeln!(out, "    {stmt}");
    }
    let _ = writeln!(out, "    {}", nft_verdict(policy.default_ingress));
    let _ = writeln!(out, "  }}");

    // 5. Optional NAT masquerade for guest egress.
    if config.enable_nat {
        let _ = writeln!(out, "  chain postrouting {{");
        let _ = writeln!(
            out,
            "    type nat hook postrouting priority 100; policy accept;"
        );
        if let Some(upstream) = &config.upstream_interface {
            let _ = writeln!(
                out,
                "    ip saddr {guest_ip}/32 oifname \"{upstream}\" masquerade"
            );
        } else {
            let _ = writeln!(
                out,
                "    ip saddr {guest_ip}/32 oifname != \"{tap}\" masquerade"
            );
        }
        let _ = writeln!(out, "  }}");
    }

    let _ = writeln!(out, "}}");
    Ok(out)
}

fn format_nft_rule(rule: &NetworkRule, addr_field: &str) -> Result<String, String> {
    let parsed = ParsedCidr::parse(&rule.cidr)?;
    let family = match parsed {
        ParsedCidr::V4 { .. } => "ip",
        ParsedCidr::V6 { .. } => "ip6",
    };
    let canonical = parsed.canonical_string();
    let proto = rule.protocol.trim().to_ascii_lowercase();
    let port_expr = if rule.port_start == 0 && rule.port_end == 0 {
        None
    } else if rule.port_start == rule.port_end {
        Some(rule.port_start.to_string())
    } else {
        Some(format!("{}-{}", rule.port_start, rule.port_end))
    };
    let proto_match = match proto.as_str() {
        "tcp" => match port_expr {
            Some(ports) => format!("tcp dport {ports}"),
            None => "meta l4proto tcp".to_owned(),
        },
        "udp" => match port_expr {
            Some(ports) => format!("udp dport {ports}"),
            None => "meta l4proto udp".to_owned(),
        },
        "icmp" => "meta l4proto icmp".to_owned(),
        "icmpv6" => "meta l4proto ipv6-icmp".to_owned(),
        "" | "any" | "all" => match port_expr {
            Some(ports) => format!("meta l4proto {{ tcp, udp }} th dport {ports}"),
            None => String::new(),
        },
        other => return Err(format!("unsupported protocol {other:?}")),
    };
    let verdict = nft_verdict(rule.action);
    if proto_match.is_empty() {
        Ok(format!("{family} {addr_field} {canonical} {verdict}"))
    } else {
        Ok(format!(
            "{family} {addr_field} {canonical} {proto_match} {verdict}"
        ))
    }
}

const fn nft_verdict(action: NetworkAction) -> &'static str {
    match action {
        NetworkAction::Allow => "accept",
        NetworkAction::Deny => "drop",
    }
}

/// Synthetic L3/L4 packet probe used to evaluate and verify firewall policy semantics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketProbe {
    pub direction: NetworkDirection,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub protocol: String,
    pub dst_port: u16,
}

/// Pure-Rust oracle mirroring [`render_nftables_ruleset`] evaluation semantics:
/// anti-spoofing -> anti-SSRF private/metadata IP block -> ordered CIDR/port rules -> default.
///
/// # Errors
///
/// Returns an error if `policy` or `config` contains invalid CIDRs/rules.
pub fn evaluate_l3_packet(
    policy: &NetworkPolicy,
    attachment: &TapAttachment,
    config: &TapNetworkConfig,
    probe: &PacketProbe,
) -> Result<NetworkAction, String> {
    config.validate()?;
    for rule in &policy.rules {
        validate_network_rule(rule).map_err(|e| e.to_string())?;
    }

    match probe.direction {
        NetworkDirection::Egress => {
            if probe.src_ip != IpAddr::V4(attachment.guest_ip) {
                return Ok(NetworkAction::Deny);
            }
            if !policy.allow_private_ips && is_ssrf_blocked_ip(probe.dst_ip, &config.subnet_cidr)? {
                return Ok(NetworkAction::Deny);
            }
            for rule in policy
                .rules
                .iter()
                .filter(|r| r.direction == NetworkDirection::Egress)
            {
                if rule_matches_packet(rule, probe.dst_ip, &probe.protocol, probe.dst_port)? {
                    return Ok(rule.action);
                }
            }
            Ok(policy.default_egress)
        }
        NetworkDirection::Ingress => {
            if probe.dst_ip != IpAddr::V4(attachment.guest_ip) {
                return Ok(NetworkAction::Deny);
            }
            for rule in policy
                .rules
                .iter()
                .filter(|r| r.direction == NetworkDirection::Ingress)
            {
                if rule_matches_packet(rule, probe.src_ip, &probe.protocol, probe.dst_port)? {
                    return Ok(rule.action);
                }
            }
            Ok(policy.default_ingress)
        }
    }
}

fn is_ssrf_blocked_ip(ip: IpAddr, tap_subnet: &str) -> Result<bool, String> {
    match ip {
        IpAddr::V4(_) => {
            for cidr in ANTI_SSRF_IPV4_CIDRS {
                if ParsedCidr::parse(cidr)?.contains(ip) {
                    return Ok(true);
                }
            }
            Ok(ParsedCidr::parse(tap_subnet)?.contains(ip))
        }
        IpAddr::V6(_) => {
            for cidr in ANTI_SSRF_IPV6_CIDRS {
                if ParsedCidr::parse(cidr)?.contains(ip) {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

fn rule_matches_packet(
    rule: &NetworkRule,
    peer_ip: IpAddr,
    protocol: &str,
    dst_port: u16,
) -> Result<bool, String> {
    let cidr = ParsedCidr::parse(&rule.cidr)?;
    if !cidr.contains(peer_ip) {
        return Ok(false);
    }
    let rule_proto = rule.protocol.trim().to_ascii_lowercase();
    let pkt_proto = protocol.trim().to_ascii_lowercase();
    let proto_ok = match rule_proto.as_str() {
        "" | "any" | "all" => {
            if rule.port_start == 0 && rule.port_end == 0 {
                true
            } else {
                matches!(pkt_proto.as_str(), "tcp" | "udp")
            }
        }
        other => other == pkt_proto,
    };
    if !proto_ok {
        return Ok(false);
    }
    if rule.port_start == 0 && rule.port_end == 0 {
        return Ok(true);
    }
    Ok(dst_port >= rule.port_start && dst_port <= rule.port_end)
}

/// Parses `/proc/net/route` content and returns the interface name of the
/// default IPv4 route (`Destination == 00000000` with the `RTF_UP` bit set).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_net_route_default_iface(contents: &str) -> Option<String> {
    for line in contents.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let iface = fields.next()?;
        let destination = fields.next()?;
        let _gateway = fields.next()?;
        let flags_hex = fields.next()?;
        if destination == "00000000"
            && let Ok(flags) = u32::from_str_radix(flags_hex, 16)
            && (flags & 0x1) != 0
        {
            return Some(iface.to_owned());
        }
    }
    None
}

fn clamp_mtu_to_upstream(configured_mtu: u16, upstream_mtu: Option<u16>) -> u16 {
    match upstream_mtu {
        Some(mtu) if (576..=9000).contains(&mtu) => configured_mtu.min(mtu),
        _ => configured_mtu,
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_upstream_mtu(explicit_upstream: Option<&str>) -> Option<u16> {
    let iface = if let Some(name) = explicit_upstream {
        name.to_owned()
    } else {
        let route_table = fs::read_to_string("/proc/net/route").ok()?;
        parse_proc_net_route_default_iface(&route_table)?
    };
    let raw = fs::read_to_string(format!("/sys/class/net/{iface}/mtu")).ok()?;
    raw.trim().parse::<u16>().ok()
}

#[cfg(not(target_os = "linux"))]
fn detect_linux_upstream_mtu(_explicit_upstream: Option<&str>) -> Option<u16> {
    None
}

/// Provisions a per-sandbox TAP interface and atomic `nftables` L3 firewall,
/// writing `<sandbox_dir>/tap-network.json` and `<sandbox_dir>/nftables.conf`.
/// Automatically rolls back any partially created host state on failure.
///
/// # Errors
///
/// Returns a descriptive error when slot allocation, ruleset rendering, or host
/// `ip`/`nft` execution fails.
pub fn provision_tap_network(
    allocator: &mut TapSlotAllocator,
    config: &TapNetworkConfig,
    policy: &NetworkPolicy,
    sandbox_dir: &Path,
) -> Result<TapAttachment, String> {
    config.validate()?;
    let mut attachment = allocator.allocate(config)?;
    if config.backend == TapBackendKind::LinuxSystem {
        let upstream_mtu = detect_linux_upstream_mtu(config.upstream_interface.as_deref());
        attachment.mtu = clamp_mtu_to_upstream(attachment.mtu, upstream_mtu);
    }
    let ruleset = match render_nftables_ruleset(&attachment, policy, config) {
        Ok(r) => r,
        Err(err) => {
            allocator.release(attachment.slot);
            return Err(err);
        }
    };

    if let Err(err) = fs::write(sandbox_dir.join(NFTABLES_RULESET_FILENAME), &ruleset) {
        allocator.release(attachment.slot);
        return Err(format!(
            "failed to write {NFTABLES_RULESET_FILENAME}: {err}"
        ));
    }
    let meta_bytes = serde_json::to_vec_pretty(&attachment).map_err(|err| {
        allocator.release(attachment.slot);
        format!("failed to serialize tap metadata: {err}")
    })?;
    if let Err(err) = fs::write(sandbox_dir.join(TAP_METADATA_FILENAME), meta_bytes) {
        allocator.release(attachment.slot);
        return Err(format!("failed to write {TAP_METADATA_FILENAME}: {err}"));
    }

    match config.backend {
        TapBackendKind::DryRun => Ok(attachment),
        TapBackendKind::LinuxSystem => {
            if let Err(err) = apply_linux_tap_and_nftables(&attachment, &ruleset) {
                teardown_linux_tap_and_nftables(&attachment.tap_name, &attachment.nft_table);
                let _ = fs::remove_file(sandbox_dir.join(TAP_METADATA_FILENAME));
                allocator.release(attachment.slot);
                return Err(err);
            }
            Ok(attachment)
        }
    }
}

/// Tears down a sandbox's `nftables` table and TAP device and releases its `/30` slot.
pub fn teardown_tap_network(
    allocator: &mut TapSlotAllocator,
    config: &TapNetworkConfig,
    attachment: &TapAttachment,
    sandbox_dir: &Path,
) {
    if config.backend == TapBackendKind::LinuxSystem {
        teardown_linux_tap_and_nftables(&attachment.tap_name, &attachment.nft_table);
    }
    let _ = fs::remove_file(sandbox_dir.join(TAP_METADATA_FILENAME));
    let _ = fs::remove_file(sandbox_dir.join(NFTABLES_RULESET_FILENAME));
    allocator.release(attachment.slot);
}

/// Best-effort orphan cleanup called during worker startup recovery when a
/// previous worker process crashed before destroying active TAP sandboxes.
pub fn cleanup_orphaned_tap_in_dir(sandbox_dir: &Path, backend: TapBackendKind) {
    let meta_path = sandbox_dir.join(TAP_METADATA_FILENAME);
    let Ok(bytes) = fs::read(&meta_path) else {
        return;
    };
    if let Ok(meta) = serde_json::from_slice::<TapAttachment>(&bytes)
        && backend == TapBackendKind::LinuxSystem
    {
        teardown_linux_tap_and_nftables(&meta.tap_name, &meta.nft_table);
    }
    let _ = fs::remove_file(meta_path);
    let _ = fs::remove_file(sandbox_dir.join(NFTABLES_RULESET_FILENAME));
}

#[cfg(target_os = "linux")]
fn apply_linux_tap_and_nftables(attachment: &TapAttachment, ruleset: &str) -> Result<(), String> {
    let tap = &attachment.tap_name;
    let host_cidr = format!("{}/{}", attachment.host_ip, attachment.prefix_len);
    let mtu = attachment.mtu.to_string();

    run_cmd("ip", &["tuntap", "add", "dev", tap, "mode", "tap"])?;
    // Best-effort: prevent host kernel from assigning a link-local fe80:: IPv6 address to TAP.
    let _ = fs::write(
        format!("/proc/sys/net/ipv6/conf/{tap}/disable_ipv6"),
        b"1\n",
    );
    run_cmd("ip", &["addr", "add", &host_cidr, "dev", tap])?;
    run_cmd("ip", &["link", "set", "dev", tap, "mtu", &mtu, "up"])?;
    if let Err(err) = fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n") {
        // Non-fatal if already enabled on read-only /proc/sys mount in container.
        let current = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap_or_default();
        if current.trim() != "1" {
            return Err(format!(
                "failed to enable /proc/sys/net/ipv4/ip_forward: {err}"
            ));
        }
    }

    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to spawn `nft -f -`: {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(ruleset.as_bytes())
            .map_err(|err| format!("failed to write nftables ruleset to stdin: {err}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed waiting for `nft -f -`: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "`nft -f -` failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn apply_linux_tap_and_nftables(attachment: &TapAttachment, ruleset: &str) -> Result<(), String> {
    let _ = (attachment, ruleset);
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "built-in Linux TAP/nftables networking requires Linux with CAP_NET_ADMIN (or MABOX_TAP_DRY_RUN=true for dry-run)",
    )
    .to_string())
}

#[cfg(target_os = "linux")]
fn teardown_linux_tap_and_nftables(tap_name: &str, nft_table: &str) {
    let _ = Command::new("nft")
        .args(["delete", "table", "inet", nft_table])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("ip")
        .args(["link", "del", "dev", tap_name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(target_os = "linux"))]
fn teardown_linux_tap_and_nftables(tap_name: &str, nft_table: &str) {
    let _ = (tap_name, nft_table);
}

#[cfg(target_os = "linux")]
fn run_cmd(program: &str, args: &[&str]) -> Result<(), String> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|err| format!("failed to execute `{program} {}`: {err}", args.join(" ")))?;
    if !output.status.success() {
        return Err(format!(
            "`{program} {}` failed ({}): {}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

fn parse_ipv4_cidr(raw: &str) -> Result<(Ipv4Addr, u8), String> {
    let trimmed = raw.trim();
    let Some((ip_str, prefix_str)) = trimmed.split_once('/') else {
        return Err(format!("expected IPv4 CIDR addr/prefix, got {trimmed:?}"));
    };
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| format!("invalid IPv4 address {ip_str:?} in {trimmed:?}"))?;
    let prefix: u8 = prefix_str
        .parse()
        .map_err(|_| format!("invalid IPv4 prefix {prefix_str:?} in {trimmed:?}"))?;
    if prefix > 32 {
        return Err(format!("IPv4 prefix /{prefix} exceeds /32 in {trimmed:?}"));
    }
    Ok((ip, prefix))
}

fn validate_linux_iface_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 15 {
        return Err(format!(
            "Linux interface name {name:?} must be 1..=15 characters"
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "Linux interface name {name:?} contains invalid characters"
        ));
    }
    Ok(())
}

fn env_bool(name: &str, default: bool) -> bool {
    match env::var(name) {
        Ok(v) if !v.trim().is_empty() => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        _ => default,
    }
}

fn env_opt_u32(name: &str) -> Result<Option<u32>, String> {
    match env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => {
            let val = raw
                .trim()
                .parse::<u32>()
                .map_err(|err| format!("invalid {name}={raw:?}: {err}"))?;
            Ok((val > 0).then_some(val))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_control::NetworkMode;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn slot_allocator_assigns_disjoint_slash30_subnets_and_reclaims_slots() {
        let cfg = TapNetworkConfig {
            enabled: true,
            subnet_cidr: "172.20.0.0/28".to_owned(), // 16 IPs => 4 /30 blocks => slots 1..=3
            backend: TapBackendKind::DryRun,
            ..TapNetworkConfig::default()
        };
        let mut alloc = TapSlotAllocator::new(&cfg.subnet_cidr).expect("allocator");
        let a1 = alloc.allocate(&cfg).expect("slot 1");
        assert_eq!(a1.slot, 1);
        assert_eq!(a1.tap_name, "mbxtap1");
        assert_eq!(a1.host_ip, Ipv4Addr::new(172, 20, 0, 5));
        assert_eq!(a1.guest_ip, Ipv4Addr::new(172, 20, 0, 6));
        assert_eq!(a1.guest_mac, "06:00:ac:14:00:06");
        assert_eq!(
            a1.to_guest_boot_arg(),
            "mabox.net=172.20.0.6/30:172.20.0.5:1.1.1.1,8.8.8.8:1500"
        );

        let a2 = alloc.allocate(&cfg).expect("slot 2");
        let a3 = alloc.allocate(&cfg).expect("slot 3");
        assert_ne!(a1.guest_ip, a2.guest_ip);
        assert_ne!(a2.guest_mac, a3.guest_mac);
        assert!(alloc.allocate(&cfg).is_err(), "4th slot must exhaust /28");

        alloc.release(a2.slot);
        let reused = alloc.allocate(&cfg).expect("released slot reused");
        assert_eq!(reused.slot, a2.slot);
        assert_eq!(reused.guest_ip, a2.guest_ip);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn nftables_ruleset_and_l3_evaluator_enforce_cidr_ports_spoofing_and_anti_ssrf() {
        let cfg = TapNetworkConfig {
            enabled: true,
            subnet_cidr: "172.16.0.0/16".to_owned(),
            upstream_interface: Some("eth0".to_owned()),
            rx_rate_mib_s: Some(25),
            tx_rate_mib_s: Some(10),
            backend: TapBackendKind::DryRun,
            ..TapNetworkConfig::default()
        };
        let mut alloc = TapSlotAllocator::new(&cfg.subnet_cidr).expect("alloc");
        let att = alloc.allocate(&cfg).expect("slot");

        // Verify Firecracker NetworkInterface payload with rate limiters.
        let nic = att.to_firecracker_interface(&cfg);
        assert_eq!(nic.iface_id, "eth0");
        assert_eq!(nic.host_dev_name, "mbxtap1");
        assert!(nic.rx_rate_limiter.is_some());
        assert!(nic.tx_rate_limiter.is_some());

        // Strict L3 policy: default Deny egress, allow GitHub SSH (TCP 22) + Postgres (TCP 5432),
        // explicitly deny one host inside the allow CIDR, and block private/IMDS IPs.
        let policy = NetworkPolicy {
            default_ingress: NetworkAction::Deny,
            default_egress: NetworkAction::Deny,
            mode: NetworkMode::Tap,
            allow_private_ips: false,
            rules: vec![
                NetworkRule {
                    direction: NetworkDirection::Egress,
                    action: NetworkAction::Deny,
                    cidr: "140.82.112.99/32".to_owned(),
                    port_start: 22,
                    port_end: 22,
                    protocol: "tcp".to_owned(),
                },
                NetworkRule {
                    direction: NetworkDirection::Egress,
                    action: NetworkAction::Allow,
                    cidr: "140.82.112.0/20".to_owned(),
                    port_start: 22,
                    port_end: 22,
                    protocol: "tcp".to_owned(),
                },
                NetworkRule {
                    direction: NetworkDirection::Egress,
                    action: NetworkAction::Allow,
                    cidr: "1.1.1.1/32".to_owned(),
                    port_start: 53,
                    port_end: 53,
                    protocol: "udp".to_owned(),
                },
                NetworkRule {
                    direction: NetworkDirection::Ingress,
                    action: NetworkAction::Allow,
                    cidr: "203.0.113.0/24".to_owned(),
                    port_start: 8000,
                    port_end: 8080,
                    protocol: "tcp".to_owned(),
                },
            ],
            ..NetworkPolicy::default()
        };

        let nft = render_nftables_ruleset(&att, &policy, &cfg).expect("render nft");
        assert!(nft.contains("table inet mbx_fw_1"));
        assert!(nft.contains("iifname \"mbxtap1\" drop"));
        assert!(nft.contains("meta nfproto != ipv4 drop"));
        assert!(nft.contains("ip saddr != 172.16.0.6 drop"));
        assert!(nft.contains("ip daddr != 172.16.0.6 drop"));
        assert!(nft.contains("ct state invalid drop"));
        assert!(nft.contains("169.254.0.0/16"));
        assert!(nft.contains("10.0.0.0/8"));
        assert!(nft.contains("ip daddr 140.82.112.99/32 tcp dport 22 drop"));
        assert!(nft.contains("ip daddr 140.82.112.0/20 tcp dport 22 accept"));
        assert!(nft.contains("ip daddr 1.1.1.1/32 udp dport 53 accept"));
        assert!(nft.contains("ip saddr 203.0.113.0/24 tcp dport 8000-8080 accept"));
        assert!(nft.contains("ip saddr 172.16.0.6/32 oifname \"eth0\" masquerade"));
        assert!(
            nft.contains("iifname \"mbxtap1\" tcp flags syn tcp option maxseg size set rt mtu")
        );
        assert!(
            nft.contains("oifname \"mbxtap1\" tcp flags syn tcp option maxseg size set rt mtu")
        );

        let route_sample = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
ens4\t00000000\t0100800A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
ens4\t0000800A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(
            parse_proc_net_route_default_iface(route_sample).as_deref(),
            Some("ens4")
        );
        assert_eq!(clamp_mtu_to_upstream(1500, Some(1460)), 1460);
        assert_eq!(clamp_mtu_to_upstream(1400, Some(1460)), 1400);
        assert_eq!(clamp_mtu_to_upstream(1500, Some(9000)), 1500);
        assert_eq!(clamp_mtu_to_upstream(1500, None), 1500);

        // Verify evaluator matches exact nftables semantics!
        let probe = |dir, src: &str, dst: &str, proto: &str, port| PacketProbe {
            direction: dir,
            src_ip: src.parse().expect("src"),
            dst_ip: dst.parse().expect("dst"),
            protocol: proto.to_owned(),
            dst_port: port,
        };
        // Allowed GitHub SSH succeeds:
        assert_eq!(
            evaluate_l3_packet(
                &policy,
                &att,
                &cfg,
                &probe(
                    NetworkDirection::Egress,
                    "172.16.0.6",
                    "140.82.112.4",
                    "tcp",
                    22
                ),
            )
            .expect("eval"),
            NetworkAction::Allow
        );
        // Precedence: explicit Deny before Allow wins!
        assert_eq!(
            evaluate_l3_packet(
                &policy,
                &att,
                &cfg,
                &probe(
                    NetworkDirection::Egress,
                    "172.16.0.6",
                    "140.82.112.99",
                    "tcp",
                    22
                ),
            )
            .expect("eval"),
            NetworkAction::Deny
        );
        // Wrong port on allowed CIDR is denied by default_egress=Deny:
        assert_eq!(
            evaluate_l3_packet(
                &policy,
                &att,
                &cfg,
                &probe(
                    NetworkDirection::Egress,
                    "172.16.0.6",
                    "140.82.112.4",
                    "tcp",
                    443
                ),
            )
            .expect("eval"),
            NetworkAction::Deny
        );
        // Spoofed source IP (IPv4 or forged IPv6) is dropped immediately!
        assert_eq!(
            evaluate_l3_packet(
                &policy,
                &att,
                &cfg,
                &probe(
                    NetworkDirection::Egress,
                    "172.16.0.10",
                    "140.82.112.4",
                    "tcp",
                    22
                ),
            )
            .expect("eval"),
            NetworkAction::Deny
        );
        assert_eq!(
            evaluate_l3_packet(
                &policy,
                &att,
                &cfg,
                &probe(
                    NetworkDirection::Egress,
                    "fe80::1",
                    "2001:4860:4860::8888",
                    "udp",
                    53
                ),
            )
            .expect("eval"),
            NetworkAction::Deny
        );
        // Cloud IMDS 169.254.169.254 & RFC1918 & sibling TAP blocked by anti-SSRF!
        for ssrf_ip in ["169.254.169.254", "10.0.0.1", "172.16.0.10", "192.168.1.1"] {
            assert_eq!(
                evaluate_l3_packet(
                    &policy,
                    &att,
                    &cfg,
                    &probe(NetworkDirection::Egress, "172.16.0.6", ssrf_ip, "tcp", 80),
                )
                .expect("eval"),
                NetworkAction::Deny,
                "SSRF target {ssrf_ip} must be blocked"
            );
        }
        // Ingress rule allows port in 8000..=8080 from 203.0.113.0/24 and drops outside.
        assert_eq!(
            evaluate_l3_packet(
                &policy,
                &att,
                &cfg,
                &probe(
                    NetworkDirection::Ingress,
                    "203.0.113.5",
                    "172.16.0.6",
                    "tcp",
                    8042
                ),
            )
            .expect("eval"),
            NetworkAction::Allow
        );
        assert_eq!(
            evaluate_l3_packet(
                &policy,
                &att,
                &cfg,
                &probe(
                    NetworkDirection::Ingress,
                    "203.0.113.5",
                    "172.16.0.6",
                    "tcp",
                    9000
                ),
            )
            .expect("eval"),
            NetworkAction::Deny
        );

        // DryRun provision & teardown persist & clean up metadata cleanly.
        let dir = env::temp_dir().join(format!(
            "mabox-tap-dryrun-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        let provisioned =
            provision_tap_network(&mut alloc, &cfg, &policy, &dir).expect("dry-run provision");
        assert!(dir.join(TAP_METADATA_FILENAME).is_file());
        assert!(dir.join(NFTABLES_RULESET_FILENAME).is_file());
        teardown_tap_network(&mut alloc, &cfg, &provisioned, &dir);
        assert!(!dir.join(TAP_METADATA_FILENAME).exists());
        assert!(!dir.join(NFTABLES_RULESET_FILENAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
