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

use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

fn global_linux_tap_slots() -> &'static Mutex<BTreeSet<u32>> {
    static SLOTS: OnceLock<Mutex<BTreeSet<u32>>> = OnceLock::new();
    SLOTS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

fn host_tap_exists(slot: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/sys/class/net/mbxtap{slot}")).exists()
            || Path::new(&format!("/sys/class/net/mbxveth{slot}")).exists()
            || Path::new(&format!("/var/run/netns/mbx_ns_{slot}")).exists()
            || Path::new(&format!("/run/netns/mbx_ns_{slot}")).exists()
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
use mabox_core::fsm::mesh::{
    PureMeshIp, is_ip_in_mesh_prefix, is_mesh_blocked_host_or_metadata_ip,
};
use mabox_core::fsm::node::resource_pool::NetworkSlotPoolState;
use mabox_ebpf::{EbpfFirewallPlane, EbpfFirewallStats, FirewallBackendMode, MAX_EBPF_SLOT_RULES};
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
/// Marker file written in `<sandbox_dir>` while L2/L3 TAP egress is fenced.
pub const EGRESS_FENCED_MARKER_FILENAME: &str = "egress-fenced";
/// Single host-wide `nftables` table shared across all pooled network slots (ADR-013 PR D).
pub const HOST_NFT_TABLE: &str = "mbx_fw_host";
/// Constant in-guest `eth0` IPv4 address inside every per-slot Linux `netns`.
pub const NETNS_GUEST_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 0, 21);
/// Constant in-guest `tap0` default gateway IPv4 address inside every per-slot Linux `netns`.
pub const NETNS_TAP_GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 0, 22);
/// Constant locally-administered unicast MAC address inside every per-slot Linux `netns`.
pub const NETNS_GUEST_MAC: &str = "06:00:a9:fe:00:15";
/// Constant TAP interface name inside each isolated per-slot Linux `netns`.
pub const NETNS_TAP_NAME: &str = "tap0";
/// Constant veth peer interface name inside each isolated per-slot Linux `netns`.
pub const NETNS_VETH_PEER_NAME: &str = "veth_ns";
/// Default pre-allocated fresh slot pool size (`new_slots_pool`), scaled by host `nproc`.
pub const DEFAULT_NEW_SLOTS_POOL_SIZE: usize = 32;
/// Default capacity of the cooled-down reusable slot pool (`reused_slots_pool`).
pub const DEFAULT_REUSED_SLOTS_POOL_SIZE: usize = 100;
/// Default cooldown before a released slot may re-enter `reused_slots_pool` (`3 s`).
pub const DEFAULT_SLOT_RETURN_DELAY_MS: u64 = 3_000;
/// Default bounded background teardown/recycle worker count.
pub const DEFAULT_TEARDOWN_WORKERS: usize = 4;

/// Computes the default `new_slots_pool` target from host logical CPU count
/// (`nproc.clamp(32, 128)`), matching concurrent host worker capacity so burst
/// launches avoid synchronous `ip`/`nft` subprocess serialization.
#[must_use]
pub const fn auto_new_slots_pool_size(nproc: usize) -> usize {
    if nproc < DEFAULT_NEW_SLOTS_POOL_SIZE {
        DEFAULT_NEW_SLOTS_POOL_SIZE
    } else if nproc > 128 {
        128
    } else {
        nproc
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

/// Configuration for the dual-tier pre-allocated network slot pool (ADR-013 PR D).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TapPoolConfig {
    /// Enables the pre-allocated network slot pool when TAP networking is active.
    pub enabled: bool,
    /// Isolates each slot in a dedicated Linux network namespace (`mbx_ns_<slot>`)
    /// with constant in-guest IP/gateway (`169.254.0.21/30` <-> `169.254.0.22/30`)
    /// and a single host `nftables` table (`mbx_fw_host`), eliminating guest `eth0`
    /// IP rebind on snapshot restore and `1->N` fork.
    pub use_netns: bool,
    /// Target number of freshly pre-allocated slots maintained in `new_slots_pool`.
    pub new_slots_target: usize,
    /// Maximum number of cooled-down slots retained in `reused_slots_pool`.
    pub reused_slots_capacity: usize,
    /// Cooldown duration (in milliseconds) after sandbox teardown before a
    /// slot re-enters `reused_slots_pool` (`conntrack` & `TIME_WAIT` drain).
    pub return_delay_ms: u64,
    /// Bounded worker thread count for asynchronous slot reset, cooldown, and teardown.
    pub teardown_workers: usize,
}

impl Default for TapPoolConfig {
    fn default() -> Self {
        let nproc = thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        Self {
            enabled: true,
            use_netns: true,
            new_slots_target: auto_new_slots_pool_size(nproc),
            reused_slots_capacity: DEFAULT_REUSED_SLOTS_POOL_SIZE,
            return_delay_ms: DEFAULT_SLOT_RETURN_DELAY_MS,
            teardown_workers: DEFAULT_TEARDOWN_WORKERS,
        }
    }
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
    /// Dual-tier pre-allocated network slot pool + per-slot `netns` settings.
    pub pool: TapPoolConfig,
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
            pool: TapPoolConfig::default(),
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
        let mut pool = TapPoolConfig {
            enabled: env_bool("MABOX_TAP_POOL_ENABLED", true),
            use_netns: env_bool("MABOX_TAP_USE_NETNS", true),
            ..TapPoolConfig::default()
        };
        if let Some(size) = env_opt_usize("MABOX_TAP_NEW_POOL_SIZE")? {
            pool.new_slots_target = size;
        }
        if let Some(cap) = env_opt_usize("MABOX_TAP_REUSED_POOL_SIZE")? {
            pool.reused_slots_capacity = cap;
        }
        if let Some(delay_ms) = env_opt_u64("MABOX_TAP_RETURN_DELAY_MS")? {
            // Upper-clamp to 60s so `Instant::now() + Duration::from_millis(delay_ms)`
            // can never overflow/panic under extreme values like `u64::MAX` (Issue #145).
            pool.return_delay_ms = delay_ms.min(60_000);
        }
        if let Some(workers) = env_opt_usize("MABOX_TAP_TEARDOWN_WORKERS")? {
            pool.teardown_workers = workers.clamp(1, 16);
        }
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
            pool,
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
    /// Optional dedicated Linux network namespace isolating this slot (`mbx_ns_<slot>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netns_name: Option<String>,
    /// Optional host-side veth paired with `veth_ns` inside `netns_name` (`mbxveth<slot>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_veth: Option<String>,
    /// Constant in-guest `eth0` IPv4 address when running inside `netns_name` (`169.254.0.21`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_guest_ip: Option<Ipv4Addr>,
    /// Constant in-guest `tap0` default gateway IPv4 address inside `netns_name` (`169.254.0.22`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_guest_gateway: Option<Ipv4Addr>,
}

impl TapAttachment {
    /// Returns the guest-visible `eth0` IPv4 address (constant `169.254.0.21` in
    /// `netns` pool mode, or the per-slot `/30` guest IP in legacy host-TAP mode).
    #[must_use]
    pub fn effective_guest_ip(&self) -> Ipv4Addr {
        self.in_guest_ip.unwrap_or(self.guest_ip)
    }

    /// Returns the guest-visible default gateway IPv4 address (constant `169.254.0.22`
    /// in `netns` pool mode, or `host_ip` in legacy host-TAP mode).
    #[must_use]
    pub fn effective_guest_gateway(&self) -> Ipv4Addr {
        self.in_guest_gateway.unwrap_or(self.host_ip)
    }

    /// Returns the host root-netns interface facing this sandbox (`mbxveth<slot>`
    /// in `netns` mode, or `mbxtap<slot>` in legacy host-TAP mode).
    #[must_use]
    pub fn host_iface_name(&self) -> &str {
        self.host_veth.as_deref().unwrap_or(&self.tap_name)
    }

    /// Returns `true` when restored/forked guests must rebind `eth0` over VSOCK.
    /// `false` in `netns` mode because every slot shares the exact same in-guest IP/MAC!
    #[must_use]
    pub const fn needs_guest_rebind(&self) -> bool {
        self.netns_name.is_none()
    }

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
            self.effective_guest_ip(),
            self.prefix_len,
            self.effective_guest_gateway(),
            dns_csv,
            self.mtu
        )
    }
}

/// Deterministic `/30` subnet slot allocator guaranteeing disjoint IPs, MACs,
/// TAP device names, and `nftables` table names across all sandboxes on a node.
#[derive(Debug)]
pub struct TapSlotAllocator {
    base_network: u32,
    /// Authoritative pure Sans-I/O network slot pool (`NetworkSlotPoolFsm`).
    fsm: NetworkSlotPoolState,
    global_claimed: BTreeSet<u32>,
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
            fsm: NetworkSlotPoolState::new(max_slots),
            global_claimed: BTreeSet::new(),
        })
    }

    /// Creates an allocator over [`DEFAULT_TAP_SUBNET_CIDR`] (`172.16.0.0/16`) without panicking.
    #[must_use]
    pub fn default_subnet() -> Self {
        Self {
            base_network: u32::from_be_bytes([172, 16, 0, 0]),
            fsm: NetworkSlotPoolState::new(16_383),
            global_claimed: BTreeSet::new(),
        }
    }

    /// Reserves an already-live slot during worker reattach so future
    /// allocations never collide with a reattached sandbox's `/30` subnet.
    /// Returns all slot IDs currently allocated (in-use, pre-warmed, or cooling).
    #[must_use]
    pub fn allocated_slots(&self) -> Vec<u32> {
        self.fsm.active_slot_ids().into_iter().collect()
    }

    pub fn reserve_slot(&mut self, slot: u32) -> bool {
        let inserted = self.fsm.reserve_reattached(slot);
        if inserted && host_tap_exists(slot) {
            if let Ok(mut global) = global_linux_tap_slots().lock() {
                global.insert(slot);
            }
            self.global_claimed.insert(slot);
        }
        inserted
    }

    /// Allocates the next available `/30` point-to-point guest link for direct
    /// host-TAP mode (`netns_name == None`).
    ///
    /// # Errors
    ///
    /// Returns an error when all `/30` slots in the configured subnet are exhausted.
    pub fn allocate(&mut self, config: &TapNetworkConfig) -> Result<TapAttachment, String> {
        let slot = self.allocate_slot_id(config)?;
        Ok(self.build_attachment(slot, config, false))
    }

    /// Allocates the next available `/30` slot configured for the pre-allocated
    /// network slot pool (`netns` fixed guest IP + single host `nftables` table
    /// when `config.pool.use_netns` is `true`).
    ///
    /// # Errors
    ///
    /// Returns an error when all `/30` slots in the configured subnet are exhausted.
    pub fn allocate_pooled(&mut self, config: &TapNetworkConfig) -> Result<TapAttachment, String> {
        let slot = self.allocate_slot_id(config)?;
        Ok(self.build_attachment(slot, config, config.pool.use_netns))
    }

    fn allocate_slot_id(&mut self, config: &TapNetworkConfig) -> Result<u32, String> {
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
        let slot = self
            .fsm
            .allocate_cold_skipping(|candidate| {
                global_guard
                    .as_ref()
                    .is_some_and(|g| g.contains(&candidate) || host_tap_exists(candidate))
            })
            .ok_or_else(|| {
                format!(
                    "TAP subnet {} exhausted (all {} /30 slots in use)",
                    config.subnet_cidr, self.fsm.max_slots
                )
            })?;
        if let Some(ref mut g) = global_guard {
            g.insert(slot);
            self.global_claimed.insert(slot);
        }
        Ok(slot)
    }

    /// Releases a previously allocated `/30` slot back into the pool.
    pub fn release(&mut self, slot: u32) {
        self.fsm.release_direct(slot);
        if self.global_claimed.remove(&slot)
            && let Ok(mut global) = global_linux_tap_slots().lock()
        {
            global.remove(&slot);
        }
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.fsm.in_use_count()
    }

    /// Returns a snapshot of all slot IDs currently allocated by this allocator
    /// (including pre-warmed, in-use, and cooling-down pooled slots).
    #[must_use]
    pub fn active_slots(&self) -> BTreeSet<u32> {
        self.fsm.active_slot_ids()
    }

    fn build_attachment(
        &self,
        slot: u32,
        config: &TapNetworkConfig,
        use_netns: bool,
    ) -> TapAttachment {
        let block_base = self.base_network.saturating_add(slot.saturating_mul(4));
        let host_ip = Ipv4Addr::from(block_base.saturating_add(1));
        let guest_ip = Ipv4Addr::from(block_base.saturating_add(2));
        if use_netns {
            return TapAttachment {
                slot,
                tap_name: NETNS_TAP_NAME.to_owned(),
                nft_table: HOST_NFT_TABLE.to_owned(),
                host_ip,
                guest_ip,
                prefix_len: 30,
                guest_mac: NETNS_GUEST_MAC.to_owned(),
                mtu: config.mtu,
                dns_servers: config.dns_servers.clone(),
                netns_name: Some(format!("mbx_ns_{slot}")),
                host_veth: Some(format!("mbxveth{slot}")),
                in_guest_ip: Some(NETNS_GUEST_IP),
                in_guest_gateway: Some(NETNS_TAP_GATEWAY_IP),
            };
        }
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
            netns_name: None,
            host_veth: None,
            in_guest_ip: None,
            in_guest_gateway: None,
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
pub fn render_nftables_ruleset(
    attachment: &TapAttachment,
    policy: &NetworkPolicy,
    config: &TapNetworkConfig,
) -> Result<String, String> {
    render_nftables_ruleset_with_transparent(attachment, policy, config, None)
}

/// Renders an atomic per-sandbox `nftables` (`nft -f -`) ruleset with optional
/// transparent L7 DNS/HTTP/TLS DNAT + QUIC block (Issue #286).
///
/// # Errors
///
/// Returns a descriptive error if any rule CIDR, protocol, or config field is invalid.
#[allow(clippy::too_many_lines)]
pub fn render_nftables_ruleset_with_transparent(
    attachment: &TapAttachment,
    policy: &NetworkPolicy,
    config: &TapNetworkConfig,
    transparent: Option<crate::engine_kit::TransparentEgressPorts>,
) -> Result<String, String> {
    config.validate()?;
    validate_linux_iface_name(&attachment.tap_name)?;
    for rule in &policy.rules {
        validate_network_rule(rule).map_err(|e| e.to_string())?;
    }

    let table = &attachment.nft_table;
    let tap = &attachment.tap_name;
    let guest_ip = attachment.guest_ip;
    let host_ip = attachment.host_ip;
    let mut out = String::with_capacity(2048);

    // Ensure idempotent atomic table replacement without failing if absent.
    let _ = writeln!(out, "add table inet {table}");
    let _ = writeln!(out, "delete table inet {table}");
    let _ = writeln!(out, "table inet {table} {{");

    // 1. Protect host services from guest TAP packets (permitting only local
    //    TPROXY-marked TCP and managed DNS proxy ports when active).
    let _ = writeln!(out, "  chain input {{");
    let _ = writeln!(
        out,
        "    type filter hook input priority -10; policy accept;"
    );
    if let Some(tp) = transparent {
        let _ = writeln!(
            out,
            "    iifname \"{tap}\" ip saddr {guest_ip} meta l4proto tcp meta mark {:#x} accept",
            tp.fwmark
        );
        let _ = writeln!(
            out,
            "    iifname \"{tap}\" ip saddr {guest_ip} ip daddr {host_ip} udp dport {} accept",
            tp.dns_port
        );
        let _ = writeln!(
            out,
            "    iifname \"{tap}\" ip saddr {guest_ip} ip daddr {host_ip} tcp dport {} accept",
            tp.dns_port
        );
    }
    let _ = writeln!(
        out,
        "    iifname \"{tap}\" ct state established,related accept"
    );
    let _ = writeln!(out, "    iifname \"{tap}\" drop");
    let _ = writeln!(out, "  }}");

    if let Some(tp) = transparent {
        let _ = writeln!(out, "  chain tproxy_prerouting {{");
        let _ = writeln!(
            out,
            "    type filter hook prerouting priority mangle; policy accept;"
        );
        // Always drop spoofed source IPs and cloud IMDS / link-local BEFORE TPROXY.
        let _ = writeln!(out, "    iifname \"{tap}\" ip saddr != {guest_ip} drop");
        let _ = writeln!(out, "    iifname \"{tap}\" ip daddr 169.254.169.254 drop");
        let _ = writeln!(out, "    iifname \"{tap}\" ip daddr 169.254.0.0/16 drop");
        let _ = writeln!(
            out,
            "    iifname \"{tap}\" meta l4proto tcp socket transparent 1 meta mark set {:#x} accept",
            tp.fwmark
        );
        let _ = writeln!(
            out,
            "    iifname \"{tap}\" ip saddr {guest_ip} ip daddr != {host_ip} tcp dport != 53 meta mark set {:#x} tproxy ip to 127.0.0.1:{} accept",
            tp.fwmark, tp.tproxy_port
        );
        let _ = writeln!(out, "  }}");

        let _ = writeln!(out, "  chain prerouting {{");
        let _ = writeln!(
            out,
            "    type nat hook prerouting priority dstnat; policy accept;"
        );
        // Always drop cloud IMDS / link-local BEFORE managed DNS DNAT.
        let _ = writeln!(out, "    iifname \"{tap}\" ip daddr 169.254.169.254 drop");
        let _ = writeln!(out, "    iifname \"{tap}\" ip daddr 169.254.0.0/16 drop");
        let _ = writeln!(
            out,
            "    iifname \"{tap}\" ip saddr {guest_ip} udp dport 53 dnat ip to {host_ip}:{}",
            tp.dns_port
        );
        let _ = writeln!(
            out,
            "    iifname \"{tap}\" ip saddr {guest_ip} tcp dport 53 dnat ip to {host_ip}:{}",
            tp.dns_port
        );
        let _ = writeln!(out, "  }}");
    }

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

    // 3. Egress chain: IPv4-only + anti-spoofing -> conntrack -> QUIC block -> anti-SSRF -> ordered rules -> default.
    let _ = writeln!(out, "  chain egress {{");
    let _ = writeln!(out, "    meta nfproto != ipv4 drop");
    let _ = writeln!(out, "    ip saddr != {guest_ip} drop");
    let _ = writeln!(out, "    ct state invalid drop");
    let _ = writeln!(out, "    ct state established,related accept");
    if transparent.is_some() {
        let _ = writeln!(out, "    udp dport 443 drop");
        let _ = writeln!(out, "    udp dport 80 drop");
    }
    // Unconditional cloud IMDS / link-local drop even when allow_private_ips=true (`INV-SEC4`).
    let _ = writeln!(out, "    ip daddr {{ 169.254.0.0/16 }} drop");
    let _ = writeln!(out, "    ip6 daddr {{ fe80::/10 }} drop");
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
    let default_egress_verdict = if transparent.is_some() {
        "drop"
    } else {
        nft_verdict(policy.default_egress)
    };
    let _ = writeln!(out, "    {default_egress_verdict}");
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
            if mabox_proxy::is_link_local_or_metadata_ip(probe.dst_ip)
                || (!policy.allow_private_ips
                    && is_ssrf_blocked_ip(probe.dst_ip, &config.subnet_cidr)?)
            {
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

fn ip_to_pure_mesh_ip(ip: IpAddr) -> PureMeshIp {
    match ip {
        IpAddr::V4(v4) => PureMeshIp::V4(v4.octets()),
        IpAddr::V6(v6) => PureMeshIp::V6(v6.octets()),
    }
}

/// Host-side East-West private mesh filter parameters attached to a sandbox's
/// TAP/veth slot without mutating constant in-guest `NETNS_GUEST_IP` (`169.254.0.21`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivateMeshTapSpec {
    pub network_id: String,
    /// Allocated private mesh IPv4 CIDR strictly within `100.64.0.0/10`.
    pub mesh_ipv4_cidr: String,
    /// Host-side split-horizon DNS listener port on `attachment.host_ip` (typically `53`).
    pub host_dns_port: u16,
}

fn validate_private_mesh_tap_spec(
    spec: &PrivateMeshTapSpec,
) -> Result<(PureMeshIp, u8, String), String> {
    if spec.network_id.trim().is_empty() {
        return Err("private mesh network_id must not be empty".to_owned());
    }
    if spec.host_dns_port == 0 {
        return Err("private mesh host_dns_port must be > 0".to_owned());
    }
    let parsed = ParsedCidr::parse(&spec.mesh_ipv4_cidr)?;
    let ParsedCidr::V4 { network, prefix } = parsed else {
        return Err(format!(
            "private mesh TAP CIDR {} must be IPv4 inside 100.64.0.0/10",
            spec.mesh_ipv4_cidr
        ));
    };
    let net_ip = PureMeshIp::V4(network.to_be_bytes());
    if !(10..=30).contains(&prefix)
        || !is_ip_in_mesh_prefix(net_ip, PureMeshIp::V4([100, 64, 0, 0]), 10)
        || is_mesh_blocked_host_or_metadata_ip(net_ip)
    {
        return Err(format!(
            "private mesh TAP CIDR {} must lie strictly within 100.64.0.0/10 (/10..=/30)",
            spec.mesh_ipv4_cidr
        ));
    }
    Ok((net_ip, prefix, parsed.canonical_string()))
}

/// Pure-Rust oracle evaluating host-side TAP egress for a sandbox attached to
/// an optional East-West [`PrivateMeshTapSpec`].
///
/// Guarantees fail-closed anti-spoofing (`src_ip == guest_ip`), unconditional
/// IMDS/link-local/host-RFC1918 denial via [`is_mesh_blocked_host_or_metadata_ip`],
/// cross-network mesh CIDR isolation (`100.64.0.0/10` outside `mesh_ipv4_cidr`),
/// and scoped access to the host-side split-horizon DNS responder.
///
/// # Errors
///
/// Returns an error if `policy`, `config`, or `mesh` contains invalid CIDRs/rules.
pub fn evaluate_mesh_tap_egress_packet(
    policy: &NetworkPolicy,
    attachment: &TapAttachment,
    config: &TapNetworkConfig,
    mesh: Option<&PrivateMeshTapSpec>,
    probe: &PacketProbe,
) -> Result<NetworkAction, String> {
    if probe.direction != NetworkDirection::Egress {
        return evaluate_l3_packet(policy, attachment, config, probe);
    }
    if probe.src_ip != IpAddr::V4(attachment.guest_ip) {
        return Ok(NetworkAction::Deny);
    }
    if let Some(spec) = mesh {
        let (mesh_net, mesh_prefix, _) = validate_private_mesh_tap_spec(spec)?;
        let proto = probe.protocol.trim().to_ascii_lowercase();
        if probe.dst_ip == IpAddr::V4(attachment.host_ip)
            && probe.dst_port == spec.host_dns_port
            && matches!(proto.as_str(), "udp" | "tcp")
        {
            return Ok(NetworkAction::Allow);
        }
        let pure_dst = ip_to_pure_mesh_ip(probe.dst_ip);
        if is_mesh_blocked_host_or_metadata_ip(pure_dst) {
            return Ok(NetworkAction::Deny);
        }
        if is_ip_in_mesh_prefix(pure_dst, mesh_net, mesh_prefix) {
            return Ok(NetworkAction::Allow);
        }
        if is_ip_in_mesh_prefix(pure_dst, PureMeshIp::V4([100, 64, 0, 0]), 10) {
            return Ok(NetworkAction::Deny);
        }
    }
    evaluate_l3_packet(policy, attachment, config, probe)
}

fn is_ssrf_blocked_ip(ip: IpAddr, tap_subnet: &str) -> Result<bool, String> {
    if is_mesh_blocked_host_or_metadata_ip(ip_to_pure_mesh_ip(ip)) {
        return Ok(true);
    }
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
    let _ = fs::remove_file(sandbox_dir.join(EGRESS_FENCED_MARKER_FILENAME));
    allocator.release(attachment.slot);
}

/// Renders an atomic pure-drop `nftables` ruleset for a legacy per-sandbox table
/// (`mbx_fw_<slot>`), immediately dropping ALL egress and ingress traffic
/// including already-established flows (`ct state established,related` is removed).
///
/// # Errors
///
/// Returns an error if the TAP interface or table name fails validation.
pub fn render_fenced_nftables_ruleset(attachment: &TapAttachment) -> Result<String, String> {
    validate_linux_iface_name(&attachment.tap_name)?;
    validate_linux_iface_name(&attachment.nft_table)?;
    let tap = &attachment.tap_name;
    let table = &attachment.nft_table;
    Ok(format!(
        "add table inet {table}\n\
         flush table inet {table}\n\
         table inet {table} {{\n\
           chain egress {{\n\
             type filter hook forward priority -10; policy accept;\n\
             iifname \"{tap}\" drop\n\
           }}\n\
           chain ingress {{\n\
             type filter hook forward priority -9; policy accept;\n\
             oifname \"{tap}\" drop\n\
           }}\n\
           chain host_input {{\n\
             type filter hook input priority -10; policy accept;\n\
             iifname \"{tap}\" drop\n\
           }}\n\
         }}\n"
    ))
}

/// Renders an atomic pure-drop update for one pooled slot's chains inside the
/// shared host table `mbx_fw_host`, dropping ALL egress and ingress traffic
/// (including established TCP flows) while leaving vmap dispatch intact.
///
/// # Errors
///
/// Returns an error if the host interface name fails validation.
pub fn render_host_table_slot_fenced_ruleset(attachment: &TapAttachment) -> Result<String, String> {
    validate_linux_iface_name(attachment.host_iface_name())?;
    let slot = attachment.slot;
    let egress_chain = format!("slot_{slot}_egress");
    let ingress_chain = format!("slot_{slot}_ingress");
    let input_chain = format!("slot_{slot}_input");
    let dnat_chain = format!("slot_{slot}_dnat");
    let tproxy_chain = format!("slot_{slot}_tproxy");
    Ok(format!(
        "add chain inet {HOST_NFT_TABLE} {input_chain}\n\
         flush chain inet {HOST_NFT_TABLE} {input_chain}\n\
         add chain inet {HOST_NFT_TABLE} {dnat_chain}\n\
         flush chain inet {HOST_NFT_TABLE} {dnat_chain}\n\
         add chain inet {HOST_NFT_TABLE} {tproxy_chain}\n\
         flush chain inet {HOST_NFT_TABLE} {tproxy_chain}\n\
         add chain inet {HOST_NFT_TABLE} {egress_chain}\n\
         flush chain inet {HOST_NFT_TABLE} {egress_chain}\n\
         add rule inet {HOST_NFT_TABLE} {egress_chain} drop\n\
         add chain inet {HOST_NFT_TABLE} {ingress_chain}\n\
         flush chain inet {HOST_NFT_TABLE} {ingress_chain}\n\
         add rule inet {HOST_NFT_TABLE} {ingress_chain} drop\n"
    ))
}

/// Immediately fences a sandbox's L2/L3 TAP egress channel (prior to pause,
/// migration, preemption evacuation, or destroy):
/// - For pooled `netns` slots (`attachment.netns_name.is_some()`): brings the
///   host-side veth (`mbxveth<slot>`) `DOWN` (instant L2 carrier drop unplugging
///   the namespace's sole exit without mutating the shared `mbx_fw_host` table)
///   and flushes slot `conntrack`.
/// - For legacy per-sandbox TAP (`attachment.netns_name.is_none()`): replaces
///   `mbx_fw_<slot>` with pure-`drop` rules (no `established,related` bypass),
///   brings `mbxtap<slot>` `DOWN`, and flushes `conntrack`.
///
/// Writes `<sandbox_dir>/egress-fenced` for auditability and `DryRun` testing.
///
/// # Errors
///
/// Returns an error if ruleset rendering or Linux `nft`/`ip` commands fail.
pub fn fence_tap_network(
    config: &TapNetworkConfig,
    attachment: &TapAttachment,
    sandbox_dir: &Path,
) -> Result<(), String> {
    if attachment.netns_name.is_some() {
        validate_linux_iface_name(attachment.host_iface_name())?;
        if sandbox_dir.exists() {
            let _ = fs::write(
                sandbox_dir.join(EGRESS_FENCED_MARKER_FILENAME),
                format!("iface={} state=down\n", attachment.host_iface_name()),
            );
        }
        if config.backend == TapBackendKind::LinuxSystem {
            let link_res = set_linux_host_iface_state(attachment, false);
            flush_linux_slot_conntrack(attachment);
            link_res?;
        }
        return Ok(());
    }

    let ruleset = render_fenced_nftables_ruleset(attachment)?;
    if sandbox_dir.exists() {
        let _ = fs::write(sandbox_dir.join(NFTABLES_RULESET_FILENAME), &ruleset);
        let _ = fs::write(
            sandbox_dir.join(EGRESS_FENCED_MARKER_FILENAME),
            format!("iface={} state=down\n", attachment.host_iface_name()),
        );
    }
    if config.backend == TapBackendKind::LinuxSystem {
        let nft_res = update_linux_pooled_slot_firewall(attachment, &ruleset);
        let link_res = set_linux_host_iface_state(attachment, false);
        flush_linux_slot_conntrack(attachment);
        nft_res?;
        link_res?;
    }
    Ok(())
}

/// Lifts a previous [`fence_tap_network`] on a live same-node `resume`:
/// restores the sandbox's `nftables` policy (when legacy per-sandbox table was
/// replaced) and brings the host-side TAP/veth interface back `UP`.
///
/// # Errors
///
/// Returns an error if ruleset rendering or Linux `nft`/`ip` commands fail.
pub fn unfence_tap_network(
    config: &TapNetworkConfig,
    attachment: &TapAttachment,
    policy: &NetworkPolicy,
    sandbox_dir: &Path,
) -> Result<(), String> {
    if attachment.netns_name.is_some() {
        validate_linux_iface_name(attachment.host_iface_name())?;
        if config.backend == TapBackendKind::LinuxSystem {
            set_linux_host_iface_state(attachment, true)?;
        }
        let _ = fs::remove_file(sandbox_dir.join(EGRESS_FENCED_MARKER_FILENAME));
        return Ok(());
    }

    let ruleset = render_nftables_ruleset(attachment, policy, config)?;
    if sandbox_dir.exists() {
        let _ = fs::write(sandbox_dir.join(NFTABLES_RULESET_FILENAME), &ruleset);
    }
    if config.backend == TapBackendKind::LinuxSystem {
        update_linux_pooled_slot_firewall(attachment, &ruleset)?;
        set_linux_host_iface_state(attachment, true)?;
    }
    let _ = fs::remove_file(sandbox_dir.join(EGRESS_FENCED_MARKER_FILENAME));
    Ok(())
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
        if meta.netns_name.is_some() {
            destroy_linux_pooled_slot(&meta);
        } else {
            teardown_linux_tap_and_nftables(&meta.tap_name, &meta.nft_table);
        }
    }
    let _ = fs::remove_file(meta_path);
    let _ = fs::remove_file(sandbox_dir.join(NFTABLES_RULESET_FILENAME));
}

/// Returns `true` when `policy` matches the pre-warmed slot default firewall
/// (allow public egress, deny ingress, anti-SSRF private/IMDS blocking enabled,
/// no custom L3 CIDR rules), enabling zero-subprocess O(1) slot acquisition.
#[must_use]
pub fn is_default_pool_policy(policy: &NetworkPolicy) -> bool {
    policy.rules.is_empty()
        && !policy.allow_private_ips
        && policy.default_egress == NetworkAction::Allow
        && policy.default_ingress == NetworkAction::Deny
        && policy.private_network_id.is_none()
        && policy.allowed_hosts.is_empty()
        && policy.blocked_hosts.is_empty()
        && policy.upstream_proxy.is_none()
}

/// Renders the idempotent single host-wide `nftables` table (`mbx_fw_host`)
/// using O(1) `ifname : verdict` dispatch maps (`@egress_dispatch`,
/// `@ingress_dispatch`), shared host input protection, TCP MSS clamping, and
/// subnet-level NAT masquerade.
///
/// # Errors
///
/// Returns a descriptive error if `config` contains an invalid subnet or upstream interface.
#[allow(clippy::too_many_lines)]
pub fn render_host_nft_base_table(config: &TapNetworkConfig) -> Result<String, String> {
    config.validate()?;
    let subnet = ParsedCidr::parse(&config.subnet_cidr)?.canonical_string();
    let mut out = String::with_capacity(1024);

    let _ = writeln!(out, "add table inet {HOST_NFT_TABLE}");
    let _ = writeln!(out, "table inet {HOST_NFT_TABLE} {{");
    let _ = writeln!(out, "  map egress_dispatch {{");
    let _ = writeln!(out, "    type ifname : verdict");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  map ingress_dispatch {{");
    let _ = writeln!(out, "    type ifname : verdict");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  map input_dispatch {{");
    let _ = writeln!(out, "    type ifname : verdict");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  map dnat_dispatch {{");
    let _ = writeln!(out, "    type ifname : verdict");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  map tproxy_dispatch {{");
    let _ = writeln!(out, "    type ifname : verdict");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  chain tproxy_prerouting {{");
    let _ = writeln!(
        out,
        "    type filter hook prerouting priority mangle; policy accept;"
    );
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  chain input {{");
    let _ = writeln!(
        out,
        "    type filter hook input priority -10; policy accept;"
    );
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  chain forward {{");
    let _ = writeln!(
        out,
        "    type filter hook forward priority -10; policy accept;"
    );
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "  chain prerouting {{");
    let _ = writeln!(
        out,
        "    type nat hook prerouting priority dstnat; policy accept;"
    );
    let _ = writeln!(out, "  }}");
    if config.enable_nat {
        let _ = writeln!(out, "  chain postrouting {{");
        let _ = writeln!(
            out,
            "    type nat hook postrouting priority 100; policy accept;"
        );
        let _ = writeln!(out, "  }}");
    }
    let _ = writeln!(out, "}}");

    let fwmark = crate::egress_proxy::MABOX_TPROXY_FWMARK;
    let _ = writeln!(out, "flush chain inet {HOST_NFT_TABLE} tproxy_prerouting");
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} tproxy_prerouting iifname \"mbxveth*\" ip daddr 169.254.169.254 drop"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} tproxy_prerouting iifname \"mbxveth*\" ip daddr 169.254.0.0/16 drop"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} tproxy_prerouting iifname \"mbxtap*\" ip daddr 169.254.169.254 drop"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} tproxy_prerouting iifname \"mbxtap*\" ip daddr 169.254.0.0/16 drop"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} tproxy_prerouting iifname \"mbxveth*\" meta l4proto tcp socket transparent 1 meta mark set {fwmark:#x} accept"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} tproxy_prerouting iifname \"mbxtap*\" meta l4proto tcp socket transparent 1 meta mark set {fwmark:#x} accept"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} tproxy_prerouting iifname vmap @tproxy_dispatch"
    );

    let _ = writeln!(out, "flush chain inet {HOST_NFT_TABLE} input");
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} input iifname vmap @input_dispatch"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} input iifname \"mbxveth*\" ct state established,related accept"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} input iifname \"mbxveth*\" drop"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} input iifname \"mbxtap*\" ct state established,related accept"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} input iifname \"mbxtap*\" drop"
    );
    let _ = writeln!(out, "flush chain inet {HOST_NFT_TABLE} prerouting");
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} prerouting iifname vmap @dnat_dispatch"
    );

    let _ = writeln!(out, "flush chain inet {HOST_NFT_TABLE} forward");
    if config.enable_nat {
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} forward iifname \"mbxveth*\" tcp flags syn tcp option maxseg size set rt mtu"
        );
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} forward oifname \"mbxveth*\" tcp flags syn tcp option maxseg size set rt mtu"
        );
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} forward iifname \"mbxtap*\" tcp flags syn tcp option maxseg size set rt mtu"
        );
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} forward oifname \"mbxtap*\" tcp flags syn tcp option maxseg size set rt mtu"
        );
    }
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} forward iifname vmap @egress_dispatch"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} forward oifname vmap @ingress_dispatch"
    );

    if config.enable_nat {
        let _ = writeln!(out, "flush chain inet {HOST_NFT_TABLE} postrouting");
        if let Some(upstream) = &config.upstream_interface {
            let _ = writeln!(
                out,
                "add rule inet {HOST_NFT_TABLE} postrouting ip saddr {subnet} oifname \"{upstream}\" masquerade"
            );
        } else {
            let _ = writeln!(
                out,
                "add rule inet {HOST_NFT_TABLE} postrouting ip saddr {subnet} oifname != \"mbxveth*\" oifname != \"mbxtap*\" masquerade"
            );
        }
    }
    Ok(out)
}

/// Renders an atomic per-slot chain update inside the single host `nftables`
/// table (`mbx_fw_host`). Set `attach_vmap = true` on initial slot creation and
/// `attach_vmap = false` when updating or resetting rules on an already-registered slot.
///
/// # Errors
///
/// Returns a descriptive error if `config`, interface name, or any L3 rule is invalid.
#[allow(clippy::too_many_lines)]
pub fn render_host_table_slot_ruleset(
    attachment: &TapAttachment,
    policy: &NetworkPolicy,
    config: &TapNetworkConfig,
    attach_vmap: bool,
) -> Result<String, String> {
    render_host_table_slot_ruleset_with_mesh(attachment, policy, config, None, attach_vmap)
}

/// Renders an atomic per-slot chain update inside `mbx_fw_host` with optional
/// host-side East-West private mesh forwarding rules (preserving constant
/// in-guest `NETNS_GUEST_IP = 169.254.0.21` and blocking IMDS / host RFC1918 /
/// other networks' mesh CIDRs).
///
/// # Errors
///
/// Returns a descriptive error if `config`, interface name, mesh CIDR, or any L3 rule is invalid.
#[allow(clippy::too_many_lines)]
pub fn render_host_table_slot_ruleset_with_mesh(
    attachment: &TapAttachment,
    policy: &NetworkPolicy,
    config: &TapNetworkConfig,
    mesh: Option<&PrivateMeshTapSpec>,
    attach_vmap: bool,
) -> Result<String, String> {
    render_host_table_slot_ruleset_with_mesh_and_transparent(
        attachment,
        policy,
        config,
        mesh,
        None,
        attach_vmap,
    )
}

/// Renders an atomic per-slot `nftables` update inside `mbx_fw_host` with
/// optional East-West private mesh AND optional transparent L7 DNS/HTTP/TLS
/// DNAT + UDP-443 QUIC drop rules (Issue #286).
///
/// # Errors
///
/// Returns a descriptive error if `config`, interface name, mesh CIDR, or any
/// L3 rule is invalid.
#[allow(clippy::too_many_lines)]
pub fn render_host_table_slot_ruleset_with_mesh_and_transparent(
    attachment: &TapAttachment,
    policy: &NetworkPolicy,
    config: &TapNetworkConfig,
    mesh: Option<&PrivateMeshTapSpec>,
    transparent: Option<crate::engine_kit::TransparentEgressPorts>,
    attach_vmap: bool,
) -> Result<String, String> {
    config.validate()?;
    let iface = attachment.host_iface_name();
    validate_linux_iface_name(iface)?;
    for rule in &policy.rules {
        validate_network_rule(rule).map_err(|e| e.to_string())?;
    }
    let validated_mesh = match mesh {
        Some(spec) => Some((spec, validate_private_mesh_tap_spec(spec)?.2)),
        None => None,
    };

    let slot = attachment.slot;
    let guest_ip = attachment.guest_ip;
    let host_ip = attachment.host_ip;
    let egress_chain = format!("slot_{slot}_egress");
    let ingress_chain = format!("slot_{slot}_ingress");
    let input_chain = format!("slot_{slot}_input");
    let dnat_chain = format!("slot_{slot}_dnat");
    let tproxy_chain = format!("slot_{slot}_tproxy");
    let mut out = String::with_capacity(2048);

    let _ = writeln!(out, "add chain inet {HOST_NFT_TABLE} {input_chain}");
    let _ = writeln!(out, "flush chain inet {HOST_NFT_TABLE} {input_chain}");
    let _ = writeln!(out, "add chain inet {HOST_NFT_TABLE} {dnat_chain}");
    let _ = writeln!(out, "flush chain inet {HOST_NFT_TABLE} {dnat_chain}");
    let _ = writeln!(out, "add chain inet {HOST_NFT_TABLE} {tproxy_chain}");
    let _ = writeln!(out, "flush chain inet {HOST_NFT_TABLE} {tproxy_chain}");
    if let Some(tp) = transparent {
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {input_chain} ip saddr {guest_ip} meta l4proto tcp meta mark {:#x} accept",
            tp.fwmark
        );
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {input_chain} ip saddr {guest_ip} ip daddr {host_ip} udp dport {} accept",
            tp.dns_port
        );
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {input_chain} ip saddr {guest_ip} ip daddr {host_ip} tcp dport {} accept",
            tp.dns_port
        );
        // Always drop spoofed source IPs and cloud IMDS / link-local BEFORE TPROXY.
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {tproxy_chain} ip saddr != {guest_ip} drop"
        );
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {tproxy_chain} ip daddr 169.254.169.254 drop"
        );
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {tproxy_chain} ip daddr {{ 169.254.0.0/16 }} drop"
        );
        // Steer ALL non-DNS outbound TCP (any destination port) into the
        // host-wide IP_TRANSPARENT TPROXY listener untouched.
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {tproxy_chain} ip saddr {guest_ip} ip daddr != {host_ip} tcp dport != 53 meta mark set {:#x} tproxy ip to 127.0.0.1:{} accept",
            tp.fwmark, tp.tproxy_port
        );
        // Always drop cloud IMDS / link-local BEFORE managed DNS DNAT.
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {dnat_chain} ip daddr 169.254.169.254 drop"
        );
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {dnat_chain} ip daddr {{ 169.254.0.0/16 }} drop"
        );
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {dnat_chain} ip saddr {guest_ip} udp dport 53 dnat ip to {host_ip}:{}",
            tp.dns_port
        );
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {dnat_chain} ip saddr {guest_ip} tcp dport 53 dnat ip to {host_ip}:{}",
            tp.dns_port
        );
    }

    let _ = writeln!(out, "add chain inet {HOST_NFT_TABLE} {egress_chain}");
    let _ = writeln!(out, "flush chain inet {HOST_NFT_TABLE} {egress_chain}");
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} {egress_chain} meta nfproto != ipv4 drop"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} {egress_chain} ip saddr != {guest_ip} drop"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} {egress_chain} ct state invalid drop"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} {egress_chain} ct state established,related accept"
    );
    if transparent.is_some() {
        // Block QUIC/HTTP3 bypass over UDP 443/80 (Issue #286).
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {egress_chain} udp dport 443 drop"
        );
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {egress_chain} udp dport 80 drop"
        );
    }
    if let Some((spec, mesh_cidr)) = &validated_mesh {
        let dns_port = spec.host_dns_port;
        // Host-side split-horizon DNS responder ONLY on host_ip:dns_port.
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {egress_chain} ip daddr {host_ip} udp dport {dns_port} accept"
        );
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {egress_chain} ip daddr {host_ip} tcp dport {dns_port} accept"
        );
        // Strictly allow ONLY this sandbox's own private mesh CIDR before dropping
        // IMDS, host RFC1918, loopback, link-local, and all other tenants' 100.64.0.0/10 CIDRs.
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {egress_chain} ip daddr {mesh_cidr} accept"
        );
    }
    // Unconditional cloud IMDS / link-local drop even when allow_private_ips=true (`INV-SEC4`).
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} {egress_chain} ip daddr {{ 169.254.0.0/16 }} drop"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} {egress_chain} ip6 daddr {{ fe80::/10 }} drop"
    );
    if !policy.allow_private_ips || validated_mesh.is_some() {
        let mut blocked_v4: Vec<String> = ANTI_SSRF_IPV4_CIDRS
            .iter()
            .map(|c| (*c).to_owned())
            .collect();
        let tap_subnet = ParsedCidr::parse(&config.subnet_cidr)?.canonical_string();
        if !blocked_v4.contains(&tap_subnet) {
            blocked_v4.push(tap_subnet);
        }
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {egress_chain} ip daddr {{ {} }} drop",
            blocked_v4.join(", ")
        );
        let _ = writeln!(
            out,
            "add rule inet {HOST_NFT_TABLE} {egress_chain} ip6 daddr {{ {} }} drop",
            ANTI_SSRF_IPV6_CIDRS.join(", ")
        );
    }
    for rule in policy
        .rules
        .iter()
        .filter(|r| r.direction == NetworkDirection::Egress)
    {
        let stmt = format_nft_rule(rule, "daddr")?;
        let _ = writeln!(out, "add rule inet {HOST_NFT_TABLE} {egress_chain} {stmt}");
    }
    let default_egress_verdict = if transparent.is_some() {
        "drop"
    } else {
        nft_verdict(policy.default_egress)
    };
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} {egress_chain} {default_egress_verdict}"
    );

    let _ = writeln!(out, "add chain inet {HOST_NFT_TABLE} {ingress_chain}");
    let _ = writeln!(out, "flush chain inet {HOST_NFT_TABLE} {ingress_chain}");
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} {ingress_chain} meta nfproto != ipv4 drop"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} {ingress_chain} ip daddr != {guest_ip} drop"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} {ingress_chain} ct state invalid drop"
    );
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} {ingress_chain} ct state established,related accept"
    );
    for rule in policy
        .rules
        .iter()
        .filter(|r| r.direction == NetworkDirection::Ingress)
    {
        let stmt = format_nft_rule(rule, "saddr")?;
        let _ = writeln!(out, "add rule inet {HOST_NFT_TABLE} {ingress_chain} {stmt}");
    }
    let _ = writeln!(
        out,
        "add rule inet {HOST_NFT_TABLE} {ingress_chain} {}",
        nft_verdict(policy.default_ingress)
    );

    if attach_vmap {
        let _ = writeln!(
            out,
            "add element inet {HOST_NFT_TABLE} egress_dispatch {{ \"{iface}\" : jump {egress_chain} }}"
        );
        let _ = writeln!(
            out,
            "add element inet {HOST_NFT_TABLE} ingress_dispatch {{ \"{iface}\" : jump {ingress_chain} }}"
        );
        let _ = writeln!(
            out,
            "add element inet {HOST_NFT_TABLE} input_dispatch {{ \"{iface}\" : jump {input_chain} }}"
        );
        let _ = writeln!(
            out,
            "add element inet {HOST_NFT_TABLE} dnat_dispatch {{ \"{iface}\" : jump {dnat_chain} }}"
        );
        let _ = writeln!(
            out,
            "add element inet {HOST_NFT_TABLE} tproxy_dispatch {{ \"{iface}\" : jump {tproxy_chain} }}"
        );
    }
    Ok(out)
}

/// Renders the `nftables` statements to remove one slot's vmap dispatch entries
/// and per-slot chains from `mbx_fw_host`.
#[must_use]
pub fn render_host_table_slot_remove(attachment: &TapAttachment) -> String {
    let slot = attachment.slot;
    let iface = attachment.host_iface_name();
    format!(
        "delete element inet {HOST_NFT_TABLE} egress_dispatch {{ \"{iface}\" }}\n\
         delete element inet {HOST_NFT_TABLE} ingress_dispatch {{ \"{iface}\" }}\n\
         delete element inet {HOST_NFT_TABLE} input_dispatch {{ \"{iface}\" }}\n\
         delete element inet {HOST_NFT_TABLE} dnat_dispatch {{ \"{iface}\" }}\n\
         delete element inet {HOST_NFT_TABLE} tproxy_dispatch {{ \"{iface}\" }}\n\
         flush chain inet {HOST_NFT_TABLE} slot_{slot}_input\n\
         delete chain inet {HOST_NFT_TABLE} slot_{slot}_input\n\
         flush chain inet {HOST_NFT_TABLE} slot_{slot}_dnat\n\
         delete chain inet {HOST_NFT_TABLE} slot_{slot}_dnat\n\
         flush chain inet {HOST_NFT_TABLE} slot_{slot}_tproxy\n\
         delete chain inet {HOST_NFT_TABLE} slot_{slot}_tproxy\n\
         flush chain inet {HOST_NFT_TABLE} slot_{slot}_egress\n\
         delete chain inet {HOST_NFT_TABLE} slot_{slot}_egress\n\
         flush chain inet {HOST_NFT_TABLE} slot_{slot}_ingress\n\
         delete chain inet {HOST_NFT_TABLE} slot_{slot}_ingress\n"
    )
}

/// Applies transparent L7 DNS/HTTP/TLS DNAT + QUIC-block `nftables` rules to an
/// already-provisioned TAP attachment (both pooled host-table and standalone
/// legacy TAP modes) and persists `<sandbox_dir>/nftables.conf` (Issue #286).
///
/// # Errors
///
/// Returns a descriptive error if ruleset rendering, file persistence, or Linux
/// `nft -f -` application fails.
pub fn apply_tap_transparent_egress(
    config: &TapNetworkConfig,
    attachment: &TapAttachment,
    policy: &NetworkPolicy,
    transparent: crate::engine_kit::TransparentEgressPorts,
    sandbox_dir: &Path,
) -> Result<(), String> {
    let ruleset = if attachment.netns_name.is_some() {
        render_host_table_slot_ruleset_with_mesh_and_transparent(
            attachment,
            policy,
            config,
            None,
            Some(transparent),
            false,
        )?
    } else {
        render_nftables_ruleset_with_transparent(attachment, policy, config, Some(transparent))?
    };
    if config.backend == TapBackendKind::LinuxSystem {
        update_linux_pooled_slot_firewall(attachment, &ruleset)?;
    }
    if sandbox_dir.exists() {
        fs::write(sandbox_dir.join(NFTABLES_RULESET_FILENAME), &ruleset)
            .map_err(|e| format!("failed to write {NFTABLES_RULESET_FILENAME}: {e}"))?;
    }
    Ok(())
}

/// Renders the static 1:1 stateless NAT ruleset installed once inside a per-slot
/// Linux `netns` (`mbx_ns_<slot>`), mapping constant in-guest `169.254.0.21`
/// to the slot's unique host-routable IP `attachment.guest_ip`.
#[must_use]
pub fn render_netns_nat_ruleset(attachment: &TapAttachment) -> String {
    let in_guest_ip = attachment.effective_guest_ip();
    let external_ip = attachment.guest_ip;
    format!(
        "add table ip mbx_slot_nat\n\
         delete table ip mbx_slot_nat\n\
         table ip mbx_slot_nat {{\n\
           chain prerouting {{\n\
             type nat hook prerouting priority dstnat; policy accept;\n\
             iifname \"{NETNS_VETH_PEER_NAME}\" ip daddr {external_ip} dnat to {in_guest_ip}\n\
           }}\n\
           chain postrouting {{\n\
             type nat hook postrouting priority srcnat; policy accept;\n\
             oifname \"{NETNS_VETH_PEER_NAME}\" ip saddr {in_guest_ip} snat to {external_ip}\n\
           }}\n\
         }}\n"
    )
}

/// Live observability snapshot of [`TapSlotPool`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TapSlotPoolStats {
    pub new_ready: usize,
    pub reused_ready: usize,
    pub cooling_down: usize,
    pub in_use: usize,
    pub total_created: u64,
    pub total_acquired_from_new: u64,
    pub total_acquired_from_reused: u64,
    pub total_acquired_on_demand: u64,
    pub total_recycled: u64,
    pub total_destroyed: u64,
    pub conntrack_flushes: u64,
    pub firewall_mutations: u64,
    pub egress_fences: u64,
}

#[derive(Clone, Debug)]
struct PooledSlot {
    attachment: TapAttachment,
    /// Authoritative pure Sans-I/O firewall & egress-fence sanitization phase
    /// (`mabox_core::fsm::node::TapSlotSecurityFsm`).
    security: mabox_core::fsm::node::TapSlotSecurityPhase,
}

struct TeardownJob {
    slot: PooledSlot,
    ready_at: Instant,
}

struct PoolState {
    allocator: TapSlotAllocator,
    host_table_initialized: bool,
    new_slots: VecDeque<PooledSlot>,
    reused_slots: VecDeque<PooledSlot>,
    /// Sanitized slots waiting only for their `ready_at` cooldown deadline
    /// (kept sorted by ascending `ready_at`). Separating sanitization from the
    /// cooldown timer prevents teardown workers from head-of-line blocking on
    /// `return_delay_ms` sleeps during burst destroys.
    cooling_slots: VecDeque<(Instant, PooledSlot)>,
    in_use: BTreeMap<u32, PooledSlot>,
    teardown_queue: VecDeque<TeardownJob>,
    cooling_inflight: usize,
    refill_inflight: usize,
    shutdown: bool,
    stats: TapSlotPoolStats,
}

struct TapSlotPoolInner {
    config: TapNetworkConfig,
    ebpf: EbpfFirewallPlane,
    /// Serializes one-time creation of `inet mbx_fw_host` across concurrent
    /// refill / on-demand threads without holding `state` during subprocess I/O.
    host_table_init_lock: Mutex<()>,
    state: Mutex<PoolState>,
    refill_cv: Condvar,
    teardown_cv: Condvar,
    ready_cv: Condvar,
}

struct PoolShutdownGuard {
    inner: Arc<TapSlotPoolInner>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for PoolShutdownGuard {
    fn drop(&mut self) {
        shutdown_pool_inner(&self.inner, &self.workers);
    }
}

fn shutdown_pool_inner(inner: &TapSlotPoolInner, workers: &Mutex<Vec<JoinHandle<()>>>) {
    {
        let mut guard = inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.shutdown = true;
        inner.refill_cv.notify_all();
        inner.teardown_cv.notify_all();
        inner.ready_cv.notify_all();
    }
    let handles: Vec<JoinHandle<()>> = {
        let mut locked = workers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *locked)
    };
    for handle in handles {
        let _ = handle.join();
    }
    // Destroy any remaining idle or cooling pooled slots cleanly on shutdown.
    let leftover: Vec<PooledSlot> = {
        let mut guard = inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut items = Vec::with_capacity(
            guard.new_slots.len()
                + guard.reused_slots.len()
                + guard.cooling_slots.len()
                + guard.teardown_queue.len(),
        );
        items.extend(guard.new_slots.drain(..));
        items.extend(guard.reused_slots.drain(..));
        items.extend(guard.cooling_slots.drain(..).map(|(_, slot)| slot));
        items.extend(guard.teardown_queue.drain(..).map(|job| job.slot));
        items
    };
    for slot in leftover {
        if let Some(host_veth) = slot.attachment.host_veth.as_deref() {
            inner.ebpf.detach_interface(host_veth);
        }
        if inner.config.backend == TapBackendKind::LinuxSystem {
            destroy_pooled_slot_kernel(&slot.attachment);
        }
        let mut guard = inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.allocator.release(slot.attachment.slot);
        guard.stats.total_destroyed = guard.stats.total_destroyed.saturating_add(1);
    }
}

#[must_use]
const fn can_enforce_tap_policy_via_ebpf_only(ebpf_active: bool, egress_rule_count: usize) -> bool {
    ebpf_active && egress_rule_count <= MAX_EBPF_SLOT_RULES
}

#[must_use]
const fn should_apply_tap_custom_nft(default_policy: bool, ebpf_enforced_only: bool) -> bool {
    !default_policy && !ebpf_enforced_only
}

/// Dual-tier pre-allocated network slot pool shared across all worker shards
/// (`new_slots_pool` + cooled-down `reused_slots_pool` + bounded teardown pool).
#[derive(Clone)]
pub struct TapSlotPool {
    inner: Arc<TapSlotPoolInner>,
    shutdown_guard: Arc<PoolShutdownGuard>,
}

impl std::fmt::Debug for TapSlotPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TapSlotPool")
            .field("use_netns", &self.inner.config.pool.use_netns)
            .field("new_slots_target", &self.inner.config.pool.new_slots_target)
            .field(
                "reused_slots_capacity",
                &self.inner.config.pool.reused_slots_capacity,
            )
            .field("return_delay_ms", &self.inner.config.pool.return_delay_ms)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl TapSlotPool {
    /// Creates a new dual-tier network slot pool and spawns its background
    /// pre-allocation refiller and bounded teardown/cooldown worker threads.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error if `config` is invalid.
    pub fn new(config: TapNetworkConfig) -> Result<Self, String> {
        let ebpf = if config.backend == TapBackendKind::LinuxSystem && config.pool.use_netns {
            EbpfFirewallPlane::new_auto("tap")
        } else {
            EbpfFirewallPlane::new_dry_run(FirewallBackendMode::Nftables)
        };
        Self::new_with_ebpf_plane(config, ebpf)
    }

    /// Creates a new [`TapSlotPool`] with an explicit [`EbpfFirewallPlane`]
    /// (used for deterministic eBPF `TCX` vs `nftables` dry-run testing).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error if `config` is invalid.
    pub fn new_with_ebpf_plane(
        config: TapNetworkConfig,
        ebpf: EbpfFirewallPlane,
    ) -> Result<Self, String> {
        config.validate()?;
        let allocator = TapSlotAllocator::new(&config.subnet_cidr)?;
        let teardown_workers = config.pool.teardown_workers.clamp(1, 16);
        let refill_workers = if config.pool.new_slots_target == 0 {
            0
        } else if config.pool.new_slots_target == 1 {
            1
        } else {
            let nproc = thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
            (nproc / 8).clamp(2, 8).min(config.pool.new_slots_target)
        };
        let inner = Arc::new(TapSlotPoolInner {
            config,
            ebpf,
            host_table_init_lock: Mutex::new(()),
            state: Mutex::new(PoolState {
                allocator,
                host_table_initialized: false,
                new_slots: VecDeque::new(),
                reused_slots: VecDeque::new(),
                cooling_slots: VecDeque::new(),
                in_use: BTreeMap::new(),
                teardown_queue: VecDeque::new(),
                cooling_inflight: 0,
                refill_inflight: 0,
                shutdown: false,
                stats: TapSlotPoolStats::default(),
            }),
            refill_cv: Condvar::new(),
            teardown_cv: Condvar::new(),
            ready_cv: Condvar::new(),
        });

        let mut handles = Vec::with_capacity(teardown_workers + refill_workers);
        for idx in 0..refill_workers {
            let refill_inner = Arc::clone(&inner);
            if let Ok(handle) = thread::Builder::new()
                .name(format!("mabox-tap-refill-{idx}"))
                .spawn(move || refill_worker_loop(&refill_inner))
            {
                handles.push(handle);
            }
        }
        for idx in 0..teardown_workers {
            let td_inner = Arc::clone(&inner);
            if let Ok(handle) = thread::Builder::new()
                .name(format!("mabox-tap-td-{idx}"))
                .spawn(move || teardown_worker_loop(&td_inner))
            {
                handles.push(handle);
            }
        }
        let guard = Arc::new(PoolShutdownGuard {
            inner: Arc::clone(&inner),
            workers: Mutex::new(handles),
        });
        Ok(Self {
            inner,
            shutdown_guard: guard,
        })
    }

    /// Returns a point-in-time snapshot of pool queue depths and lifetime counters.
    #[must_use]
    pub fn stats(&self) -> TapSlotPoolStats {
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut s = guard.stats;
        s.new_ready = guard.new_slots.len();
        s.reused_ready = guard.reused_slots.len();
        s.cooling_down = guard
            .teardown_queue
            .len()
            .saturating_add(guard.cooling_inflight)
            .saturating_add(guard.cooling_slots.len());
        s.in_use = guard.in_use.len();
        s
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

    /// Reserves an already-live slot ID during rolling-upgrade reattach so
    /// newly created pool slots never collide with a surviving sandbox.
    pub fn reserve_slot(&self, slot: u32) -> bool {
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.allocator.reserve_slot(slot)
    }

    /// Returns all slot IDs currently owned by this pool (`new_slots`,
    /// `reused_slots`, `in_use`, cooling-down, and in-flight allocations) so
    /// startup orphan reclaim never deletes live pre-warmed slots.
    #[must_use]
    pub fn active_slot_ids(&self) -> BTreeSet<u32> {
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.allocator.active_slots()
    }

    /// Waits up to `timeout` until `new_slots_pool` holds at least `target`
    /// pre-warmed slots. Returns `true` if reached before timeout.
    #[must_use]
    pub fn wait_until_new_pool_ready(&self, target: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.new_slots.len() < target && !guard.shutdown {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = self
                .inner
                .ready_cv
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next;
        }
        guard.new_slots.len() >= target
    }

    /// Waits up to `timeout` until all pending teardown/cooldown jobs finish.
    #[must_use]
    pub fn wait_until_cooling_drained(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while (!guard.teardown_queue.is_empty()
            || guard.cooling_inflight > 0
            || !guard.cooling_slots.is_empty())
            && !guard.shutdown
        {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, _) = self
                .inner
                .ready_cv
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next;
        }
        guard.teardown_queue.is_empty()
            && guard.cooling_inflight == 0
            && guard.cooling_slots.is_empty()
    }

    fn pop_healthy_pooled_slot(&self) -> Option<PooledSlot> {
        loop {
            let candidate = {
                let mut guard = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // Eagerly reap any matured cooled-down slots right at acquire time
                // without ever blocking acquire on overflow destruction.
                harvest_ready_for_acquire_locked(
                    &mut guard,
                    self.inner.config.pool.reused_slots_capacity,
                    Instant::now(),
                );
                if let Some(slot) = guard.reused_slots.pop_front() {
                    Some((slot, true))
                } else if let Some(slot) = guard.new_slots.pop_front() {
                    if guard.new_slots.len().saturating_add(guard.refill_inflight)
                        < self.inner.config.pool.new_slots_target
                    {
                        self.inner.refill_cv.notify_all();
                    }
                    Some((slot, false))
                } else {
                    self.inner.refill_cv.notify_all();
                    None
                }
            };
            let (slot, from_reused) = candidate?;
            if self.inner.config.backend == TapBackendKind::LinuxSystem
                && !slot_kernel_healthy(&slot.attachment)
            {
                if let Some(host_veth) = slot.attachment.host_veth.as_deref() {
                    self.inner.ebpf.detach_interface(host_veth);
                }
                destroy_pooled_slot_kernel(&slot.attachment);
                let mut guard = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.allocator.release(slot.attachment.slot);
                guard.stats.total_destroyed = guard.stats.total_destroyed.saturating_add(1);
                if guard.new_slots.len().saturating_add(guard.refill_inflight)
                    < self.inner.config.pool.new_slots_target
                {
                    self.inner.refill_cv.notify_all();
                }
                continue;
            }
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if from_reused {
                guard.stats.total_acquired_from_reused =
                    guard.stats.total_acquired_from_reused.saturating_add(1);
            } else {
                guard.stats.total_acquired_from_new =
                    guard.stats.total_acquired_from_new.saturating_add(1);
            }
            return Some(slot);
        }
    }

    /// Acquires a ready network slot in `O(1)` from `reused_slots_pool` or
    /// `new_slots_pool` (falling back to on-demand creation during extreme
    /// bursts), mutating the single host `nftables` table only when `policy`
    /// deviates from the pre-warmed anti-SSRF default.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error on invalid policy, subnet exhaustion, or
    /// kernel provisioning failure.
    #[allow(clippy::too_many_lines)]
    pub fn acquire(
        &self,
        policy: &NetworkPolicy,
        sandbox_dir: &Path,
    ) -> Result<TapAttachment, String> {
        self.inner.config.validate()?;
        for rule in &policy.rules {
            validate_network_rule(rule).map_err(|e| e.to_string())?;
        }

        let default_policy = is_default_pool_policy(policy);
        let mut slot = if let Some(slot) = self.pop_healthy_pooled_slot() {
            slot
        } else {
            let created = allocate_and_create_slot(&self.inner)?;
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.stats.total_acquired_on_demand =
                guard.stats.total_acquired_on_demand.saturating_add(1);
            created
        };
        let _ = slot.security.begin_acquire();

        let ruleset_res = if slot.attachment.netns_name.is_some() {
            render_host_table_slot_ruleset(&slot.attachment, policy, &self.inner.config, false)
        } else {
            render_nftables_ruleset(&slot.attachment, policy, &self.inner.config)
        };
        let ruleset = match ruleset_res {
            Ok(rendered) => rendered,
            Err(err) => {
                self.requeue_failed_acquire(slot);
                return Err(err);
            }
        };

        let egress_rules = policy
            .rules
            .iter()
            .filter(|r| r.direction == NetworkDirection::Egress)
            .count();
        let ebpf_only_candidate =
            can_enforce_tap_policy_via_ebpf_only(self.inner.ebpf.is_ebpf_active(), egress_rules);
        let mut ebpf_enforced_only = false;
        if let Some(host_veth) = slot.attachment.host_veth.as_deref()
            && self.inner.ebpf.is_ebpf_active()
        {
            if ebpf_only_candidate {
                if self
                    .inner
                    .ebpf
                    .apply_slot_policy(
                        host_veth,
                        policy,
                        slot.attachment.guest_ip,
                        slot.attachment.host_ip,
                        None,
                        Some(53),
                    )
                    .is_ok()
                {
                    ebpf_enforced_only = true;
                }
            } else {
                let passthrough = NetworkPolicy {
                    default_egress: NetworkAction::Allow,
                    allow_private_ips: true,
                    ..NetworkPolicy::default()
                };
                let _ = self.inner.ebpf.apply_slot_policy(
                    host_veth,
                    &passthrough,
                    slot.attachment.guest_ip,
                    slot.attachment.host_ip,
                    None,
                    Some(53),
                );
            }
        }

        if should_apply_tap_custom_nft(default_policy, ebpf_enforced_only) {
            if self.inner.config.backend == TapBackendKind::LinuxSystem
                && let Err(err) = update_linux_pooled_slot_firewall(&slot.attachment, &ruleset)
            {
                self.requeue_failed_acquire(slot);
                return Err(err);
            }
            slot.security.mark_custom_firewall();
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.stats.firewall_mutations = guard.stats.firewall_mutations.saturating_add(1);
        }

        if let Err(err) = fs::write(sandbox_dir.join(NFTABLES_RULESET_FILENAME), &ruleset) {
            self.requeue_failed_acquire(slot);
            return Err(format!(
                "failed to write {NFTABLES_RULESET_FILENAME}: {err}"
            ));
        }
        let meta_bytes = match serde_json::to_vec_pretty(&slot.attachment) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.requeue_failed_acquire(slot);
                return Err(format!("failed to serialize tap metadata: {err}"));
            }
        };
        if let Err(err) = fs::write(sandbox_dir.join(TAP_METADATA_FILENAME), meta_bytes) {
            let _ = fs::remove_file(sandbox_dir.join(NFTABLES_RULESET_FILENAME));
            self.requeue_failed_acquire(slot);
            return Err(format!("failed to write {TAP_METADATA_FILENAME}: {err}"));
        }

        let attachment = slot.attachment.clone();
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.in_use.insert(attachment.slot, slot);
        Ok(attachment)
    }

    fn requeue_failed_acquire(&self, mut slot: PooledSlot) {
        slot.security.release_for_sanitize();
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.teardown_queue.push_back(TeardownJob {
            slot,
            ready_at: Instant::now(),
        });
        self.inner.teardown_cv.notify_one();
    }

    /// Installs transparent L7 DNS/HTTP/TLS DNAT + QUIC-block `nftables` rules
    /// onto an already-acquired pooled slot and marks it as having a custom
    /// firewall so cooldown sanitization resets it before reuse (Issue #286).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error if ruleset rendering, `nftables.conf`
    /// persistence, or Linux `nft -f -` fails.
    pub fn apply_transparent_egress(
        &self,
        attachment: &TapAttachment,
        policy: &NetworkPolicy,
        transparent: crate::engine_kit::TransparentEgressPorts,
        sandbox_dir: &Path,
    ) -> Result<(), String> {
        apply_tap_transparent_egress(
            &self.inner.config,
            attachment,
            policy,
            transparent,
            sandbox_dir,
        )?;
        if let Some(host_veth) = attachment.host_veth.as_deref() {
            let passthrough = NetworkPolicy {
                default_egress: NetworkAction::Allow,
                allow_private_ips: true,
                ..NetworkPolicy::default()
            };
            let _ = self.inner.ebpf.apply_slot_policy(
                host_veth,
                &passthrough,
                attachment.guest_ip,
                attachment.host_ip,
                None,
                Some(53),
            );
        }
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = guard.in_use.get_mut(&attachment.slot) {
            slot.security.mark_custom_firewall();
        }
        guard.stats.firewall_mutations = guard.stats.firewall_mutations.saturating_add(1);
        Ok(())
    }

    /// Releases an active slot asynchronously into the bounded teardown/cooldown
    /// pool so `destroy` never blocks on kernel netns/conntrack/nftables cleanup.
    /// Immediately fences an in-use pooled slot (L2 link `DOWN` + `conntrack`
    /// flush, with zero `mbx_fw_host` table mutation for pooled `netns` slots)
    /// and marks it so cooldown teardown brings the link back `UP` before recycling.
    ///
    /// # Errors
    ///
    /// Returns an error if fencing the underlying TAP/veth fails.
    pub fn fence_slot(&self, attachment: &TapAttachment, sandbox_dir: &Path) -> Result<(), String> {
        let ebpf_fenced = attachment
            .host_veth
            .as_deref()
            .is_some_and(|veth| self.inner.ebpf.try_fence_interface(veth));
        if ebpf_fenced {
            if sandbox_dir.exists() {
                let _ = fs::write(
                    sandbox_dir.join(EGRESS_FENCED_MARKER_FILENAME),
                    format!("iface={} state=ebpf_fenced\n", attachment.host_iface_name()),
                );
            }
        } else {
            fence_tap_network(&self.inner.config, attachment, sandbox_dir)?;
        }
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = guard.in_use.get_mut(&attachment.slot) {
            slot.security.mark_fenced(attachment.netns_name.is_some());
        }
        guard.stats.egress_fences = guard.stats.egress_fences.saturating_add(1);
        Ok(())
    }

    /// Re-enables a previously fenced in-use pooled slot on live same-node `resume`.
    ///
    /// # Errors
    ///
    /// Returns an error if restoring the policy firewall or bringing the interface up fails.
    pub fn unfence_slot(
        &self,
        attachment: &TapAttachment,
        policy: &NetworkPolicy,
        sandbox_dir: &Path,
    ) -> Result<(), String> {
        let ebpf_unfenced = attachment
            .host_veth
            .as_deref()
            .is_some_and(|veth| self.inner.ebpf.try_unfence_interface(veth));
        if ebpf_unfenced {
            let _ = fs::remove_file(sandbox_dir.join(EGRESS_FENCED_MARKER_FILENAME));
        } else {
            unfence_tap_network(&self.inner.config, attachment, policy, sandbox_dir)?;
        }
        let custom = !is_default_pool_policy(policy);
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = guard.in_use.get_mut(&attachment.slot) {
            slot.security.mark_unfenced(custom);
        }
        Ok(())
    }

    pub fn release(&self, attachment: &TapAttachment, sandbox_dir: &Path) {
        let _ = fs::remove_file(sandbox_dir.join(TAP_METADATA_FILENAME));
        let _ = fs::remove_file(sandbox_dir.join(NFTABLES_RULESET_FILENAME));
        let _ = fs::remove_file(sandbox_dir.join(EGRESS_FENCED_MARKER_FILENAME));
        if let Some(host_veth) = attachment.host_veth.as_deref() {
            let _ = self.inner.ebpf.try_reset_interface_fail_closed(host_veth);
        }

        let mut slot = {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.in_use.remove(&attachment.slot).unwrap_or(PooledSlot {
                attachment: attachment.clone(),
                // Unknown origin (e.g. reattached slot): conservatively reset firewall & link state.
                security: mabox_core::fsm::node::TapSlotSecurityPhase::unknown_origin_release(),
            })
        };
        slot.security.release_for_sanitize();
        let ready_at =
            Instant::now() + Duration::from_millis(self.inner.config.pool.return_delay_ms);
        let mut guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .teardown_queue
            .push_back(TeardownJob { slot, ready_at });
        self.inner.teardown_cv.notify_one();
    }

    /// Explicitly stops background pool threads and cleans up all idle pooled slots.
    pub fn shutdown(&self) {
        shutdown_pool_inner(&self.inner, &self.shutdown_guard.workers);
    }
}

fn ensure_host_table_once(inner: &TapSlotPoolInner) -> Result<(), String> {
    {
        let guard = inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.host_table_initialized {
            return Ok(());
        }
    }
    let _init_guard = inner
        .host_table_init_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    {
        let guard = inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.host_table_initialized {
            return Ok(());
        }
    }
    if inner.config.backend == TapBackendKind::LinuxSystem && inner.config.pool.use_netns {
        let base_ruleset = render_host_nft_base_table(&inner.config)?;
        apply_linux_nft_stdin(&base_ruleset, None)?;
    }
    let mut guard = inner
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.host_table_initialized = true;
    Ok(())
}

fn allocate_and_create_slot(inner: &TapSlotPoolInner) -> Result<PooledSlot, String> {
    ensure_host_table_once(inner)?;
    let mut attachment = {
        let mut guard = inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.allocator.allocate_pooled(&inner.config)?
    };
    if inner.config.backend == TapBackendKind::LinuxSystem {
        let upstream_mtu = detect_linux_upstream_mtu(inner.config.upstream_interface.as_deref());
        attachment.mtu = clamp_mtu_to_upstream(attachment.mtu, upstream_mtu);
        if let Err(err) = create_pooled_slot_kernel(&attachment, &inner.config) {
            destroy_pooled_slot_kernel(&attachment);
            let mut guard = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.allocator.release(attachment.slot);
            return Err(err);
        }
    }
    if let Some(host_veth) = attachment.host_veth.as_deref() {
        let _ = inner.ebpf.ensure_interface_attached(host_veth);
    }
    let mut guard = inner
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.stats.total_created = guard.stats.total_created.saturating_add(1);
    Ok(PooledSlot {
        attachment,
        security: mabox_core::fsm::node::TapSlotSecurityPhase::CleanReady,
    })
}

fn insert_cooling_slot_sorted(
    cooling_slots: &mut VecDeque<(Instant, PooledSlot)>,
    ready_at: Instant,
    slot: PooledSlot,
) {
    let pos = cooling_slots
        .iter()
        .rposition(|(ts, _)| *ts <= ready_at)
        .map_or(0, |idx| idx + 1);
    cooling_slots.insert(pos, (ready_at, slot));
}

/// Moves matured cooled-down slots into `reused_slots` on the `acquire()` hot
/// path up to `reused_cap`, leaving any excess slots in `cooling_slots` for the
/// background teardown workers to destroy asynchronously.
fn harvest_ready_for_acquire_locked(guard: &mut PoolState, reused_cap: usize, now: Instant) {
    while guard.reused_slots.len() < reused_cap {
        let Some((ready_at, _)) = guard.cooling_slots.front() else {
            break;
        };
        if *ready_at > now || guard.shutdown {
            break;
        }
        if let Some((_, mut slot)) = guard.cooling_slots.pop_front()
            && slot.security.finish_sanitize(true, true)
        {
            guard.reused_slots.push_back(slot);
            guard.stats.total_recycled = guard.stats.total_recycled.saturating_add(1);
        }
    }
}

/// Drains all matured cooled-down slots (`ready_at <= now`, or all slots on
/// shutdown) into `reused_slots` up to `reused_cap` and returns any overflow
/// slots to be destroyed outside `inner.state`.
fn harvest_cooled_slots_locked(
    guard: &mut PoolState,
    reused_cap: usize,
    now: Instant,
) -> (usize, Vec<PooledSlot>) {
    let mut recycled = 0usize;
    let mut overflow = Vec::new();
    while let Some((ready_at, _)) = guard.cooling_slots.front() {
        if !guard.shutdown && *ready_at > now {
            break;
        }
        if let Some((_, mut slot)) = guard.cooling_slots.pop_front() {
            let can_recycle = !guard.shutdown && guard.reused_slots.len() < reused_cap;
            if slot.security.finish_sanitize(true, can_recycle) {
                guard.reused_slots.push_back(slot);
                guard.stats.total_recycled = guard.stats.total_recycled.saturating_add(1);
                recycled = recycled.saturating_add(1);
            } else {
                overflow.push(slot);
            }
        }
    }
    (recycled, overflow)
}

fn destroy_slots_outside_lock(inner: &TapSlotPoolInner, slots: Vec<PooledSlot>) {
    if slots.is_empty() {
        return;
    }
    for slot in &slots {
        if let Some(host_veth) = slot.attachment.host_veth.as_deref() {
            inner.ebpf.detach_interface(host_veth);
        }
        if inner.config.backend == TapBackendKind::LinuxSystem {
            destroy_pooled_slot_kernel(&slot.attachment);
        }
    }
    let mut guard = inner
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for slot in slots {
        guard.allocator.release(slot.attachment.slot);
        guard.stats.total_destroyed = guard.stats.total_destroyed.saturating_add(1);
    }
    inner.ready_cv.notify_all();
}

struct RefillInflightGuard<'a> {
    inner: &'a TapSlotPoolInner,
    armed: bool,
}

impl<'a> RefillInflightGuard<'a> {
    fn new(inner: &'a TapSlotPoolInner) -> Self {
        Self { inner, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RefillInflightGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.refill_inflight = guard.refill_inflight.saturating_sub(1);
            self.inner.refill_cv.notify_all();
            self.inner.ready_cv.notify_all();
        }
    }
}

fn refill_worker_loop(inner: &TapSlotPoolInner) {
    let target = inner.config.pool.new_slots_target;
    let mut consecutive_errors: u32 = 0;
    loop {
        {
            let mut guard = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !guard.shutdown
                && guard.new_slots.len().saturating_add(guard.refill_inflight) >= target
            {
                guard = inner
                    .refill_cv
                    .wait(guard)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            if guard.shutdown {
                break;
            }
            guard.refill_inflight = guard.refill_inflight.saturating_add(1);
        }

        let mut inflight_guard = RefillInflightGuard::new(inner);
        if let Ok(slot) = allocate_and_create_slot(inner) {
            consecutive_errors = 0;
            let mut guard = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.refill_inflight = guard.refill_inflight.saturating_sub(1);
            inflight_guard.disarm();
            if guard.shutdown {
                drop(guard);
                if let Some(host_veth) = slot.attachment.host_veth.as_deref() {
                    inner.ebpf.detach_interface(host_veth);
                }
                if inner.config.backend == TapBackendKind::LinuxSystem {
                    destroy_pooled_slot_kernel(&slot.attachment);
                }
                let mut g2 = inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                g2.allocator.release(slot.attachment.slot);
                g2.stats.total_destroyed = g2.stats.total_destroyed.saturating_add(1);
                inner.ready_cv.notify_all();
                break;
            }
            guard.new_slots.push_back(slot);
            inner.ready_cv.notify_all();
        } else {
            // Release our in-flight reservation before jittered exponential backoff on error.
            drop(inflight_guard);
            let backoff_ms = mabox_core::fsm::node::compute_jittered_backoff_ms(
                consecutive_errors,
                100,
                5_000,
                u64::from(consecutive_errors).wrapping_add(17),
            );
            consecutive_errors = consecutive_errors.saturating_add(1);
            let guard = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.shutdown {
                break;
            }
            let _ = inner
                .refill_cv
                .wait_timeout(guard, Duration::from_millis(backoff_ms));
        }
    }
}

#[allow(clippy::too_many_lines)]
fn teardown_worker_loop(inner: &TapSlotPoolInner) {
    let default_policy = NetworkPolicy::default();
    let reused_cap = inner.config.pool.reused_slots_capacity;
    loop {
        let (job_opt, overflow_to_destroy) = {
            let mut guard = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            loop {
                let (recycled, overflow) =
                    harvest_cooled_slots_locked(&mut guard, reused_cap, Instant::now());
                if recycled > 0 {
                    inner.ready_cv.notify_all();
                }
                if !overflow.is_empty() {
                    inner.ready_cv.notify_all();
                    break (None, overflow);
                }
                if let Some(job) = guard.teardown_queue.pop_front() {
                    guard.cooling_inflight = guard.cooling_inflight.saturating_add(1);
                    break (Some(job), Vec::new());
                }
                if guard.shutdown {
                    break (None, Vec::new());
                }
                if let Some((next_ready, _)) = guard.cooling_slots.front() {
                    let now = Instant::now();
                    if *next_ready <= now {
                        continue;
                    }
                    let wait_dur = next_ready.saturating_duration_since(now);
                    let (next, _) = inner
                        .teardown_cv
                        .wait_timeout(guard, wait_dur)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard = next;
                } else {
                    guard = inner
                        .teardown_cv
                        .wait(guard)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            }
        };
        if !overflow_to_destroy.is_empty() {
            destroy_slots_outside_lock(inner, overflow_to_destroy);
            continue;
        }
        let Some(mut job) = job_opt else {
            break;
        };

        // 1) Immediately flush conntrack state and reset any custom firewall rules
        //    so no tenant connection state or custom CIDR rules ever survive reuse.
        if inner.config.backend == TapBackendKind::LinuxSystem {
            flush_linux_slot_conntrack(&job.slot.attachment);
        }
        {
            let mut guard = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.stats.conntrack_flushes = guard.stats.conntrack_flushes.saturating_add(1);
        }

        if job.slot.security.needs_firewall_reset() {
            let mut fw_reset_ok = true;
            if inner.config.backend == TapBackendKind::LinuxSystem {
                let reset_ruleset = if job.slot.attachment.netns_name.is_some() {
                    render_host_table_slot_ruleset(
                        &job.slot.attachment,
                        &default_policy,
                        &inner.config,
                        false,
                    )
                } else {
                    render_nftables_ruleset(&job.slot.attachment, &default_policy, &inner.config)
                };
                if let Ok(ruleset) = reset_ruleset {
                    if update_linux_pooled_slot_firewall(&job.slot.attachment, &ruleset).is_err() {
                        fw_reset_ok = false;
                    }
                } else {
                    fw_reset_ok = false;
                }
            }
            job.slot.security.complete_firewall_reset(fw_reset_ok);
            let mut guard = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.stats.firewall_mutations = guard.stats.firewall_mutations.saturating_add(1);
        }
        if job.slot.security.needs_unfence() {
            let unfence_ok = inner.config.backend != TapBackendKind::LinuxSystem
                || set_linux_host_iface_state(&job.slot.attachment, true).is_ok();
            job.slot.security.complete_unfence(unfence_ok);
        }
        let kernel_healthy = inner.config.backend != TapBackendKind::LinuxSystem
            || slot_kernel_healthy(&job.slot.attachment);

        // 2) Enqueue sanitized slot into non-blocking `cooling_slots` (or recycle
        //    immediately if `ready_at` already passed) without sleeping inside the
        //    worker loop, so all burst destroys are sanitized back-to-back.
        let should_recycle = !job.slot.security.needs_firewall_reset()
            && !job.slot.security.needs_unfence()
            && kernel_healthy
            && reused_cap > 0;
        let to_destroy = {
            let now = Instant::now();
            let mut guard = inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (recycled, mut overflow) = harvest_cooled_slots_locked(&mut guard, reused_cap, now);
            let mut notify_ready = recycled > 0;
            if should_recycle && !guard.shutdown {
                if now >= job.ready_at {
                    let can_recycle_now = guard.reused_slots.len() < reused_cap;
                    if job
                        .slot
                        .security
                        .finish_sanitize(kernel_healthy, can_recycle_now)
                    {
                        guard.reused_slots.push_back(job.slot);
                        guard.stats.total_recycled = guard.stats.total_recycled.saturating_add(1);
                        notify_ready = true;
                    } else {
                        overflow.push(job.slot);
                    }
                } else if guard.cooling_slots.len() < reused_cap {
                    let prev_front = guard.cooling_slots.front().map(|(ts, _)| *ts);
                    insert_cooling_slot_sorted(&mut guard.cooling_slots, job.ready_at, job.slot);
                    // Wake sleeping teardown workers if this slot becomes the earliest deadline.
                    if prev_front.is_none_or(|front| job.ready_at < front) {
                        inner.teardown_cv.notify_all();
                    }
                } else {
                    let _ = job.slot.security.finish_sanitize(kernel_healthy, false);
                    overflow.push(job.slot);
                }
            } else {
                let _ = job.slot.security.finish_sanitize(kernel_healthy, false);
                overflow.push(job.slot);
            }
            guard.cooling_inflight = guard.cooling_inflight.saturating_sub(1);
            if notify_ready
                || (guard.teardown_queue.is_empty()
                    && guard.cooling_inflight == 0
                    && guard.cooling_slots.is_empty())
            {
                inner.ready_cv.notify_all();
            }
            overflow
        };

        // 3) Permanently destroy any excess, unhealthy, or shutdown slots outside `inner.state`.
        destroy_slots_outside_lock(inner, to_destroy);
    }
}

/// Extracts orphaned Mabox slot IDs from observed `/var/run/netns` and
/// `/sys/class/net` entry names, excluding any live slot IDs in `preserve_slots`.
#[must_use]
pub fn parse_orphan_slot_ids(
    netns_names: &[String],
    netdev_names: &[String],
    preserve_slots: &BTreeSet<u32>,
) -> Vec<u32> {
    let mut found = BTreeSet::new();
    for name in netns_names {
        if let Some(rest) = name.strip_prefix("mbx_ns_")
            && let Ok(slot) = rest.parse::<u32>()
            && slot > 0
            && !preserve_slots.contains(&slot)
        {
            found.insert(slot);
        }
    }
    for name in netdev_names {
        let rest = name
            .strip_prefix("mbxveth")
            .or_else(|| name.strip_prefix("mbxtap"));
        if let Some(rest) = rest
            && let Ok(slot) = rest.parse::<u32>()
            && slot > 0
            && !preserve_slots.contains(&slot)
        {
            found.insert(slot);
        }
    }
    found.into_iter().collect()
}

fn slot_kernel_healthy(attachment: &TapAttachment) -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Some(ns) = &attachment.netns_name {
            let ns_ok = Path::new(&format!("/var/run/netns/{ns}")).exists()
                || Path::new(&format!("/run/netns/{ns}")).exists();
            let veth_ok = attachment
                .host_veth
                .as_deref()
                .is_none_or(|veth| Path::new(&format!("/sys/class/net/{veth}")).exists());
            ns_ok && veth_ok
        } else {
            Path::new(&format!("/sys/class/net/{}", attachment.tap_name)).exists()
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = attachment;
        true
    }
}

/// Startup orphan reclaim: scans host Linux network namespaces (`mbx_ns_*`) and
/// host network interfaces (`mbxveth*`, `mbxtap*`) and tears down any orphaned
/// slots left behind by an unclean process crash, skipping `preserve_slots` and
/// every slot actively claimed by live allocators/pools in this process.
#[must_use]
pub fn reclaim_orphaned_host_network_slots(
    backend: TapBackendKind,
    preserve_slots: &BTreeSet<u32>,
) -> usize {
    if backend != TapBackendKind::LinuxSystem {
        return 0;
    }
    #[cfg(target_os = "linux")]
    {
        let mut netns_names = Vec::new();
        for dir in ["/var/run/netns", "/run/netns"] {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        netns_names.push(name.to_owned());
                    }
                }
            }
        }
        let mut netdev_names = Vec::new();
        if let Ok(entries) = fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    netdev_names.push(name.to_owned());
                }
            }
        }
        let mut effective_preserve = preserve_slots.clone();
        if let Ok(claimed) = global_linux_tap_slots().lock() {
            effective_preserve.extend(claimed.iter().copied());
        }
        let orphans = parse_orphan_slot_ids(&netns_names, &netdev_names, &effective_preserve);
        for slot in &orphans {
            let synthetic = TapAttachment {
                slot: *slot,
                tap_name: NETNS_TAP_NAME.to_owned(),
                nft_table: HOST_NFT_TABLE.to_owned(),
                host_ip: Ipv4Addr::UNSPECIFIED,
                guest_ip: Ipv4Addr::UNSPECIFIED,
                prefix_len: 30,
                guest_mac: NETNS_GUEST_MAC.to_owned(),
                mtu: DEFAULT_TAP_MTU,
                dns_servers: Vec::new(),
                netns_name: Some(format!("mbx_ns_{slot}")),
                host_veth: Some(format!("mbxveth{slot}")),
                in_guest_ip: Some(NETNS_GUEST_IP),
                in_guest_gateway: Some(NETNS_TAP_GATEWAY_IP),
            };
            destroy_linux_pooled_slot(&synthetic);
            teardown_linux_tap_and_nftables(&format!("mbxtap{slot}"), &format!("mbx_fw_{slot}"));
        }
        orphans.len()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = preserve_slots;
        0
    }
}

#[cfg(target_os = "linux")]
fn apply_linux_nft_stdin(ruleset: &str, netns: Option<&str>) -> Result<(), String> {
    let mut cmd = if let Some(ns) = netns {
        let mut c = Command::new("ip");
        c.args(["netns", "exec", ns, "nft", "-f", "-"]);
        c
    } else {
        let mut c = Command::new("nft");
        c.args(["-f", "-"]);
        c
    };
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to spawn `nft -f -` (netns={netns:?}): {err}"))?;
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
            "`nft -f -` (netns={netns:?}) failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn apply_linux_nft_stdin(ruleset: &str, netns: Option<&str>) -> Result<(), String> {
    let _ = (ruleset, netns);
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "built-in Linux TAP/nftables networking requires Linux with CAP_NET_ADMIN (or MABOX_TAP_DRY_RUN=true for dry-run)",
    )
    .to_string())
}

#[cfg(target_os = "linux")]
static HOST_IP_FORWARD_ENABLED: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "linux")]
fn ensure_host_ip_forward() -> Result<(), String> {
    if HOST_IP_FORWARD_ENABLED.load(Ordering::Acquire) {
        return Ok(());
    }
    if let Err(err) = fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n") {
        // Non-fatal if already enabled on read-only /proc/sys mount in container.
        let current = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap_or_default();
        if current.trim() != "1" {
            return Err(format!(
                "failed to enable /proc/sys/net/ipv4/ip_forward: {err}"
            ));
        }
    }
    HOST_IP_FORWARD_ENABLED.store(true, Ordering::Release);
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn render_pooled_slot_host_ip_batch(
    ns: &str,
    host_veth: &str,
    host_cidr: &str,
    mtu: u16,
) -> String {
    format!(
        "netns add {ns}\n\
link add {host_veth} type veth peer name {NETNS_VETH_PEER_NAME} netns {ns}\n\
addr add {host_cidr} dev {host_veth}\n\
link set dev {host_veth} mtu {mtu} up\n"
    )
}

#[cfg(any(target_os = "linux", test))]
fn render_pooled_slot_netns_ip_batch(
    peer_cidr: &str,
    host_gw: &str,
    tap_gw_cidr: &str,
    mtu: u16,
) -> String {
    format!(
        "link set lo up\n\
addr add {peer_cidr} dev {NETNS_VETH_PEER_NAME}\n\
link set dev {NETNS_VETH_PEER_NAME} mtu {mtu} up\n\
route add default via {host_gw} dev {NETNS_VETH_PEER_NAME}\n\
tuntap add dev {NETNS_TAP_NAME} mode tap\n\
addr add {tap_gw_cidr} dev {NETNS_TAP_NAME}\n\
link set dev {NETNS_TAP_NAME} mtu {mtu} up\n"
    )
}

#[cfg(any(target_os = "linux", test))]
fn render_legacy_tap_ip_batch(tap: &str, host_cidr: &str, mtu: u16) -> String {
    format!(
        "tuntap add dev {tap} mode tap\n\
addr add {host_cidr} dev {tap}\n\
link set dev {tap} mtu {mtu} up\n"
    )
}

#[cfg(target_os = "linux")]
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
        .map_err(|err| format!("failed to spawn `ip -batch -` (netns={netns:?}): {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|err| format!("failed to write `ip -batch -` script: {err}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed waiting for `ip -batch -`: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "`ip -batch -` (netns={netns:?}) failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_lines)]
fn create_pooled_slot_kernel(
    attachment: &TapAttachment,
    config: &TapNetworkConfig,
) -> Result<(), String> {
    let default_policy = NetworkPolicy::default();
    if let (Some(ns), Some(host_veth)) = (&attachment.netns_name, &attachment.host_veth) {
        let host_cidr = format!("{}/{}", attachment.host_ip, attachment.prefix_len);
        let peer_cidr = format!("{}/{}", attachment.guest_ip, attachment.prefix_len);
        let host_gw = attachment.host_ip.to_string();
        let tap_gw_cidr = format!(
            "{}/{}",
            attachment.effective_guest_gateway(),
            attachment.prefix_len
        );

        ensure_host_ip_forward()?;

        // 1) Dedicated per-slot Linux netns + host/ns veth pair in 1 `ip -batch -` call.
        let host_batch =
            render_pooled_slot_host_ip_batch(ns, host_veth, &host_cidr, attachment.mtu);
        run_ip_batch(None, false, &host_batch)?;
        let _ = fs::write(
            format!("/proc/sys/net/ipv6/conf/{host_veth}/disable_ipv6"),
            b"1\n",
        );

        // 2) Inside netns: bring up loopback, veth_ns, default route, and tap0
        //    in 1 `ip -n <ns> -batch -` call (replacing 7 sequential `ip netns exec` forks).
        let netns_batch =
            render_pooled_slot_netns_ip_batch(&peer_cidr, &host_gw, &tap_gw_cidr, attachment.mtu);
        run_ip_batch(Some(ns), false, &netns_batch)?;
        let _ = run_cmd(
            "ip",
            &[
                "netns",
                "exec",
                ns,
                "sysctl",
                "-q",
                "-w",
                "net.ipv4.ip_forward=1",
                "net.ipv6.conf.all.disable_ipv6=1",
            ],
        );

        let ns_nat = render_netns_nat_ruleset(attachment);
        apply_linux_nft_stdin(&ns_nat, Some(ns))?;

        // 3) Register slot chains + vmap entries in the single host table `mbx_fw_host`.
        let host_slot_rules =
            render_host_table_slot_ruleset(attachment, &default_policy, config, true)?;
        apply_linux_nft_stdin(&host_slot_rules, None)?;
        Ok(())
    } else {
        let ruleset = render_nftables_ruleset(attachment, &default_policy, config)?;
        apply_linux_tap_and_nftables(attachment, &ruleset)
    }
}

#[cfg(not(target_os = "linux"))]
fn create_pooled_slot_kernel(
    attachment: &TapAttachment,
    config: &TapNetworkConfig,
) -> Result<(), String> {
    let _ = (attachment, config);
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "built-in Linux TAP/netns slot pool requires Linux with CAP_NET_ADMIN (or MABOX_TAP_DRY_RUN=true)",
    )
    .to_string())
}

#[cfg(target_os = "linux")]
fn update_linux_pooled_slot_firewall(
    attachment: &TapAttachment,
    ruleset: &str,
) -> Result<(), String> {
    let _ = attachment;
    apply_linux_nft_stdin(ruleset, None)
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
fn update_linux_pooled_slot_firewall(
    attachment: &TapAttachment,
    ruleset: &str,
) -> Result<(), String> {
    let _ = (attachment, ruleset);
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_linux_host_iface_state(attachment: &TapAttachment, up: bool) -> Result<(), String> {
    let iface = attachment.host_iface_name();
    validate_linux_iface_name(iface)?;
    let state = if up { "up" } else { "down" };
    run_cmd("ip", &["link", "set", "dev", iface, state])
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
fn set_linux_host_iface_state(attachment: &TapAttachment, up: bool) -> Result<(), String> {
    let _ = (attachment, up);
    Ok(())
}

#[cfg(target_os = "linux")]
fn flush_linux_slot_conntrack(attachment: &TapAttachment) {
    if let Some(ns) = &attachment.netns_name {
        let _ = Command::new("ip")
            .args(["netns", "exec", ns, "conntrack", "-F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let ip_str = attachment.guest_ip.to_string();
    let _ = Command::new("conntrack")
        .args(["-D", "-s", &ip_str])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("conntrack")
        .args(["-D", "-d", &ip_str])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(target_os = "linux"))]
fn flush_linux_slot_conntrack(attachment: &TapAttachment) {
    let _ = attachment;
}

#[cfg(target_os = "linux")]
fn destroy_linux_pooled_slot(attachment: &TapAttachment) {
    let remove_rules = render_host_table_slot_remove(attachment);
    let _ = apply_linux_nft_stdin(&remove_rules, None);
    let mut batch = String::new();
    if let Some(host_veth) = &attachment.host_veth {
        let _ = writeln!(batch, "link del dev {host_veth}");
    }
    if let Some(ns) = &attachment.netns_name {
        let _ = writeln!(batch, "netns delete {ns}");
    }
    if !batch.is_empty() {
        let _ = run_ip_batch(None, true, &batch);
    }
}

#[cfg(not(target_os = "linux"))]
fn destroy_linux_pooled_slot(attachment: &TapAttachment) {
    let _ = attachment;
}

fn destroy_pooled_slot_kernel(attachment: &TapAttachment) {
    if attachment.netns_name.is_some() {
        destroy_linux_pooled_slot(attachment);
    } else {
        teardown_linux_tap_and_nftables(&attachment.tap_name, &attachment.nft_table);
    }
}

#[cfg(target_os = "linux")]
fn apply_linux_tap_and_nftables(attachment: &TapAttachment, ruleset: &str) -> Result<(), String> {
    let tap = &attachment.tap_name;
    let host_cidr = format!("{}/{}", attachment.host_ip, attachment.prefix_len);

    let tap_batch = render_legacy_tap_ip_batch(tap, &host_cidr, attachment.mtu);
    run_ip_batch(None, false, &tap_batch)?;
    // Best-effort: prevent host kernel from assigning a link-local fe80:: IPv6 address to TAP.
    let _ = fs::write(
        format!("/proc/sys/net/ipv6/conf/{tap}/disable_ipv6"),
        b"1\n",
    );
    ensure_host_ip_forward()?;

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

fn env_opt_u64(name: &str) -> Result<Option<u64>, String> {
    match env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|err| format!("invalid {name}={raw:?}: {err}")),
        _ => Ok(None),
    }
}

fn env_opt_usize(name: &str) -> Result<Option<usize>, String> {
    match env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<usize>()
            .map(Some)
            .map_err(|err| format!("invalid {name}={raw:?}: {err}")),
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

    #[test]
    fn single_table_host_nftables_and_netns_nat_rulesets_are_valid_and_constant_guest_ip() {
        let cfg = TapNetworkConfig {
            enabled: true,
            subnet_cidr: "172.16.0.0/16".to_owned(),
            upstream_interface: Some("ens5".to_owned()),
            backend: TapBackendKind::DryRun,
            ..TapNetworkConfig::default()
        };
        let mut alloc = TapSlotAllocator::new(&cfg.subnet_cidr).expect("alloc");
        let s1 = alloc.allocate_pooled(&cfg).expect("slot 1");
        let s2 = alloc.allocate_pooled(&cfg).expect("slot 2");

        // Every netns slot shares constant in-guest IP/gateway/MAC/tap0 -> zero guest eth0 rebind!
        assert_eq!(s1.netns_name.as_deref(), Some("mbx_ns_1"));
        assert_eq!(s2.netns_name.as_deref(), Some("mbx_ns_2"));
        assert_eq!(s1.host_veth.as_deref(), Some("mbxveth1"));
        assert_eq!(s2.host_veth.as_deref(), Some("mbxveth2"));
        assert_eq!(s1.tap_name, NETNS_TAP_NAME);
        assert_eq!(s2.tap_name, NETNS_TAP_NAME);
        assert_eq!(s1.guest_mac, NETNS_GUEST_MAC);
        assert_eq!(s2.guest_mac, NETNS_GUEST_MAC);
        assert_eq!(s1.effective_guest_ip(), NETNS_GUEST_IP);
        assert_eq!(s2.effective_guest_ip(), NETNS_GUEST_IP);
        assert_eq!(s1.effective_guest_gateway(), NETNS_TAP_GATEWAY_IP);
        assert_eq!(s2.effective_guest_gateway(), NETNS_TAP_GATEWAY_IP);
        assert!(!s1.needs_guest_rebind());
        assert_eq!(s1.to_guest_boot_arg(), s2.to_guest_boot_arg());
        assert_eq!(
            s1.to_guest_boot_arg(),
            "mabox.net=169.254.0.21/30:169.254.0.22:1.1.1.1,8.8.8.8:1500"
        );
        // Host-routable external SNAT/DNAT IPs remain strictly disjoint per slot!
        assert_ne!(s1.guest_ip, s2.guest_ip);
        assert_eq!(s1.nft_table, HOST_NFT_TABLE);

        let base = render_host_nft_base_table(&cfg).expect("base table");
        assert!(base.contains("add table inet mbx_fw_host"));
        assert!(base.contains("map egress_dispatch"));
        assert!(base.contains("iifname vmap @egress_dispatch"));
        assert!(base.contains("oifname vmap @ingress_dispatch"));
        assert!(base.contains("ip saddr 172.16.0.0/16 oifname \"ens5\" masquerade"));

        let slot_add = render_host_table_slot_ruleset(&s1, &NetworkPolicy::default(), &cfg, true)
            .expect("slot add");
        assert!(slot_add.contains("add chain inet mbx_fw_host slot_1_egress"));
        assert!(slot_add.contains("ip saddr != 172.16.0.6 drop"));
        assert!(slot_add.contains("169.254.0.0/16"));
        assert!(slot_add.contains(
            "add element inet mbx_fw_host egress_dispatch { \"mbxveth1\" : jump slot_1_egress }"
        ));

        let slot_update =
            render_host_table_slot_ruleset(&s1, &NetworkPolicy::default(), &cfg, false)
                .expect("slot update");
        assert!(!slot_update.contains("add element"));

        let slot_rm = render_host_table_slot_remove(&s1);
        assert!(
            slot_rm.contains("delete element inet mbx_fw_host egress_dispatch { \"mbxveth1\" }")
        );
        assert!(slot_rm.contains("delete chain inet mbx_fw_host slot_1_egress"));

        let ns_nat = render_netns_nat_ruleset(&s1);
        assert!(ns_nat.contains("iifname \"veth_ns\" ip daddr 172.16.0.6 dnat to 169.254.0.21"));
        assert!(ns_nat.contains("oifname \"veth_ns\" ip saddr 169.254.0.21 snat to 172.16.0.6"));
    }

    #[test]
    fn tap_slot_pool_prewarms_reuses_after_cooldown_caps_reused_and_isolates_custom_rules() {
        let dir = env::temp_dir().join(format!(
            "mabox-tap-pool-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("mkdir");

        let mut cfg = TapNetworkConfig {
            enabled: true,
            subnet_cidr: "172.19.0.0/24".to_owned(),
            backend: TapBackendKind::DryRun,
            ..TapNetworkConfig::default()
        };
        cfg.pool = TapPoolConfig {
            enabled: true,
            use_netns: true,
            new_slots_target: 4,
            reused_slots_capacity: 2,
            return_delay_ms: 80,
            teardown_workers: 2,
        };

        let pool = TapSlotPool::new(cfg).expect("create pool");
        assert!(
            pool.wait_until_new_pool_ready(4, Duration::from_secs(3)),
            "background refiller must pre-warm new_slots_pool"
        );

        let default_policy = NetworkPolicy {
            mode: NetworkMode::Tap,
            ..NetworkPolicy::default()
        };
        assert!(is_default_pool_policy(&default_policy));

        // 1) Acquire 3 slots with default policy: O(1) pop from new_slots_pool, 0 firewall mutations!
        let sb1 = dir.join("sb1");
        let sb2 = dir.join("sb2");
        let sb3 = dir.join("sb3");
        for d in [&sb1, &sb2, &sb3] {
            fs::create_dir_all(d).expect("mkdir sb");
        }
        let a1 = pool.acquire(&default_policy, &sb1).expect("a1");
        let a2 = pool.acquire(&default_policy, &sb2).expect("a2");
        let a3 = pool.acquire(&default_policy, &sb3).expect("a3");
        assert_eq!(pool.stats().total_acquired_from_new, 3);
        assert_eq!(pool.stats().firewall_mutations, 0);
        assert!(!a1.needs_guest_rebind());

        // 2) Acquire 1 slot with custom CIDR rule -> mutates firewall once.
        let custom_dir = dir.join("sb-custom");
        fs::create_dir_all(&custom_dir).expect("mkdir custom");
        let mut custom_policy = default_policy.clone();
        custom_policy.default_egress = NetworkAction::Deny;
        custom_policy.rules.push(NetworkRule {
            direction: NetworkDirection::Egress,
            action: NetworkAction::Allow,
            cidr: "1.1.1.1/32".to_owned(),
            port_start: 443,
            port_end: 443,
            protocol: "tcp".to_owned(),
        });
        let a_custom = pool.acquire(&custom_policy, &custom_dir).expect("a_custom");
        assert_eq!(pool.stats().firewall_mutations, 1);

        // 3) Release `a_custom` -> immediately enters cooldown (NOT reusable yet!),
        //    flushes conntrack, resets custom firewall (+1 mutation -> 2), and becomes
        //    reusable only AFTER `return_delay_ms`.
        pool.release(&a_custom, &custom_dir);
        let immediate = pool.acquire(&default_policy, &sb1).expect("immediate");
        assert_ne!(
            immediate.slot, a_custom.slot,
            "cooling-down slot must NEVER be re-issued before return_delay expires"
        );
        assert!(
            pool.wait_until_cooling_drained(Duration::from_secs(3)),
            "cooldown must complete"
        );
        let stats_after_recycle = pool.stats();
        assert_eq!(stats_after_recycle.reused_ready, 1);
        assert_eq!(stats_after_recycle.conntrack_flushes, 1);
        assert_eq!(
            stats_after_recycle.firewall_mutations, 2,
            "custom firewall must be reset back to default anti-SSRF on recycle"
        );

        // 4) Next acquire prefers the cooled-down `reused_slots_pool`!
        let reused = pool.acquire(&default_policy, &custom_dir).expect("reused");
        assert_eq!(reused.slot, a_custom.slot);
        assert_eq!(pool.stats().total_acquired_from_reused, 1);

        // 5) Release 4 active slots when `reused_slots_capacity == 2`: 2 recycle, 2 destroy!
        pool.release(&a1, &sb1);
        pool.release(&a2, &sb2);
        pool.release(&a3, &sb3);
        pool.release(&immediate, &sb1);
        pool.release(&reused, &custom_dir);
        assert!(
            pool.wait_until_cooling_drained(Duration::from_secs(5)),
            "all teardown workers must drain"
        );
        let final_stats = pool.stats();
        assert_eq!(final_stats.reused_ready, 2);
        assert!(
            final_stats.total_destroyed >= 3,
            "excess released slots beyond reused_slots_capacity must be permanently destroyed"
        );
        assert_eq!(final_stats.conntrack_flushes, 6);

        pool.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_orphan_slot_reclaim_parses_netns_veth_tap_and_spares_preserved_slots() {
        let netns = vec![
            "mbx_ns_1".to_owned(),
            "mbx_ns_4".to_owned(),
            "other_ns".to_owned(),
            "mbx_ns_bad".to_owned(),
        ];
        let netdevs = vec![
            "eth0".to_owned(),
            "mbxveth4".to_owned(),
            "mbxveth9".to_owned(),
            "mbxtap12".to_owned(),
            "mbxtap0".to_owned(),
        ];
        let mut preserve = BTreeSet::new();
        preserve.insert(4);
        let orphans = parse_orphan_slot_ids(&netns, &netdevs, &preserve);
        assert_eq!(orphans, vec![1, 9, 12]);
        assert_eq!(auto_new_slots_pool_size(8), 32);
        assert_eq!(auto_new_slots_pool_size(64), 64);
        assert_eq!(auto_new_slots_pool_size(96), 96);
        assert_eq!(auto_new_slots_pool_size(192), 128);
    }

    #[test]
    fn tap_egress_fencing_renders_pure_drop_rules_and_pool_recycles_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-tap-fence-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let sb_dir = dir.join("sb-fenced");
        fs::create_dir_all(&sb_dir).expect("mkdir");

        // 1) Legacy per-sandbox fenced ruleset must drop ALL egress & ingress with NO established bypass.
        let mut alloc = TapSlotAllocator::new("10.201.0.0/16").expect("alloc");
        let legacy_cfg = TapNetworkConfig {
            enabled: true,
            backend: TapBackendKind::DryRun,
            ..TapNetworkConfig::default()
        };
        let legacy_att = alloc.allocate(&legacy_cfg).expect("allocate legacy");
        let legacy_fenced = render_fenced_nftables_ruleset(&legacy_att).expect("legacy fenced");
        assert!(legacy_fenced.contains(&format!("iifname \"{}\" drop", legacy_att.tap_name)));
        assert!(legacy_fenced.contains(&format!("oifname \"{}\" drop", legacy_att.tap_name)));
        assert!(
            !legacy_fenced.contains("established"),
            "fenced TAP ruleset must NOT allow ct state established,related flows"
        );

        // 2) Pooled netns slot: fence -> pure drop in nftables.conf, unfence -> restores policy,
        //    re-fence + release -> cooldown resets firewall & recycles slot cleanly.
        let mut pool_cfg = TapNetworkConfig {
            enabled: true,
            backend: TapBackendKind::DryRun,
            ..TapNetworkConfig::default()
        };
        pool_cfg.pool.use_netns = true;
        pool_cfg.pool.new_slots_target = 1;
        pool_cfg.pool.reused_slots_capacity = 2;
        pool_cfg.pool.return_delay_ms = 20;
        let pool = TapSlotPool::new(pool_cfg).expect("pool");
        assert!(pool.wait_until_new_pool_ready(1, Duration::from_secs(2)));

        let policy = NetworkPolicy {
            mode: mabox_control::NetworkMode::Tap,
            default_egress: NetworkAction::Allow,
            default_ingress: NetworkAction::Deny,
            ..NetworkPolicy::default()
        };
        let att = pool.acquire(&policy, &sb_dir).expect("acquire");
        let marker = sb_dir.join(EGRESS_FENCED_MARKER_FILENAME);
        assert!(!marker.exists());

        // Verify pooled pure-drop ruleset renderer too.
        let pooled_drop = render_host_table_slot_fenced_ruleset(&att).expect("pooled drop");
        assert!(pooled_drop.contains(&format!(
            "add rule inet {HOST_NFT_TABLE} slot_{}_egress drop",
            att.slot
        )));
        assert!(!pooled_drop.contains("established"));

        // Pooled netns fence_slot cuts L2 link (marker + egress_fences) with ZERO mbx_fw_host mutations!
        pool.fence_slot(&att, &sb_dir).expect("fence slot");
        assert!(marker.exists());
        assert_eq!(pool.stats().egress_fences, 1);
        assert_eq!(pool.stats().firewall_mutations, 0);

        pool.unfence_slot(&att, &policy, &sb_dir)
            .expect("unfence slot");
        assert!(!marker.exists());

        pool.fence_slot(&att, &sb_dir)
            .expect("re-fence before release");
        assert_eq!(pool.stats().egress_fences, 2);
        pool.release(&att, &sb_dir);
        assert!(!marker.exists());
        assert!(pool.wait_until_cooling_drained(Duration::from_secs(2)));
        assert_eq!(pool.stats().firewall_mutations, 0);
        assert_eq!(pool.stats().reused_ready, 1);

        pool.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tap_slot_pool_requeues_slot_on_ruleset_render_error_and_reports_active_slots() {
        let dir =
            std::env::temp_dir().join(format!("mabox-tap-pool-requeue-err-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let cfg = TapNetworkConfig {
            enabled: true,
            backend: TapBackendKind::DryRun,
            pool: TapPoolConfig {
                enabled: true,
                use_netns: true,
                new_slots_target: 1,
                reused_slots_capacity: 2,
                return_delay_ms: 0,
                teardown_workers: 1,
            },
            ..TapNetworkConfig::default()
        };
        let pool = TapSlotPool::new(cfg).expect("create pool");
        assert!(pool.wait_until_new_pool_ready(1, Duration::from_secs(2)));
        let active_before = pool.active_slot_ids();
        assert!(
            !active_before.is_empty(),
            "active_slots must include pre-warmed TAP slots"
        );

        // Corrupt the popped slot's host interface name so ruleset rendering fails after pop.
        {
            let mut guard = pool.inner.state.lock().unwrap();
            let front = guard.new_slots.front_mut().expect("pre-warmed slot");
            front.attachment.host_veth = Some("bad;iface".to_owned());
        }

        let sb_dir = dir.join("sb-err");
        fs::create_dir_all(&sb_dir).expect("mkdir");
        let policy = NetworkPolicy {
            mode: mabox_control::NetworkMode::Tap,
            default_egress: NetworkAction::Allow,
            default_ingress: NetworkAction::Deny,
            ..NetworkPolicy::default()
        };
        assert!(pool.acquire(&policy, &sb_dir).is_err());
        // The popped slot must have been returned to the teardown/reused queue (not leaked!).
        assert!(pool.wait_until_cooling_drained(Duration::from_secs(2)));
        assert_eq!(pool.stats().in_use, 0);
        assert!(pool.stats().reused_ready >= 1);

        pool.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_orphan_reclaim_preserves_live_pool_prewarmed_slots() {
        let mut cfg = TapNetworkConfig {
            enabled: true,
            backend: TapBackendKind::DryRun,
            ..TapNetworkConfig::default()
        };
        cfg.pool.use_netns = true;
        cfg.pool.new_slots_target = 3;
        cfg.pool.reused_slots_capacity = 2;
        cfg.pool.return_delay_ms = 10;

        let pool = TapSlotPool::new(cfg).expect("pool");
        assert!(pool.wait_until_new_pool_ready(3, Duration::from_secs(2)));

        let active = pool.active_slot_ids();
        assert_eq!(active.len(), 3);

        // Simulate startup orphan scan observing the pool's freshly pre-warmed
        // netns slots alongside a truly orphaned crash slot (slot 99).
        let mut netns: Vec<String> = active.iter().map(|s| format!("mbx_ns_{s}")).collect();
        netns.push("mbx_ns_99".to_owned());
        let mut netdevs: Vec<String> = active.iter().map(|s| format!("mbxveth{s}")).collect();
        netdevs.push("mbxveth99".to_owned());

        let orphans = parse_orphan_slot_ids(&netns, &netdevs, &active);
        assert_eq!(
            orphans,
            vec![99],
            "only true crash orphans may be reclaimed; live pool slots must be spared"
        );

        pool.shutdown();
    }

    #[test]
    fn ip_batch_scripts_coalesce_host_netns_and_legacy_tap_commands() {
        let host = render_pooled_slot_host_ip_batch("mbx_ns_7", "mbxveth7", "172.16.0.29/30", 1500);
        assert_eq!(
            host.lines().collect::<Vec<_>>(),
            vec![
                "netns add mbx_ns_7",
                "link add mbxveth7 type veth peer name veth_ns netns mbx_ns_7",
                "addr add 172.16.0.29/30 dev mbxveth7",
                "link set dev mbxveth7 mtu 1500 up",
            ]
        );

        let ns = render_pooled_slot_netns_ip_batch(
            "172.16.0.30/30",
            "172.16.0.29",
            "169.254.0.22/30",
            1500,
        );
        assert_eq!(
            ns.lines().collect::<Vec<_>>(),
            vec![
                "link set lo up",
                "addr add 172.16.0.30/30 dev veth_ns",
                "link set dev veth_ns mtu 1500 up",
                "route add default via 172.16.0.29 dev veth_ns",
                "tuntap add dev tap0 mode tap",
                "addr add 169.254.0.22/30 dev tap0",
                "link set dev tap0 mtu 1500 up",
            ]
        );

        let legacy = render_legacy_tap_ip_batch("mbxtap7", "172.16.0.29/30", 1500);
        assert_eq!(
            legacy.lines().collect::<Vec<_>>(),
            vec![
                "tuntap add dev mbxtap7 mode tap",
                "addr add 172.16.0.29/30 dev mbxtap7",
                "link set dev mbxtap7 mtu 1500 up",
            ]
        );
    }

    #[test]
    fn tap_slot_pool_non_blocking_cooldown_avoids_head_of_line_stall() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-tap-nonblock-cooldown-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // 20 released slots with 2 teardown workers and 120ms return delay:
        // head-of-line blocking would take 20 / 2 * 120ms = 1,200ms;
        // non-blocking sanitize + shared `cooling_slots` queue drains ALL 20 in ~120ms.
        let cfg = TapNetworkConfig {
            enabled: true,
            backend: TapBackendKind::DryRun,
            pool: TapPoolConfig {
                enabled: true,
                use_netns: true,
                new_slots_target: 20,
                reused_slots_capacity: 24,
                return_delay_ms: 120,
                teardown_workers: 2,
            },
            ..TapNetworkConfig::default()
        };
        let pool = TapSlotPool::new(cfg).expect("create pool");
        assert!(pool.wait_until_new_pool_ready(20, Duration::from_secs(3)));

        let policy = NetworkPolicy {
            mode: mabox_control::NetworkMode::Tap,
            default_egress: NetworkAction::Allow,
            default_ingress: NetworkAction::Deny,
            ..NetworkPolicy::default()
        };
        let mut acquired = Vec::with_capacity(20);
        for i in 0..20 {
            let sb_dir = dir.join(format!("sb-{i}"));
            fs::create_dir_all(&sb_dir).expect("mkdir sb");
            let att = pool.acquire(&policy, &sb_dir).expect("acquire");
            acquired.push((att, sb_dir));
        }

        let release_started = Instant::now();
        for (att, sb_dir) in &acquired {
            pool.release(att, sb_dir);
        }
        // Must drain well below the 1,200ms head-of-line serialization bound.
        assert!(
            pool.wait_until_cooling_drained(Duration::from_millis(650)),
            "all 20 released slots must finish cooldown in parallel without HOL stall"
        );
        let elapsed = release_started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(100),
            "cooldown safety window must still be respected (elapsed={elapsed:?})"
        );
        let stats = pool.stats();
        assert_eq!(stats.reused_ready, 20);
        assert_eq!(stats.cooling_down, 0);
        assert_eq!(stats.conntrack_flushes, 20);
        assert_eq!(stats.total_destroyed, 0);

        pool.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tap_slot_pool_parallel_refill_never_overshoots_target() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-tap-parallel-refill-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let cfg = TapNetworkConfig {
            enabled: true,
            backend: TapBackendKind::DryRun,
            pool: TapPoolConfig {
                enabled: true,
                use_netns: true,
                new_slots_target: 16,
                reused_slots_capacity: 8,
                return_delay_ms: 10,
                teardown_workers: 2,
            },
            ..TapNetworkConfig::default()
        };
        let pool = TapSlotPool::new(cfg).expect("create pool");
        assert!(pool.wait_until_new_pool_ready(16, Duration::from_secs(3)));
        // Brief settle to ensure no extra parallel refill workers overshoot target.
        thread::sleep(Duration::from_millis(40));
        let initial = pool.stats();
        assert_eq!(initial.new_ready, 16);
        assert_eq!(initial.total_created, 16);

        let policy = NetworkPolicy {
            mode: mabox_control::NetworkMode::Tap,
            default_egress: NetworkAction::Allow,
            default_ingress: NetworkAction::Deny,
            ..NetworkPolicy::default()
        };
        for i in 0..10 {
            let sb_dir = dir.join(format!("sb-{i}"));
            fs::create_dir_all(&sb_dir).expect("mkdir sb");
            let _ = pool.acquire(&policy, &sb_dir).expect("acquire");
        }
        assert!(pool.wait_until_new_pool_ready(16, Duration::from_secs(3)));
        thread::sleep(Duration::from_millis(40));
        let after = pool.stats();
        assert_eq!(after.new_ready, 16);
        assert_eq!(after.total_created, 26);

        pool.shutdown();
        let guard = pool.inner.state.lock().unwrap();
        assert_eq!(guard.refill_inflight, 0);
        drop(guard);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tap_network_always_blocks_imds_even_with_allow_private_ips_and_renders_transparent_dnat() {
        let cfg = TapNetworkConfig::default();
        let att = TapAttachment {
            slot: 7,
            tap_name: "tap0".to_owned(),
            host_veth: Some("mbxveth7".to_owned()),
            netns_name: Some("mbx_ns_7".to_owned()),
            host_ip: Ipv4Addr::new(172, 16, 0, 29),
            guest_ip: Ipv4Addr::new(172, 16, 0, 30),
            in_guest_ip: Some(Ipv4Addr::new(169, 254, 0, 21)),
            in_guest_gateway: Some(Ipv4Addr::new(169, 254, 0, 22)),
            prefix_len: 30,
            guest_mac: "06:00:a9:fe:00:15".to_owned(),
            dns_servers: vec!["1.1.1.1".to_owned()],
            mtu: 1500,
            nft_table: HOST_NFT_TABLE.to_owned(),
        };
        let policy = NetworkPolicy {
            default_egress: NetworkAction::Allow,
            allow_private_ips: true,
            allowed_hosts: vec!["api.github.com".to_owned()],
            ..NetworkPolicy::default()
        };
        assert!(
            !is_default_pool_policy(&policy),
            "L7 domain-filtered policy must never bypass custom firewall install"
        );

        // Cloud IMDS MUST be denied even when allow_private_ips = true!
        let imds_verdict = evaluate_l3_packet(
            &policy,
            &att,
            &cfg,
            &PacketProbe {
                direction: NetworkDirection::Egress,
                src_ip: IpAddr::V4(att.guest_ip),
                dst_ip: IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                protocol: "tcp".to_owned(),
                dst_port: 80,
            },
        )
        .expect("eval imds");
        assert_eq!(imds_verdict, NetworkAction::Deny);

        // Private RFC1918 IS allowed when allow_private_ips = true.
        let rfc1918_verdict = evaluate_l3_packet(
            &policy,
            &att,
            &cfg,
            &PacketProbe {
                direction: NetworkDirection::Egress,
                src_ip: IpAddr::V4(att.guest_ip),
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                protocol: "tcp".to_owned(),
                dst_port: 5432,
            },
        )
        .expect("eval rfc1918");
        assert_eq!(rfc1918_verdict, NetworkAction::Allow);

        let tp = crate::engine_kit::TransparentEgressPorts {
            dns_port: 15353,
            tproxy_port: 15001,
            fwmark: crate::egress_proxy::MABOX_TPROXY_FWMARK,
            route_table: crate::egress_proxy::MABOX_TPROXY_ROUTE_TABLE,
        };
        let rules = render_host_table_slot_ruleset_with_mesh_and_transparent(
            &att,
            &policy,
            &cfg,
            None,
            Some(tp),
            true,
        )
        .expect("render transparent tap rules");
        let imds_tproxy_pos = rules
            .find("slot_7_tproxy ip daddr 169.254.169.254 drop")
            .expect("IMDS drop in tproxy chain");
        let tproxy_pos = rules
            .find("tcp dport != 53 meta mark set 0x4d420000 tproxy ip to 127.0.0.1:15001 accept")
            .expect("TPROXY rule");
        assert!(
            imds_tproxy_pos < tproxy_pos,
            "IMDS drop must precede TPROXY"
        );
        let imds_dnat_pos = rules
            .find("slot_7_dnat ip daddr 169.254.169.254 drop")
            .expect("IMDS drop in dnat chain");
        let dns_dnat_pos = rules
            .find("udp dport 53 dnat ip to 172.16.0.29:15353")
            .expect("DNS DNAT");
        assert!(imds_dnat_pos < dns_dnat_pos, "IMDS drop must precede DNAT");
        assert!(rules.contains("169.254.0.0/16"));
        assert!(rules.contains("udp dport 443 drop"));
        assert!(rules.contains("meta l4proto tcp meta mark 0x4d420000 accept"));
        assert!(rules.contains("tproxy_dispatch"));
        assert!(rules.contains("dnat_dispatch"));
        assert!(rules.contains("input_dispatch"));

        let removed = render_host_table_slot_remove(&att);
        assert!(removed.contains("delete element inet mbx_fw_host tproxy_dispatch"));
        assert!(removed.contains("delete element inet mbx_fw_host dnat_dispatch"));
        assert!(removed.contains("delete element inet mbx_fw_host input_dispatch"));
        assert!(removed.contains("delete chain inet mbx_fw_host slot_7_tproxy"));
        assert!(removed.contains("delete chain inet mbx_fw_host slot_7_dnat"));

        let fenced = render_host_table_slot_fenced_ruleset(&att).expect("fenced");
        assert!(fenced.contains("flush chain inet mbx_fw_host slot_7_tproxy"));
        assert!(fenced.contains("flush chain inet mbx_fw_host slot_7_dnat"));
        assert!(fenced.contains("flush chain inet mbx_fw_host slot_7_input"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tap_network_transparent_egress_policy_truth_table_and_pool_application() {
        // 1. Exhaustive single-field truth table for `is_default_pool_policy`.
        let default_pol = NetworkPolicy::default();
        assert!(is_default_pool_policy(&default_pol));

        let allowed_only = NetworkPolicy {
            allowed_hosts: vec!["api.github.com".to_owned()],
            ..NetworkPolicy::default()
        };
        assert!(!is_default_pool_policy(&allowed_only));

        let blocked_only = NetworkPolicy {
            blocked_hosts: vec!["evil.example".to_owned()],
            ..NetworkPolicy::default()
        };
        assert!(!is_default_pool_policy(&blocked_only));

        let upstream_only = NetworkPolicy {
            upstream_proxy: Some(mabox_control::UpstreamProxyPolicy {
                endpoint: "http://proxy.internal:8080".to_owned(),
                ..mabox_control::UpstreamProxyPolicy::default()
            }),
            ..NetworkPolicy::default()
        };
        assert!(!is_default_pool_policy(&upstream_only));

        let private_only = NetworkPolicy {
            allow_private_ips: true,
            ..NetworkPolicy::default()
        };
        assert!(!is_default_pool_policy(&private_only));

        // 2. Full 4-case truth table for `evaluate_l3_packet` IMDS vs private vs public.
        let cfg = TapNetworkConfig {
            enabled: true,
            backend: TapBackendKind::DryRun,
            ..TapNetworkConfig::default()
        };
        let standalone_att = TapAttachment {
            slot: 3,
            tap_name: "mbxtap3".to_owned(),
            host_veth: None,
            netns_name: None,
            host_ip: Ipv4Addr::new(172, 16, 0, 13),
            guest_ip: Ipv4Addr::new(172, 16, 0, 14),
            in_guest_ip: None,
            in_guest_gateway: None,
            prefix_len: 30,
            guest_mac: "06:00:ac:10:00:0e".to_owned(),
            dns_servers: vec!["1.1.1.1".to_owned()],
            mtu: 1500,
            nft_table: "mbx_tap_3".to_owned(),
        };
        let deny_private_pol = NetworkPolicy {
            default_egress: NetworkAction::Allow,
            allow_private_ips: false,
            ..NetworkPolicy::default()
        };
        assert_eq!(
            evaluate_l3_packet(
                &deny_private_pol,
                &standalone_att,
                &cfg,
                &PacketProbe {
                    direction: NetworkDirection::Egress,
                    src_ip: IpAddr::V4(standalone_att.guest_ip),
                    dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                    protocol: "tcp".to_owned(),
                    dst_port: 5432,
                },
            )
            .expect("eval private blocked"),
            NetworkAction::Deny
        );
        assert_eq!(
            evaluate_l3_packet(
                &deny_private_pol,
                &standalone_att,
                &cfg,
                &PacketProbe {
                    direction: NetworkDirection::Egress,
                    src_ip: IpAddr::V4(standalone_att.guest_ip),
                    dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    protocol: "tcp".to_owned(),
                    dst_port: 443,
                },
            )
            .expect("eval public allowed"),
            NetworkAction::Allow
        );

        // 3. Direct standalone `render_nftables_ruleset` + `render_nftables_ruleset_with_transparent`
        //    and host base table + mesh wrapper assertions.
        let base_table = render_host_nft_base_table(&cfg).expect("render host base table");
        assert!(base_table.contains("map tproxy_dispatch"));
        assert!(base_table.contains("map dnat_dispatch"));
        assert!(base_table.contains("map input_dispatch"));
        assert!(base_table.contains("iifname vmap @tproxy_dispatch"));

        let standalone_plain =
            render_nftables_ruleset(&standalone_att, &deny_private_pol, &cfg).expect("plain rules");
        assert!(standalone_plain.contains("table inet mbx_tap_3"));
        assert!(standalone_plain.contains("ip daddr { 169.254.0.0/16 } drop"));
        assert!(!standalone_plain.contains("chain tproxy_prerouting"));

        let tp = crate::engine_kit::TransparentEgressPorts {
            dns_port: 15353,
            tproxy_port: 15001,
            fwmark: crate::egress_proxy::MABOX_TPROXY_FWMARK,
            route_table: crate::egress_proxy::MABOX_TPROXY_ROUTE_TABLE,
        };
        let standalone_tp = render_nftables_ruleset_with_transparent(
            &standalone_att,
            &deny_private_pol,
            &cfg,
            Some(tp),
        )
        .expect("transparent standalone rules");
        assert!(standalone_tp.contains("chain tproxy_prerouting"));
        assert!(standalone_tp.contains("tproxy ip to 127.0.0.1:15001 accept"));
        assert!(standalone_tp.contains("udp dport 53 dnat ip to 172.16.0.13:15353"));
        assert!(standalone_tp.contains("udp dport 443 drop"));

        let pooled_att = TapAttachment {
            slot: 4,
            tap_name: "tap0".to_owned(),
            host_veth: Some("mbxveth4".to_owned()),
            netns_name: Some("mbx_ns_4".to_owned()),
            host_ip: Ipv4Addr::new(172, 16, 0, 17),
            guest_ip: Ipv4Addr::new(172, 16, 0, 18),
            in_guest_ip: Some(Ipv4Addr::new(169, 254, 0, 21)),
            in_guest_gateway: Some(Ipv4Addr::new(169, 254, 0, 22)),
            prefix_len: 30,
            guest_mac: "06:00:a9:fe:00:15".to_owned(),
            dns_servers: vec!["1.1.1.1".to_owned()],
            mtu: 1500,
            nft_table: HOST_NFT_TABLE.to_owned(),
        };
        let mesh_rules = render_host_table_slot_ruleset_with_mesh(
            &pooled_att,
            &deny_private_pol,
            &cfg,
            None,
            true,
        )
        .expect("mesh wrapper rules");
        assert!(mesh_rules.contains("slot_4_egress"));
        assert!(mesh_rules.contains("egress_dispatch"));

        // 4. `apply_tap_transparent_egress` writes `nftables.conf` for BOTH pooled and standalone.
        let dir = std::env::temp_dir().join(format!("mabox-tap-apply-tp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let standalone_dir = dir.join("standalone");
        let pooled_dir = dir.join("pooled");
        fs::create_dir_all(&standalone_dir).expect("mkdir standalone");
        fs::create_dir_all(&pooled_dir).expect("mkdir pooled");

        apply_tap_transparent_egress(&cfg, &standalone_att, &allowed_only, tp, &standalone_dir)
            .expect("apply standalone transparent");
        let persisted_standalone =
            fs::read_to_string(standalone_dir.join(NFTABLES_RULESET_FILENAME))
                .expect("read standalone nftables.conf");
        assert!(persisted_standalone.contains("tproxy ip to 127.0.0.1:15001 accept"));
        assert!(persisted_standalone.contains("udp dport 443 drop"));

        apply_tap_transparent_egress(&cfg, &pooled_att, &allowed_only, tp, &pooled_dir)
            .expect("apply pooled transparent");
        let persisted_pooled = fs::read_to_string(pooled_dir.join(NFTABLES_RULESET_FILENAME))
            .expect("read pooled nftables.conf");
        assert!(persisted_pooled.contains("slot_4_tproxy"));
        assert!(persisted_pooled.contains("tproxy ip to 127.0.0.1:15001 accept"));

        #[cfg(target_os = "linux")]
        {
            let uid = std::process::Command::new("id")
                .arg("-u")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
            if uid.as_deref() != Some("0") {
                let mut linux_cfg = cfg.clone();
                linux_cfg.backend = TapBackendKind::LinuxSystem;
                assert!(
                    apply_tap_transparent_egress(
                        &linux_cfg,
                        &pooled_att,
                        &allowed_only,
                        tp,
                        &pooled_dir,
                    )
                    .is_err(),
                    "LinuxSystem backend must attempt nft application and fail when unprivileged"
                );
            }
        }

        // 5. `TapSlotPool::apply_transparent_egress` writes ruleset & increments firewall_mutations.
        let pool_dir = dir.join("pool-slot");
        fs::create_dir_all(&pool_dir).expect("mkdir pool slot");
        let pool = TapSlotPool::new(cfg).expect("tap slot pool");
        let acquired = pool
            .acquire(&default_pol, &pool_dir)
            .expect("acquire tap pool slot");
        let before_mutations = pool.stats().firewall_mutations;
        pool.apply_transparent_egress(&acquired, &allowed_only, tp, &pool_dir)
            .expect("pool apply_transparent_egress");
        assert_eq!(
            pool.stats().firewall_mutations,
            before_mutations + 1,
            "pool apply_transparent_egress must record firewall mutation"
        );
        let pool_rules =
            fs::read_to_string(pool_dir.join(NFTABLES_RULESET_FILENAME)).expect("read pool nft");
        assert!(pool_rules.contains("tproxy ip to 127.0.0.1:15001 accept"));
        assert!(pool_rules.contains("udp dport 53 dnat ip to"));
        pool.release(&acquired, &pool_dir);
        drop(pool);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tap_network_config_from_env_clamps_return_delay_issue_145() {
        if std::env::var("MABOX_TEST_TAP_ENV_CHILD").ok().as_deref() == Some("1") {
            let cfg = TapNetworkConfig::from_env().expect("from_env");
            assert_eq!(cfg.pool.return_delay_ms, 60_000);
            return;
        }
        let exe = std::env::current_exe().expect("current_exe");
        let out = std::process::Command::new(&exe)
            .args([
                "--exact",
                "tap_network::tests::tap_network_config_from_env_clamps_return_delay_issue_145",
            ])
            .env("MABOX_TEST_TAP_ENV_CHILD", "1")
            .env("MABOX_TAP_RETURN_DELAY_MS", u64::MAX.to_string())
            .output()
            .expect("spawn child test");
        assert!(
            out.status.success(),
            "tap_network_config_from_env child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tap_slot_pool_ebpf_tcx_plane_handles_acquire_fence_unfence_release_and_transparent_issue_105()
     {
        assert!(super::can_enforce_tap_policy_via_ebpf_only(
            true,
            MAX_EBPF_SLOT_RULES
        ));
        assert!(!super::can_enforce_tap_policy_via_ebpf_only(false, 0));
        assert!(!super::can_enforce_tap_policy_via_ebpf_only(
            true,
            MAX_EBPF_SLOT_RULES + 1
        ));
        assert!(super::should_apply_tap_custom_nft(false, false));
        assert!(!super::should_apply_tap_custom_nft(true, false));
        assert!(!super::should_apply_tap_custom_nft(false, true));
        assert!(!super::should_apply_tap_custom_nft(true, true));

        let dir = std::env::temp_dir().join(format!("mabox-tap-ebpf-105-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let mut cfg = TapNetworkConfig {
            backend: TapBackendKind::DryRun,
            ..TapNetworkConfig::default()
        };
        cfg.pool.use_netns = true;
        cfg.pool.new_slots_target = 0;
        cfg.pool.reused_slots_capacity = 0;

        let pool = TapSlotPool::new_with_ebpf_plane(
            cfg.clone(),
            EbpfFirewallPlane::new_dry_run(FirewallBackendMode::EbpfTc),
        )
        .expect("ebpf tap pool");
        assert_eq!(pool.firewall_backend(), FirewallBackendMode::EbpfTc);

        // Policy with exact 16 egress rules + 17 ingress-only rules: proves `<= 16` boundary AND
        // `direction == Egress` filter (kills `<= -> >` and `== -> !=`!).
        let mut custom_rules: Vec<NetworkRule> = (0..MAX_EBPF_SLOT_RULES)
            .map(|i| NetworkRule {
                direction: NetworkDirection::Egress,
                action: NetworkAction::Allow,
                cidr: format!("8.8.8.{i}/32"),
                port_start: 443,
                port_end: 443,
                protocol: "tcp".to_owned(),
            })
            .collect();
        for i in 0..=MAX_EBPF_SLOT_RULES {
            custom_rules.push(NetworkRule {
                direction: NetworkDirection::Ingress,
                action: NetworkAction::Allow,
                cidr: format!("198.51.100.{i}/32"),
                port_start: 80,
                port_end: 80,
                protocol: "tcp".to_owned(),
            });
        }
        let custom_policy = NetworkPolicy {
            default_egress: NetworkAction::Deny,
            rules: custom_rules,
            ..NetworkPolicy::default()
        };
        let att = pool
            .acquire(&custom_policy, &dir)
            .expect("acquire custom policy via eBPF");
        assert_eq!(pool.stats().firewall_mutations, 0);
        assert_eq!(pool.ebpf_stats().policy_updates, 1);
        let host_veth_1 = att.host_veth.as_deref().expect("host_veth");
        let cached_1 = pool
            .inner
            .ebpf
            .cached_policy(host_veth_1)
            .expect("cached policy 1");
        assert_eq!(cached_1.rule_count, 16);
        assert_eq!(cached_1.default_egress_allow, 0);

        // O(1) eBPF fence & unfence
        pool.fence_slot(&att, &dir).expect("ebpf fence");
        let marker = fs::read_to_string(dir.join(EGRESS_FENCED_MARKER_FILENAME)).unwrap();
        assert!(marker.contains("state=ebpf_fenced"));
        assert_eq!(pool.ebpf_stats().fence_updates, 1);

        pool.unfence_slot(&att, &custom_policy, &dir)
            .expect("ebpf unfence");
        assert!(!dir.join(EGRESS_FENCED_MARKER_FILENAME).exists());
        assert_eq!(pool.ebpf_stats().unfence_updates, 1);

        // Transparent egress updates eBPF to IMDS+fence pass-through (default_allow=1, allow_private=1)
        // while installing nftables TPROXY.
        pool.apply_transparent_egress(
            &att,
            &custom_policy,
            crate::engine_kit::TransparentEgressPorts {
                tproxy_port: 15001,
                dns_port: 15053,
                fwmark: 0x100,
                route_table: 100,
            },
            &dir,
        )
        .expect("apply transparent egress");
        assert_eq!(pool.ebpf_stats().policy_updates, 2);
        assert_eq!(pool.stats().firewall_mutations, 1);
        let cached_tp = pool
            .inner
            .ebpf
            .cached_policy(host_veth_1)
            .expect("cached transparent policy");
        assert_eq!(cached_tp.default_egress_allow, 1);
        assert_eq!(cached_tp.allow_private_ips, 1);

        // > 16 egress rules fall back cleanly to nftables while preserving eBPF IMDS+fence pass-through.
        let big_policy = NetworkPolicy {
            default_egress: NetworkAction::Deny,
            rules: (0..=MAX_EBPF_SLOT_RULES)
                .map(|i| NetworkRule {
                    direction: NetworkDirection::Egress,
                    action: NetworkAction::Allow,
                    cidr: format!("203.0.113.{i}/32"),
                    port_start: 443,
                    port_end: 443,
                    protocol: "tcp".to_owned(),
                })
                .collect(),
            ..NetworkPolicy::default()
        };
        let dir2 = dir.join("big");
        fs::create_dir_all(&dir2).expect("mkdir big");
        let att2 = pool
            .acquire(&big_policy, &dir2)
            .expect("acquire >16 rules fallback");
        assert_eq!(pool.stats().firewall_mutations, 2);
        assert_eq!(pool.ebpf_stats().policy_updates, 3);
        let host_veth_2 = att2.host_veth.as_deref().expect("host_veth 2");
        let cached_2 = pool
            .inner
            .ebpf
            .cached_policy(host_veth_2)
            .expect("cached fallback policy");
        assert_eq!(cached_2.default_egress_allow, 1);
        assert_eq!(cached_2.allow_private_ips, 1);

        pool.release(&att, &dir);
        pool.release(&att2, &dir2);
        assert_eq!(pool.ebpf_stats().release_resets, 2);
        pool.shutdown();
        assert_eq!(pool.ebpf_stats().attached_interfaces, 0);

        let nft_pool = TapSlotPool::new(cfg).expect("nft tap pool");
        assert_eq!(nft_pool.firewall_backend(), FirewallBackendMode::Nftables);
        assert_eq!(
            nft_pool.ebpf_stats().backend_mode,
            FirewallBackendMode::Nftables
        );
        let dir3 = dir.join("nft");
        fs::create_dir_all(&dir3).expect("mkdir nft");
        let nft_att = nft_pool
            .acquire(&custom_policy, &dir3)
            .expect("acquire nft fallback");
        assert_eq!(nft_pool.stats().firewall_mutations, 1);
        nft_pool
            .fence_slot(&nft_att, &dir3)
            .expect("nft fallback fence");
        let nft_marker = fs::read_to_string(dir3.join(EGRESS_FENCED_MARKER_FILENAME)).unwrap();
        assert!(nft_marker.contains("state=down"));
        nft_pool
            .unfence_slot(&nft_att, &custom_policy, &dir3)
            .expect("nft fallback unfence");
        nft_pool.release(&nft_att, &dir3);
        nft_pool.shutdown();

        let _ = fs::remove_dir_all(&dir);
    }
}
