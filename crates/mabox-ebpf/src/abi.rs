//! Pure Sans-I/O Linux eBPF UAPI ABI definitions, host capability probing, and
//! `NetworkPolicy` -> `EbpfSlotPolicy` compilation (Issue #105).

use std::net::Ipv4Addr;

use mabox_control::{NetworkAction, NetworkDirection, NetworkPolicy, validate_network_rule};
use serde::{Deserialize, Serialize};

/// Minimum Linux kernel version (`6.6.0`) required for fd-based `BPF_TCX_INGRESS`
/// / `BPF_TCX_EGRESS` links via `bpf(BPF_LINK_CREATE)` with zero netlink reloads.
pub const EBPF_TCX_MIN_KERNEL: (u32, u32, u32) = (6, 6, 0);

/// Maximum number of ordered L3/L4 egress rules encoded inline per slot in
/// [`EbpfSlotPolicy`]. Policies exceeding this bound return
/// [`EbpfCompileError::TooManyRules`] so callers transparently fall back to
/// `nftables` without silently dropping rules.
pub const MAX_EBPF_SLOT_RULES: usize = 16;

/// Maximum number of concurrent host interfaces tracked in `slot_policy_map`.
pub const DEFAULT_EBPF_MAP_MAX_ENTRIES: u32 = 65_536;

// Linux `enum bpf_cmd` (`include/uapi/linux/bpf.h`).
pub const BPF_MAP_CREATE: u32 = 0;
pub const BPF_MAP_LOOKUP_ELEM: u32 = 1;
pub const BPF_MAP_UPDATE_ELEM: u32 = 2;
pub const BPF_MAP_DELETE_ELEM: u32 = 3;
pub const BPF_PROG_LOAD: u32 = 5;
pub const BPF_LINK_CREATE: u32 = 28;

// Linux `enum bpf_map_type`, `enum bpf_prog_type`, `enum bpf_attach_type`.
pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
pub const BPF_TCX_INGRESS: u32 = 46;
pub const BPF_TCX_EGRESS: u32 = 47;
pub const BPF_ANY: u64 = 0;
pub const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
pub const BPF_PSEUDO_MAP_FD: u8 = 1;

// Linux `TCX` / `TC` classifier verdicts (`include/uapi/linux/bpf.h`, `pkt_cls.h`).
pub const TCX_PASS: i32 = 0;
pub const TCX_DROP: i32 = 2;

// Linux `struct __sk_buff` byte offsets (`include/uapi/linux/bpf.h`).
pub const SKB_OFF_IFINDEX: i16 = 40;
pub const SKB_OFF_DATA: i16 = 76;
pub const SKB_OFF_DATA_END: i16 = 80;

// Linux capability bit indices (`include/uapi/linux/capability.h`).
const CAP_NET_ADMIN_BIT: u32 = 12;
const CAP_SYS_ADMIN_BIT: u32 = 21;
const CAP_BPF_BIT: u32 = 39;

#[cfg(not(target_endian = "little"))]
compile_error!("mabox-ebpf bytecode encoder currently targets little-endian Linux hosts");

/// Single 64-bit eBPF ISA instruction (`struct bpf_insn`, `include/uapi/linux/bpf.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BpfInsn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    /// Constructs a little-endian [`BpfInsn`] (`regs = (src_reg << 4) + (dst_reg & 0x0f)`).
    #[must_use]
    pub const fn new(code: u8, dst_reg: u8, src_reg: u8, off: i16, imm: i32) -> Self {
        let regs = (src_reg << 4) + (dst_reg & 0x0f);
        Self {
            code,
            regs,
            off,
            imm,
        }
    }

    /// Returns the destination register index (`0..=10`).
    #[must_use]
    pub const fn dst_reg(self) -> u8 {
        self.regs & 0x0f
    }

    /// Returns the source register index (`0..=10`).
    #[must_use]
    pub const fn src_reg(self) -> u8 {
        self.regs >> 4
    }
}

const _: () = {
    assert!(std::mem::size_of::<BpfInsn>() == 8);
};

/// Single fixed-size L3/L4 IPv4 egress rule inside [`EbpfSlotPolicy`].
///
/// `network_ne` and `mask_ne` store IPv4 addresses in `u32::from_ne_bytes(octets)`
/// layout so the eBPF program matches `*(u32 *)(pkt + 30)` with zero byte-swaps
/// on both little-endian and big-endian architectures.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EbpfCidrRule {
    pub network_ne: u32,
    pub mask_ne: u32,
    pub port_start: u16,
    pub port_end: u16,
    /// `0 = any`, `1 = ICMP`, `6 = TCP`, `17 = UDP`.
    pub proto: u8,
    /// `0 = deny`, `1 = allow`.
    pub action: u8,
    pub reserved: u16,
}

const _: () = {
    assert!(std::mem::size_of::<EbpfCidrRule>() == 16);
};

/// Fixed-size per-interface policy value stored in the kernel `BPF_MAP_TYPE_HASH`
/// (`key = u32 ifindex`, `value = EbpfSlotPolicy`).
///
/// Flipping `fenced` from `0` to `1` via a single `BPF_MAP_UPDATE_ELEM` syscall
/// atomically drops all ingress and egress traffic on that veth in microseconds
/// with zero netlink rule reloads.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EbpfSlotPolicy {
    pub fenced: u8,
    pub default_egress_allow: u8,
    pub allow_private_ips: u8,
    pub rule_count: u8,
    pub sandbox_ip_ne: u32,
    pub host_ip_ne: u32,
    pub proxy_port: u16,
    pub dns_port: u16,
    pub rules: [EbpfCidrRule; MAX_EBPF_SLOT_RULES],
}

impl Default for EbpfSlotPolicy {
    fn default() -> Self {
        Self::fenced_default()
    }
}

impl EbpfSlotPolicy {
    /// Fail-closed fenced policy installed on idle/pre-warmed/released slots.
    #[must_use]
    pub const fn fenced_default() -> Self {
        Self {
            fenced: 1,
            default_egress_allow: 0,
            allow_private_ips: 0,
            rule_count: 0,
            sandbox_ip_ne: 0,
            host_ip_ne: 0,
            proxy_port: 0,
            dns_port: 0,
            rules: [EbpfCidrRule {
                network_ne: 0,
                mask_ne: 0,
                port_start: 0,
                port_end: 0,
                proto: 0,
                action: 0,
                reserved: 0,
            }; MAX_EBPF_SLOT_RULES],
        }
    }

    /// Returns a copy of this policy with `fenced` updated atomically.
    #[must_use]
    pub const fn with_fenced(mut self, fenced: bool) -> Self {
        self.fenced = if fenced { 1 } else { 0 };
        self
    }
}

const _: () = {
    assert!(std::mem::size_of::<EbpfSlotPolicy>() == 16 + MAX_EBPF_SLOT_RULES * 16);
};

/// Active host sandbox firewall enforcement plane negotiated by `mabox-node`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallBackendMode {
    /// Linux 6.6+ static eBPF `TCX` (`BPF_PROG_TYPE_SCHED_CLS`) + `BPF_MAP_TYPE_HASH`
    /// O(1) policy/fence data plane (zero netlink rule reloads per sandbox).
    EbpfTc,
    /// Portable Linux `nftables` single-table fallback (or non-Linux dry-run).
    #[default]
    Nftables,
}

impl FirewallBackendMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EbpfTc => "ebpf_tc",
            Self::Nftables => "nftables",
        }
    }
}

/// Host capability probe result for eBPF `TCX` firewall auto-negotiation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EbpfFirewallCapabilities {
    pub selected_mode: FirewallBackendMode,
    pub detail: String,
}

/// Reason a [`NetworkPolicy`] could not be compiled into [`EbpfSlotPolicy`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EbpfCompileError {
    InvalidRule(String),
    TooManyRules { count: usize, max: usize },
    UnsupportedCidr(String),
    UnsupportedProtocol(String),
}

impl std::fmt::Display for EbpfCompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRule(msg) => write!(f, "invalid network rule: {msg}"),
            Self::TooManyRules { count, max } => {
                write!(
                    f,
                    "egress rule count {count} exceeds eBPF inline limit {max}"
                )
            }
            Self::UnsupportedCidr(cidr) => write!(f, "unsupported IPv4 CIDR for eBPF map: {cidr}"),
            Self::UnsupportedProtocol(proto) => {
                write!(f, "unsupported protocol for eBPF map: {proto}")
            }
        }
    }
}

impl std::error::Error for EbpfCompileError {}

/// Converts an IPv4 address into native-endian packet-word order matching
/// `*(u32 *)pkt_ip_field` in eBPF without byte-swaps.
#[must_use]
pub const fn ipv4_to_ne_word(ip: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(ip.octets())
}

/// Computes the IPv4 CIDR mask (`prefix_len` in `0..=32`) in native-endian
/// packet-word order matching `*(u32 *)pkt_ip_field`.
#[must_use]
pub const fn ipv4_prefix_mask_ne(prefix_len: u8) -> u32 {
    let host_mask = if prefix_len == 0 {
        0_u32
    } else {
        u32::MAX << (32_u8.saturating_sub(prefix_len))
    };
    u32::from_ne_bytes(host_mask.to_be_bytes())
}

/// Parses an IPv4 CIDR (`"10.0.0.0/8"` or bare `"1.2.3.4"`) into
/// `(masked_network_ne, mask_ne)`.
///
/// # Errors
///
/// Returns [`EbpfCompileError::UnsupportedCidr`] if `cidr` is not a valid IPv4 CIDR.
pub fn parse_ipv4_cidr_ne(cidr: &str) -> Result<(u32, u32), EbpfCompileError> {
    let trimmed = cidr.trim();
    let (ip_str, prefix_len) = if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let len = prefix_part
            .parse::<u8>()
            .map_err(|_| EbpfCompileError::UnsupportedCidr(trimmed.to_owned()))?;
        if len > 32 {
            return Err(EbpfCompileError::UnsupportedCidr(trimmed.to_owned()));
        }
        (ip_part, len)
    } else {
        (trimmed, 32)
    };
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| EbpfCompileError::UnsupportedCidr(trimmed.to_owned()))?;
    let mask_ne = ipv4_prefix_mask_ne(prefix_len);
    let network_ne = ipv4_to_ne_word(ip) & mask_ne;
    Ok((network_ne, mask_ne))
}

/// Compiles a [`NetworkPolicy`] and slot IP/proxy metadata into a fixed-size
/// [`EbpfSlotPolicy`] ready for an O(1) `BPF_MAP_UPDATE_ELEM` syscall.
///
/// # Errors
///
/// Returns [`EbpfCompileError`] if any rule fails validation, uses a non-IPv4
/// CIDR, or exceeds [`MAX_EBPF_SLOT_RULES`].
pub fn compile_slot_policy(
    policy: &NetworkPolicy,
    sandbox_ip: Ipv4Addr,
    host_ip: Ipv4Addr,
    proxy_port: Option<u16>,
    dns_port: Option<u16>,
) -> Result<EbpfSlotPolicy, EbpfCompileError> {
    for rule in &policy.rules {
        validate_network_rule(rule).map_err(|e| EbpfCompileError::InvalidRule(e.to_string()))?;
    }

    let mut out = EbpfSlotPolicy::fenced_default();
    out.fenced = 0;
    out.default_egress_allow = u8::from(policy.default_egress == NetworkAction::Allow);
    out.allow_private_ips = u8::from(policy.allow_private_ips);
    out.sandbox_ip_ne = ipv4_to_ne_word(sandbox_ip);
    out.host_ip_ne = ipv4_to_ne_word(host_ip);
    out.proxy_port = proxy_port.unwrap_or(0);
    out.dns_port = dns_port.unwrap_or(0);

    let mut count = 0_usize;
    for rule in &policy.rules {
        if rule.direction != NetworkDirection::Egress {
            continue;
        }
        if count >= MAX_EBPF_SLOT_RULES {
            return Err(EbpfCompileError::TooManyRules {
                count: count + 1,
                max: MAX_EBPF_SLOT_RULES,
            });
        }
        let (network_ne, mask_ne) = parse_ipv4_cidr_ne(&rule.cidr)?;
        let proto_norm = rule.protocol.trim().to_ascii_lowercase();
        let proto = match proto_norm.as_str() {
            "" | "any" | "all" => 0_u8,
            "icmp" => 1_u8,
            "tcp" => 6_u8,
            "udp" => 17_u8,
            other => return Err(EbpfCompileError::UnsupportedProtocol(other.to_owned())),
        };
        let (port_start, port_end) = if proto == 6 || proto == 17 {
            (rule.port_start, rule.port_end)
        } else {
            (0, 0)
        };
        out.rules[count] = EbpfCidrRule {
            network_ne,
            mask_ne,
            port_start,
            port_end,
            proto,
            action: u8::from(rule.action == NetworkAction::Allow),
            reserved: 0,
        };
        count += 1;
    }
    out.rule_count = u8::try_from(count).unwrap_or(0);
    Ok(out)
}

/// Parses a Linux kernel release string (e.g. `"7.0.0-1022-gcp"` or `"6.6.15"`)
/// and reports whether it satisfies [`EBPF_TCX_MIN_KERNEL`] (`>= 6.6.0`).
#[must_use]
pub fn parse_kernel_release_supports_ebpf_tcx(release: &str) -> bool {
    let mut parts = release
        .trim()
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty());
    let Some(major) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(minor) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let patch = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    (major, minor, patch) >= EBPF_TCX_MIN_KERNEL
}

/// Parses `/proc/self/status` `CapEff:` hex mask and reports whether the process
/// has enough privileges to load `SCHED_CLS` eBPF programs and attach `TCX` links
/// (`CAP_NET_ADMIN` + (`CAP_BPF` or `CAP_SYS_ADMIN`)).
#[must_use]
pub fn parse_proc_status_has_ebpf_caps(status: &str) -> bool {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            let hex = rest.trim();
            if let Ok(mask) = u64::from_str_radix(hex, 16) {
                let has_net_admin = (mask & (1_u64 << CAP_NET_ADMIN_BIT)) != 0;
                let has_bpf_or_sys_admin = (mask & (1_u64 << CAP_BPF_BIT)) != 0
                    || (mask & (1_u64 << CAP_SYS_ADMIN_BIT)) != 0;
                return has_net_admin && has_bpf_or_sys_admin;
            }
            return false;
        }
    }
    false
}

/// Pure parser for the `MABOX_EBPF_FIREWALL_DISABLE` ablation toggle.
#[must_use]
pub fn parse_ebpf_firewall_disable_env(raw: Option<&str>) -> bool {
    raw.is_some_and(|val| {
        matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

/// Pure capability decision engine determining whether host eBPF `TCX` firewall
/// auto-promotion is safe to enable vs falling back cleanly to `nftables`.
#[must_use]
pub fn evaluate_ebpf_firewall_capabilities(
    is_linux: bool,
    kernel_release: Option<&str>,
    btf_vmlinux_present: bool,
    proc_status: Option<&str>,
    disable_env: Option<&str>,
) -> EbpfFirewallCapabilities {
    if !is_linux {
        return EbpfFirewallCapabilities {
            selected_mode: FirewallBackendMode::Nftables,
            detail: "non-Linux host; using portable fallback".to_owned(),
        };
    }
    if parse_ebpf_firewall_disable_env(disable_env) {
        return EbpfFirewallCapabilities {
            selected_mode: FirewallBackendMode::Nftables,
            detail: "disabled via MABOX_EBPF_FIREWALL_DISABLE".to_owned(),
        };
    }
    let Some(rel) = kernel_release else {
        return EbpfFirewallCapabilities {
            selected_mode: FirewallBackendMode::Nftables,
            detail: "kernel release unavailable; falling back to nftables".to_owned(),
        };
    };
    if !parse_kernel_release_supports_ebpf_tcx(rel) {
        return EbpfFirewallCapabilities {
            selected_mode: FirewallBackendMode::Nftables,
            detail: format!("kernel {rel} < 6.6.0 (TCX); falling back to nftables"),
        };
    }
    if !btf_vmlinux_present {
        return EbpfFirewallCapabilities {
            selected_mode: FirewallBackendMode::Nftables,
            detail: "/sys/kernel/btf/vmlinux missing; falling back to nftables".to_owned(),
        };
    }
    let has_caps = proc_status.is_some_and(parse_proc_status_has_ebpf_caps);
    if !has_caps {
        return EbpfFirewallCapabilities {
            selected_mode: FirewallBackendMode::Nftables,
            detail: "missing CAP_NET_ADMIN + CAP_BPF/CAP_SYS_ADMIN; falling back to nftables"
                .to_owned(),
        };
    }
    EbpfFirewallCapabilities {
        selected_mode: FirewallBackendMode::EbpfTc,
        detail: format!("kernel {rel} + BTF + CAP_BPF/CAP_NET_ADMIN ready (eBPF TCX active)"),
    }
}

/// Probes the live host environment to choose [`FirewallBackendMode`].
#[cfg_attr(mutants, mutants::skip)]
#[must_use]
pub fn probe_ebpf_firewall_capabilities() -> EbpfFirewallCapabilities {
    let disable = std::env::var("MABOX_EBPF_FIREWALL_DISABLE").ok();
    #[cfg(target_os = "linux")]
    {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok();
        let btf_present = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
        let proc_status = std::fs::read_to_string("/proc/self/status").ok();
        evaluate_ebpf_firewall_capabilities(
            true,
            release.as_deref().map(str::trim),
            btf_present,
            proc_status.as_deref(),
            disable.as_deref(),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        evaluate_ebpf_firewall_capabilities(false, None, false, None, disable.as_deref())
    }
}
