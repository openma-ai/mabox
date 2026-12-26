//! Pure-Rust Linux eBPF `TCX` (`BPF_PROG_TYPE_SCHED_CLS`) + `BPF_MAP_TYPE_HASH`
//! O(1) sandbox firewall and atomic egress fencing (Issue #105).
//!
//! ## Architecture
//! - **Zero external C / LLVM / `libbpf` dependencies**: emits loop-free,
//!   verifier-safe eBPF ISA DAG bytecode directly in Rust ([`bytecode`]).
//! - **Static immutable data plane**: loads two `SCHED_CLS` programs (`TCX_INGRESS`
//!   and `TCX_EGRESS`) and one `BPF_MAP_TYPE_HASH` (`ifindex -> EbpfSlotPolicy`)
//!   once at node startup.
//! - **Unconditional cloud IMDS & IPv6 link-local drop**: `169.254.0.0/16`
//!   (`169.254.169.254`) and `fe80::/10` are dropped BEFORE and REGARDLESS of
//!   any policy flags or map state.
//! - **O(1) attach / fence / unfence / release**: every per-sandbox policy
//!   update or fail-closed egress fence (`fenced = 1`) executes as a single
//!   `bpf(BPF_MAP_UPDATE_ELEM)` syscall with zero netlink rule reloads.
//! - **Seamless fallback**: auto-probes Linux `>= 6.6.0` (`TCX`), BTF
//!   (`/sys/kernel/btf/vmlinux`), and `CAP_NET_ADMIN` + `CAP_BPF`/`CAP_SYS_ADMIN`
//!   (respecting `MABOX_EBPF_FIREWALL_DISABLE=1`) and falls back transparently
//!   to `nftables` otherwise.

pub mod abi;
pub mod bytecode;
pub mod loader;

pub use abi::{
    BPF_ANY, BPF_FUNC_MAP_LOOKUP_ELEM, BPF_LINK_CREATE, BPF_MAP_CREATE, BPF_MAP_DELETE_ELEM,
    BPF_MAP_LOOKUP_ELEM, BPF_MAP_TYPE_HASH, BPF_MAP_UPDATE_ELEM, BPF_PROG_LOAD,
    BPF_PROG_TYPE_SCHED_CLS, BPF_PSEUDO_MAP_FD, BPF_TCX_EGRESS, BPF_TCX_INGRESS, BpfInsn,
    DEFAULT_EBPF_MAP_MAX_ENTRIES, EBPF_TCX_MIN_KERNEL, EbpfCidrRule, EbpfCompileError,
    EbpfFirewallCapabilities, EbpfSlotPolicy, FirewallBackendMode, MAX_EBPF_SLOT_RULES,
    SKB_OFF_DATA, SKB_OFF_DATA_END, SKB_OFF_IFINDEX, TCX_DROP, TCX_PASS, compile_slot_policy,
    evaluate_ebpf_firewall_capabilities, ipv4_prefix_mask_ne, ipv4_to_ne_word,
    parse_ebpf_firewall_disable_env, parse_ipv4_cidr_ne, parse_kernel_release_supports_ebpf_tcx,
    parse_proc_status_has_ebpf_caps, probe_ebpf_firewall_capabilities,
};
pub use bytecode::{build_tc_egress_fence_prog, build_tc_ingress_firewall_prog};
pub use loader::{EbpfFirewallPlane, EbpfFirewallStats};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use mabox_control::{NetworkAction, NetworkDirection, NetworkPolicy, NetworkRule};

    use super::{
        BpfInsn, EbpfCompileError, EbpfFirewallPlane, EbpfSlotPolicy, FirewallBackendMode,
        MAX_EBPF_SLOT_RULES, TCX_DROP, TCX_PASS, build_tc_egress_fence_prog,
        build_tc_ingress_firewall_prog, compile_slot_policy, evaluate_ebpf_firewall_capabilities,
        ipv4_prefix_mask_ne, ipv4_to_ne_word, parse_ebpf_firewall_disable_env, parse_ipv4_cidr_ne,
        parse_kernel_release_supports_ebpf_tcx, parse_proc_status_has_ebpf_caps,
    };
    use crate::bytecode::test_vm::eval_tc_program;

    fn build_ipv4_frame(
        saddr: Ipv4Addr,
        daddr: Ipv4Addr,
        proto: u8,
        dport: u16,
        tcp_flags: u8,
    ) -> Vec<u8> {
        let mut pkt = vec![0_u8; 54];
        // Ethertype IPv4 (0x0800)
        pkt[12] = 0x08;
        pkt[13] = 0x00;
        // IPv4 version=4, IHL=5 (20 bytes)
        pkt[14] = 0x45;
        pkt[23] = proto;
        pkt[26..30].copy_from_slice(&saddr.octets());
        pkt[30..34].copy_from_slice(&daddr.octets());
        // L4 destination port (big endian) at byte 36..38
        pkt[36..38].copy_from_slice(&dport.to_be_bytes());
        // TCP flags at byte 47
        pkt[47] = tcp_flags;
        pkt
    }

    fn build_ipv6_frame(daddr: [u8; 16]) -> Vec<u8> {
        let mut pkt = vec![0_u8; 64];
        pkt[12] = 0x86;
        pkt[13] = 0xdd;
        pkt[14] = 0x60;
        pkt[38..54].copy_from_slice(&daddr);
        pkt
    }

    fn build_arp_frame() -> Vec<u8> {
        let mut pkt = vec![0_u8; 42];
        pkt[12] = 0x08;
        pkt[13] = 0x06;
        pkt
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn capability_and_cidr_parsers_cover_all_boundaries() {
        assert!(!parse_kernel_release_supports_ebpf_tcx(""));
        assert!(!parse_kernel_release_supports_ebpf_tcx("6"));
        assert!(!parse_kernel_release_supports_ebpf_tcx("6.5.99"));
        assert!(parse_kernel_release_supports_ebpf_tcx("6.6"));
        assert!(parse_kernel_release_supports_ebpf_tcx("6.6.0-generic"));
        assert!(parse_kernel_release_supports_ebpf_tcx("6.14.0"));
        assert!(parse_kernel_release_supports_ebpf_tcx("7.0.0-1022-gcp"));

        // CAP_NET_ADMIN (bit 12 = 0x1000) + CAP_BPF (bit 39 = 0x80_0000_0000)
        assert!(parse_proc_status_has_ebpf_caps(
            "Name:\tmabox\nCapEff:\t0000008000001000\n"
        ));
        // CAP_NET_ADMIN (bit 12) + CAP_SYS_ADMIN (bit 21 = 0x20_0000)
        assert!(parse_proc_status_has_ebpf_caps(
            "CapEff:\t0000000000201000\n"
        ));
        // Missing CAP_NET_ADMIN
        assert!(!parse_proc_status_has_ebpf_caps(
            "CapEff:\t0000008000000000\n"
        ));
        // Missing CAP_BPF & CAP_SYS_ADMIN
        assert!(!parse_proc_status_has_ebpf_caps(
            "CapEff:\t0000000000001000\n"
        ));
        assert!(!parse_proc_status_has_ebpf_caps("CapEff:\tnot-hex\n"));
        assert!(!parse_proc_status_has_ebpf_caps("Pid:\t1\n"));

        assert!(!parse_ebpf_firewall_disable_env(None));
        assert!(!parse_ebpf_firewall_disable_env(Some("0")));
        assert!(!parse_ebpf_firewall_disable_env(Some("false")));
        assert!(parse_ebpf_firewall_disable_env(Some("1")));
        assert!(parse_ebpf_firewall_disable_env(Some(" TRUE ")));
        assert!(parse_ebpf_firewall_disable_env(Some("yes")));

        let root_status = "CapEff:\t0000008000001000\n";
        assert_eq!(
            evaluate_ebpf_firewall_capabilities(
                false,
                Some("7.0.0"),
                true,
                Some(root_status),
                None
            )
            .selected_mode,
            FirewallBackendMode::Nftables
        );
        assert_eq!(
            evaluate_ebpf_firewall_capabilities(
                true,
                Some("7.0.0"),
                true,
                Some(root_status),
                Some("1")
            )
            .selected_mode,
            FirewallBackendMode::Nftables
        );
        assert_eq!(
            evaluate_ebpf_firewall_capabilities(true, None, true, Some(root_status), None)
                .selected_mode,
            FirewallBackendMode::Nftables
        );
        assert_eq!(
            evaluate_ebpf_firewall_capabilities(true, Some("6.5.0"), true, Some(root_status), None)
                .selected_mode,
            FirewallBackendMode::Nftables
        );
        assert_eq!(
            evaluate_ebpf_firewall_capabilities(
                true,
                Some("7.0.0"),
                false,
                Some(root_status),
                None
            )
            .selected_mode,
            FirewallBackendMode::Nftables
        );
        assert_eq!(
            evaluate_ebpf_firewall_capabilities(
                true,
                Some("7.0.0"),
                true,
                Some("CapEff:\t0\n"),
                None
            )
            .selected_mode,
            FirewallBackendMode::Nftables
        );
        let ready = evaluate_ebpf_firewall_capabilities(
            true,
            Some("7.0.0-1022-gcp"),
            true,
            Some(root_status),
            None,
        );
        assert_eq!(ready.selected_mode, FirewallBackendMode::EbpfTc);
        assert_eq!(ready.selected_mode.as_str(), "ebpf_tc");
        assert_eq!(FirewallBackendMode::Nftables.as_str(), "nftables");

        // CIDR & BpfInsn encoding checks.
        assert_eq!(ipv4_prefix_mask_ne(0), 0);
        assert_eq!(ipv4_prefix_mask_ne(1), u32::from_ne_bytes([0x80, 0, 0, 0]));
        assert_eq!(ipv4_prefix_mask_ne(32), u32::MAX);
        assert_eq!(ipv4_prefix_mask_ne(33), u32::MAX);
        assert_eq!(
            parse_ipv4_cidr_ne("10.200.5.9/16").unwrap(),
            (
                ipv4_to_ne_word(Ipv4Addr::new(10, 200, 0, 0)),
                ipv4_prefix_mask_ne(16)
            )
        );
        assert_eq!(
            parse_ipv4_cidr_ne("1.1.1.1/32").unwrap(),
            (ipv4_to_ne_word(Ipv4Addr::new(1, 1, 1, 1)), u32::MAX)
        );
        assert_eq!(
            parse_ipv4_cidr_ne("1.1.1.1").unwrap(),
            (ipv4_to_ne_word(Ipv4Addr::new(1, 1, 1, 1)), u32::MAX)
        );
        assert!(matches!(
            parse_ipv4_cidr_ne("1.1.1.1/33"),
            Err(EbpfCompileError::UnsupportedCidr(_))
        ));
        assert!(matches!(
            parse_ipv4_cidr_ne("fe80::/10"),
            Err(EbpfCompileError::UnsupportedCidr(_))
        ));
        assert!(matches!(
            parse_ipv4_cidr_ne("1.1.1.1/notanumber"),
            Err(EbpfCompileError::UnsupportedCidr(_))
        ));

        let insn = BpfInsn::new(0x07, 3, 9, -4, 42);
        assert_eq!(insn.dst_reg(), 3);
        assert_eq!(insn.src_reg(), 9);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn bytecode_interpreter_verifies_imds_fence_antispoof_proxy_private_and_rules() {
        let map_fd = 7_i32;
        let ifindex = 42_u32;
        let sandbox_ip = Ipv4Addr::new(10, 200, 0, 6);
        let host_ip = Ipv4Addr::new(10, 200, 0, 5);
        let prog_in = build_tc_ingress_firewall_prog(map_fd);
        let prog_eg = build_tc_egress_fence_prog(map_fd);

        let mut policy = NetworkPolicy {
            default_egress: NetworkAction::Deny,
            allow_private_ips: false,
            rules: vec![
                // Explicit deny beats later allow for same destination.
                NetworkRule {
                    direction: NetworkDirection::Egress,
                    action: NetworkAction::Deny,
                    cidr: "8.8.8.8/32".to_owned(),
                    port_start: 443,
                    port_end: 443,
                    protocol: "tcp".to_owned(),
                },
                NetworkRule {
                    direction: NetworkDirection::Egress,
                    action: NetworkAction::Allow,
                    cidr: "8.8.8.0/24".to_owned(),
                    port_start: 440,
                    port_end: 445,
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
                    direction: NetworkDirection::Egress,
                    action: NetworkAction::Allow,
                    cidr: "9.9.9.9/32".to_owned(),
                    port_start: 0,
                    port_end: 0,
                    protocol: "icmp".to_owned(),
                },
                NetworkRule {
                    direction: NetworkDirection::Egress,
                    action: NetworkAction::Allow,
                    cidr: "203.0.113.0/24".to_owned(),
                    port_start: 0,
                    port_end: 0,
                    protocol: "any".to_owned(),
                },
                // Ingress rules are ignored by the egress compiler.
                NetworkRule {
                    direction: NetworkDirection::Ingress,
                    action: NetworkAction::Allow,
                    cidr: "0.0.0.0/0".to_owned(),
                    port_start: 80,
                    port_end: 80,
                    protocol: "tcp".to_owned(),
                },
            ],
            ..NetworkPolicy::default()
        };

        let compiled = compile_slot_policy(&policy, sandbox_ip, host_ip, Some(18443), Some(53))
            .expect("compile policy");
        assert_eq!(compiled.rule_count, 5);
        assert_eq!(compiled.fenced, 0);

        // 1) Missing map entry => fail-closed TCX_DROP on both ingress and egress.
        let mut map: BTreeMap<u32, EbpfSlotPolicy> = BTreeMap::new();
        let pub_pkt = build_ipv4_frame(sandbox_ip, Ipv4Addr::new(203, 0, 113, 10), 6, 443, 0x02);
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &pub_pkt, &map),
            TCX_DROP
        );
        assert_eq!(
            eval_tc_program(&prog_eg, map_fd, ifindex, &pub_pkt, &map),
            TCX_DROP
        );

        // 2) Unconditional IMDS & IPv6 fe80::/10 drop EVEN WHEN allow_private_ips=true & default=Allow!
        let permissive = compile_slot_policy(
            &NetworkPolicy {
                default_egress: NetworkAction::Allow,
                allow_private_ips: true,
                ..NetworkPolicy::default()
            },
            sandbox_ip,
            host_ip,
            None,
            None,
        )
        .unwrap();
        map.insert(ifindex, permissive);
        let imds_pkt = build_ipv4_frame(sandbox_ip, Ipv4Addr::new(169, 254, 169, 254), 6, 80, 0x02);
        let imds_sub = build_ipv4_frame(sandbox_ip, Ipv4Addr::new(169, 254, 0, 1), 17, 53, 0);
        let v6_ll = build_ipv6_frame([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let v6_pub = build_ipv6_frame([0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &imds_pkt, &map),
            TCX_DROP
        );
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &imds_sub, &map),
            TCX_DROP
        );
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &v6_ll, &map),
            TCX_DROP
        );
        // Non-link-local IPv6 AND public IPv4 with `rule_count == 0` follow `default_egress_allow == 1`
        // (proving the `jle_imm(rule_count, idx, lbl_check_default)` loop termination guard works and
        // never falls through into zeroed `0.0.0.0/0 DENY` rule slots!).
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &v6_pub, &map),
            TCX_PASS
        );
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, Ipv4Addr::new(198, 51, 100, 77), 6, 443, 0x02),
                &map
            ),
            TCX_PASS
        );

        // 3) Install strict policy and test anti-spoofing, ARP, proxy, DNS, DirectTcp ACK, private IPs, rules.
        map.insert(ifindex, compiled);
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &build_arp_frame(), &map),
            TCX_PASS
        );
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &v6_pub, &map),
            TCX_DROP
        );
        // Truncated frames fail closed.
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &[0_u8; 10], &map),
            TCX_DROP
        );
        // Anti-spoofing blocks forged source IP.
        let spoofed = build_ipv4_frame(
            Ipv4Addr::new(10, 200, 0, 99),
            Ipv4Addr::new(203, 0, 113, 10),
            6,
            443,
            0x02,
        );
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &spoofed, &map),
            TCX_DROP
        );
        // Host egress proxy TCP port allowed; non-proxy TCP SYN to host dropped.
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, host_ip, 6, 18443, 0x02),
                &map
            ),
            TCX_PASS
        );
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, host_ip, 6, 22, 0x02),
                &map
            ),
            TCX_DROP
        );
        // Host DNS UDP & TCP port 53 allowed.
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, host_ip, 17, 53, 0),
                &map
            ),
            TCX_PASS
        );
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, host_ip, 6, 53, 0x02),
                &map
            ),
            TCX_PASS
        );
        // Established DirectTcp ACK reply (ACK=0x10, SYN=0) to host allowed; SYN+ACK (0x12) dropped.
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, host_ip, 6, 45678, 0x10),
                &map
            ),
            TCX_PASS
        );
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, host_ip, 6, 45678, 0x12),
                &map
            ),
            TCX_DROP
        );
        // Private RFC1918 / loopback / CGNAT dropped when allow_private_ips=false.
        for priv_ip in [
            Ipv4Addr::new(10, 1, 2, 3),
            Ipv4Addr::new(172, 16, 5, 6),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(100, 64, 1, 2),
        ] {
            assert_eq!(
                eval_tc_program(
                    &prog_in,
                    map_fd,
                    ifindex,
                    &build_ipv4_frame(sandbox_ip, priv_ip, 6, 443, 0x02),
                    &map
                ),
                TCX_DROP
            );
        }
        // Ordered L3/L4 rules: 8.8.8.8:443 explicitly denied, 8.8.8.4:443 allowed, 8.8.8.4:439 & :446 denied.
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, Ipv4Addr::new(8, 8, 8, 8), 6, 443, 0x02),
                &map
            ),
            TCX_DROP
        );
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, Ipv4Addr::new(8, 8, 8, 4), 6, 443, 0x02),
                &map
            ),
            TCX_PASS
        );
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, Ipv4Addr::new(8, 8, 8, 4), 6, 439, 0x02),
                &map
            ),
            TCX_DROP
        );
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, Ipv4Addr::new(8, 8, 8, 4), 6, 446, 0x02),
                &map
            ),
            TCX_DROP
        );
        // Single-port UDP (port_end == 0 => exact match on port_start=53).
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, Ipv4Addr::new(1, 1, 1, 1), 17, 53, 0),
                &map
            ),
            TCX_PASS
        );
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, Ipv4Addr::new(1, 1, 1, 1), 17, 54, 0),
                &map
            ),
            TCX_DROP
        );
        // ICMP rule + `any` rule.
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, Ipv4Addr::new(9, 9, 9, 9), 1, 0, 0),
                &map
            ),
            TCX_PASS
        );
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &pub_pkt, &map),
            TCX_PASS
        );
        // Unmatched public IP hits default deny.
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, Ipv4Addr::new(198, 51, 100, 1), 6, 443, 0x02),
                &map
            ),
            TCX_DROP
        );
        // Unfenced host->sandbox egress passes.
        assert_eq!(
            eval_tc_program(&prog_eg, map_fd, ifindex, &pub_pkt, &map),
            TCX_PASS
        );

        // 4) ATOMIC O(1) FENCE: flipping `fenced = 1` drops ALL ingress, egress, ARP, proxy, and ACK!
        map.insert(ifindex, compiled.with_fenced(true));
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &pub_pkt, &map),
            TCX_DROP
        );
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &build_arp_frame(), &map),
            TCX_DROP
        );
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, host_ip, 6, 18443, 0x02),
                &map
            ),
            TCX_DROP
        );
        assert_eq!(
            eval_tc_program(&prog_eg, map_fd, ifindex, &pub_pkt, &map),
            TCX_DROP
        );

        // 5) Exact MAX_EBPF_SLOT_RULES (16) compiles and matches slot 15; 17 fails cleanly.
        policy.rules = (0..MAX_EBPF_SLOT_RULES)
            .map(|i| NetworkRule {
                direction: NetworkDirection::Egress,
                action: NetworkAction::Allow,
                cidr: format!("203.0.113.{i}/32"),
                port_start: 443,
                port_end: 443,
                protocol: "tcp".to_owned(),
            })
            .collect();
        let compiled_16 =
            compile_slot_policy(&policy, sandbox_ip, host_ip, None, None).expect("16 rules ok");
        assert_eq!(compiled_16.rule_count, 16);
        map.insert(ifindex, compiled_16);
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, Ipv4Addr::new(203, 0, 113, 15), 6, 443, 0x02),
                &map
            ),
            TCX_PASS
        );
        // Protocol mismatch (UDP to TCP-only rule) falls through to default deny.
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(sandbox_ip, Ipv4Addr::new(203, 0, 113, 15), 17, 443, 0),
                &map
            ),
            TCX_DROP
        );
        // Short IPv4 (no L4 header) and IPv4 with options (`IHL == 6`) skip L4 cleanly.
        let mut short_v4 =
            build_ipv4_frame(sandbox_ip, Ipv4Addr::new(203, 0, 113, 15), 6, 443, 0x02);
        short_v4.truncate(34);
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &short_v4, &map),
            TCX_DROP
        );
        let mut ihl6_v4 =
            build_ipv4_frame(sandbox_ip, Ipv4Addr::new(203, 0, 113, 15), 6, 443, 0x02);
        ihl6_v4[14] = 0x46;
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &ihl6_v4, &map),
            TCX_DROP
        );
        // Short IPv6 (< 54 bytes) fails closed.
        let mut short_v6 = v6_pub.clone();
        short_v6.truncate(40);
        assert_eq!(
            eval_tc_program(&prog_in, map_fd, ifindex, &short_v6, &map),
            TCX_DROP
        );

        // 17th rule exceeds inline cap and returns TooManyRules for seamless nftables fallback.
        policy.rules.push(NetworkRule {
            direction: NetworkDirection::Egress,
            action: NetworkAction::Allow,
            cidr: "203.0.113.99/32".to_owned(),
            port_start: 443,
            port_end: 443,
            protocol: "tcp".to_owned(),
        });
        assert_eq!(
            compile_slot_policy(&policy, sandbox_ip, host_ip, None, None),
            Err(EbpfCompileError::TooManyRules {
                count: MAX_EBPF_SLOT_RULES + 1,
                max: MAX_EBPF_SLOT_RULES,
            })
        );
        // Invalid rule (port_start > port_end) fails validation.
        let invalid_policy = NetworkPolicy {
            rules: vec![NetworkRule {
                direction: NetworkDirection::Egress,
                action: NetworkAction::Allow,
                cidr: "203.0.113.1/32".to_owned(),
                port_start: 500,
                port_end: 400,
                protocol: "tcp".to_owned(),
            }],
            ..NetworkPolicy::default()
        };
        assert!(matches!(
            compile_slot_policy(&invalid_policy, sandbox_ip, host_ip, None, None),
            Err(EbpfCompileError::InvalidRule(_))
        ));
        // Exact single-port (`port_end == 0`) direct struct check + `sandbox_ip_ne == 0` check.
        let mut single_port_pol = compiled;
        single_port_pol.sandbox_ip_ne = 0;
        single_port_pol.host_ip_ne = 0;
        single_port_pol.rules[2].port_end = 0;
        map.insert(ifindex, single_port_pol);
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(
                    Ipv4Addr::new(10, 200, 0, 99),
                    Ipv4Addr::new(1, 1, 1, 1),
                    17,
                    53,
                    0
                ),
                &map
            ),
            TCX_PASS
        );
        assert_eq!(
            eval_tc_program(
                &prog_in,
                map_fd,
                ifindex,
                &build_ipv4_frame(
                    Ipv4Addr::new(10, 200, 0, 99),
                    Ipv4Addr::new(1, 1, 1, 1),
                    17,
                    54,
                    0
                ),
                &map
            ),
            TCX_DROP
        );
    }

    #[test]
    fn dry_run_plane_tracks_attach_policy_fence_unfence_reset_and_detach() {
        let plane = EbpfFirewallPlane::new_dry_run(FirewallBackendMode::EbpfTc);
        assert_eq!(plane.mode(), FirewallBackendMode::EbpfTc);
        assert!(plane.is_ebpf_active());
        assert!(format!("{plane:?}").contains("EbpfFirewallPlane"));
        assert_eq!(
            plane.capabilities().selected_mode,
            FirewallBackendMode::EbpfTc
        );

        plane.ensure_interface_attached("mbxc1h").unwrap();
        assert_eq!(plane.cached_policy("mbxc1h").unwrap().fenced, 1);

        let applied = plane
            .apply_slot_policy(
                "mbxc1h",
                &NetworkPolicy::default(),
                Ipv4Addr::new(10, 200, 0, 6),
                Ipv4Addr::new(10, 200, 0, 5),
                Some(18443),
                Some(53),
            )
            .unwrap();
        assert_eq!(applied.fenced, 0);
        assert_eq!(plane.cached_policy("mbxc1h").unwrap().proxy_port, 18443);

        assert!(EbpfFirewallPlane::kernel_link_matches_ifindex(Some(7), 7));
        assert!(!EbpfFirewallPlane::kernel_link_matches_ifindex(Some(7), 8));
        assert!(!EbpfFirewallPlane::kernel_link_matches_ifindex(None, 7));
        assert_eq!(crate::loader::prog_load_verifier_log_config(false), (0, 0));
        assert_eq!(
            crate::loader::prog_load_verifier_log_config(true),
            (1, 256 * 1024)
        );

        assert!(plane.try_fence_interface("mbxc1h"));
        assert_eq!(plane.cached_policy("mbxc1h").unwrap().fenced, 1);

        assert!(plane.try_unfence_interface("mbxc1h"));
        assert_eq!(plane.cached_policy("mbxc1h").unwrap().fenced, 0);

        assert!(plane.try_reset_interface_fail_closed("mbxc1h"));
        assert_eq!(plane.cached_policy("mbxc1h").unwrap().fenced, 1);

        let stats = plane.stats();
        assert_eq!(stats.attached_interfaces, 1);
        assert_eq!(stats.policy_updates, 1);
        assert_eq!(stats.fence_updates, 1);
        assert_eq!(stats.unfence_updates, 1);
        assert_eq!(stats.release_resets, 1);

        plane.detach_interface("mbxc1h");
        assert!(plane.cached_policy("mbxc1h").is_none());
        assert_eq!(plane.stats().attached_interfaces, 0);
        // Resetting a detached interface is a safe no-op.
        plane.reset_interface_fail_closed("mbxc1h").unwrap();
        assert_eq!(plane.stats().release_resets, 1);

        // Nftables-mode plane is a clean no-op for eBPF operations.
        let nft_plane = EbpfFirewallPlane::new_dry_run(FirewallBackendMode::Nftables);
        assert!(!nft_plane.is_ebpf_active());
        nft_plane.ensure_interface_attached("mbxc2h").unwrap();
        assert!(nft_plane.cached_policy("mbxc2h").is_none());
        let nft_compiled = nft_plane
            .apply_slot_policy(
                "mbxc2h",
                &NetworkPolicy::default(),
                Ipv4Addr::new(10, 200, 0, 6),
                Ipv4Addr::new(10, 200, 0, 5),
                None,
                None,
            )
            .unwrap();
        assert_eq!(nft_compiled.fenced, 0);
        assert!(nft_plane.cached_policy("mbxc2h").is_none());
        assert!(!nft_plane.try_fence_interface("mbxc2h"));
        assert!(!nft_plane.try_unfence_interface("mbxc2h"));
        assert!(!nft_plane.try_reset_interface_fail_closed("mbxc2h"));
        nft_plane.fence_interface("mbxc2h").unwrap();
        nft_plane.unfence_interface("mbxc2h").unwrap();
        nft_plane.reset_interface_fail_closed("mbxc2h").unwrap();
        assert_eq!(nft_plane.stats().policy_updates, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires Linux 6.6+ kernel, BTF, CAP_BPF + CAP_NET_ADMIN"]
    #[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
    fn linux_ebpf_tcx_live_verify_imds_atomic_fence_and_500_ops_sec_p99() {
        use std::process::Command;
        use std::time::Instant;

        let caps = super::probe_ebpf_firewall_capabilities();
        assert_eq!(
            caps.selected_mode,
            FirewallBackendMode::EbpfTc,
            "host must support Linux 6.6+ eBPF TCX: {caps:?}"
        );

        let plane = EbpfFirewallPlane::new_auto("t105");
        assert!(
            plane.is_ebpf_active(),
            "eBPF TCX program must pass Linux kernel verifier: {:?}",
            plane.capabilities()
        );

        // Create a real throwaway Linux veth pair (`mbx105h` <-> `mbx105c` in netns `mbx_t105`).
        let ns = format!("mbx_t105_{}", std::process::id());
        let hveth = format!("mbxt{}h", std::process::id() % 9999);
        let cveth = format!("mbxt{}c", std::process::id() % 9999);
        let _ = Command::new("ip").args(["link", "del", &hveth]).status();
        let _ = Command::new("ip").args(["netns", "del", &ns]).status();

        assert!(
            Command::new("ip")
                .args(["netns", "add", &ns])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("ip")
                .args([
                    "link", "add", &hveth, "type", "veth", "peer", "name", &cveth, "netns", &ns,
                ])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("ip")
                .args(["addr", "add", "10.209.0.1/30", "dev", &hveth])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("ip")
                .args(["link", "set", &hveth, "up"])
                .status()
                .unwrap()
                .success()
        );

        // Attach TCX ingress + egress links and measure 600 O(1) BPF HashMap update ops
        // (attach policy -> fence -> unfence -> reset x 150 cycles) for P99 < 100 us!
        plane
            .ensure_interface_attached(&hveth)
            .expect("attach BPF TCX ingress/egress links to real host veth");

        let kernel_pol = plane
            .lookup_kernel_policy(&hveth)
            .expect("lookup kernel map")
            .expect("fenced entry must exist in kernel BPF HashMap");
        assert_eq!(kernel_pol.fenced, 1);

        let policy = NetworkPolicy {
            default_egress: NetworkAction::Allow,
            allow_private_ips: true,
            ..NetworkPolicy::default()
        };
        let sandbox_ip = Ipv4Addr::new(10, 209, 0, 2);
        let host_ip = Ipv4Addr::new(10, 209, 0, 1);

        let mut latencies_ns: Vec<u128> = Vec::with_capacity(600);
        for _ in 0..150 {
            let t0 = Instant::now();
            plane
                .apply_slot_policy(&hveth, &policy, sandbox_ip, host_ip, Some(18443), Some(53))
                .expect("apply policy");
            latencies_ns.push(t0.elapsed().as_nanos());

            let t1 = Instant::now();
            plane.fence_interface(&hveth).expect("fence");
            latencies_ns.push(t1.elapsed().as_nanos());

            let t2 = Instant::now();
            plane.unfence_interface(&hveth).expect("unfence");
            latencies_ns.push(t2.elapsed().as_nanos());

            let t3 = Instant::now();
            plane.reset_interface_fail_closed(&hveth).expect("reset");
            latencies_ns.push(t3.elapsed().as_nanos());
        }
        latencies_ns.sort_unstable();
        let p50_us = latencies_ns[latencies_ns.len() / 2] as f64 / 1000.0;
        let p99_us = latencies_ns[(latencies_ns.len() * 99) / 100] as f64 / 1000.0;
        println!(
            "ABLATION_METRIC ebpf_tcx_map_ops={} p50_us={p50_us:.2} p99_us={p99_us:.2}",
            latencies_ns.len()
        );
        assert!(
            p99_us < 100.0,
            "O(1) BPF HashMap update P99 must be < 100 us, got {p99_us:.2} us"
        );

        // Verify live dataplane packet enforcement with UDP listener on host veth!
        assert!(
            Command::new("ip")
                .args(["-n", &ns, "addr", "add", "10.209.0.2/30", "dev", &cveth])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("ip")
                .args(["-n", &ns, "link", "set", &cveth, "up"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("ip")
                .args([
                    "-n",
                    &ns,
                    "route",
                    "add",
                    "default",
                    "via",
                    "10.209.0.1",
                    "dev",
                    &cveth
                ])
                .status()
                .unwrap()
                .success()
        );

        let sock = std::net::UdpSocket::bind("10.209.0.1:0").expect("bind host UDP");
        let port = sock.local_addr().unwrap().port();
        sock.set_read_timeout(Some(std::time::Duration::from_millis(250)))
            .unwrap();

        // 1) Unfenced with allow_private_ips=true & default=Allow -> packet MUST arrive!
        plane
            .apply_slot_policy(&hveth, &policy, sandbox_ip, host_ip, None, None)
            .expect("unfence allow");
        let send_cmd = format!(
            "python3 -c \"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'hello-ebpf',('10.209.0.1',{port}))\""
        );
        assert!(
            Command::new("ip")
                .args(["netns", "exec", &ns, "sh", "-c", &send_cmd])
                .status()
                .unwrap()
                .success()
        );
        let mut buf = [0_u8; 64];
        let (n, _) = sock
            .recv_from(&mut buf)
            .expect("unfenced UDP must pass TCX");
        assert_eq!(&buf[..n], b"hello-ebpf");

        // 2) Flip `fenced = 1` via O(1) BPF HashMap update -> packet MUST be dropped!
        plane.fence_interface(&hveth).expect("atomic fence");
        assert!(
            Command::new("ip")
                .args(["netns", "exec", &ns, "sh", "-c", &send_cmd])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            sock.recv_from(&mut buf).is_err(),
            "fenced=1 MUST drop packet immediately in kernel TCX"
        );

        // 3) Unfence -> packet MUST pass again!
        plane.unfence_interface(&hveth).expect("atomic unfence");
        assert!(
            Command::new("ip")
                .args(["netns", "exec", &ns, "sh", "-c", &send_cmd])
                .status()
                .unwrap()
                .success()
        );
        let (n2, _) = sock
            .recv_from(&mut buf)
            .expect("unfenced UDP must pass again");
        assert_eq!(&buf[..n2], b"hello-ebpf");

        plane.detach_interface(&hveth);
        let _ = Command::new("ip").args(["link", "del", &hveth]).status();
        let _ = Command::new("ip").args(["netns", "del", &ns]).status();
    }
}
