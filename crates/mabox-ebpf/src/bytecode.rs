//! Pure Sans-I/O eBPF ISA bytecode emitter for static `BPF_PROG_TYPE_SCHED_CLS`
//! (`TCX`) sandbox firewall enforcement and atomic O(1) egress fencing (Issue #105).
//!
//! Emits loop-free, verifier-safe eBPF DAG bytecode with ZERO external C/LLVM
//! toolchain dependencies. Every emitted instruction and branch target is
//! deterministically verified on Linux, macOS, and Windows via the portable
//! [`eval_tc_program`] reference interpreter in tests as well as the real Linux
//! kernel eBPF verifier in hardware tests.

use std::net::Ipv4Addr;

use crate::abi::{
    BPF_FUNC_MAP_LOOKUP_ELEM, BPF_PSEUDO_MAP_FD, BpfInsn, MAX_EBPF_SLOT_RULES, SKB_OFF_DATA,
    SKB_OFF_DATA_END, SKB_OFF_IFINDEX, TCX_DROP, TCX_PASS, ipv4_prefix_mask_ne, ipv4_to_ne_word,
};

// Precomputed Linux UAPI eBPF instruction opcodes (`include/uapi/linux/bpf_common.h`, `bpf.h`).
const OP_LD_IMM64: u8 = 0x18; // BPF_LD | BPF_DW | BPF_IMM
const OP_LDX_MEM_W: u8 = 0x61; // BPF_LDX | BPF_MEM | BPF_W
const OP_LDX_MEM_H: u8 = 0x69; // BPF_LDX | BPF_MEM | BPF_H
const OP_LDX_MEM_B: u8 = 0x71; // BPF_LDX | BPF_MEM | BPF_B
const OP_STX_MEM_W: u8 = 0x63; // BPF_STX | BPF_MEM | BPF_W
const OP_STX_MEM_H: u8 = 0x6b; // BPF_STX | BPF_MEM | BPF_H
const OP_STX_MEM_B: u8 = 0x73; // BPF_STX | BPF_MEM | BPF_B
const OP_MOV64_REG: u8 = 0xbf; // BPF_ALU64 | BPF_MOV | BPF_X
const OP_MOV64_IMM: u8 = 0xb7; // BPF_ALU64 | BPF_MOV | BPF_K
const OP_ADD64_IMM: u8 = 0x07; // BPF_ALU64 | BPF_ADD | BPF_K
const OP_AND32_IMM: u8 = 0x54; // BPF_ALU | BPF_AND | BPF_K
const OP_AND32_REG: u8 = 0x5c; // BPF_ALU | BPF_AND | BPF_X
const OP_END_TO_BE: u8 = 0xdc; // BPF_ALU | BPF_END | BPF_TO_BE
const OP_JA: u8 = 0x05; // BPF_JMP | BPF_JA
const OP_JEQ_IMM: u8 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const OP_JNE_IMM: u8 = 0x55; // BPF_JMP | BPF_JNE | BPF_K
const OP_JLE_IMM: u8 = 0xb5; // BPF_JMP | BPF_JLE | BPF_K
const OP_JEQ_REG: u8 = 0x1d; // BPF_JMP | BPF_JEQ | BPF_X
const OP_JNE_REG: u8 = 0x5d; // BPF_JMP | BPF_JNE | BPF_X
const OP_JGT_REG: u8 = 0x2d; // BPF_JMP | BPF_JGT | BPF_X
const OP_JLT_REG: u8 = 0xad; // BPF_JMP | BPF_JLT | BPF_X
const OP_CALL: u8 = 0x85; // BPF_JMP | BPF_CALL
const OP_EXIT: u8 = 0x95; // BPF_JMP | BPF_EXIT

#[cfg(test)]
const BPF_LD: u8 = 0x00;
#[cfg(test)]
const BPF_LDX: u8 = 0x01;
#[cfg(test)]
const BPF_STX: u8 = 0x03;
#[cfg(test)]
const BPF_ALU: u8 = 0x04;
#[cfg(test)]
const BPF_JMP: u8 = 0x05;
#[cfg(test)]
const BPF_ALU64: u8 = 0x07;
#[cfg(test)]
const BPF_W: u8 = 0x00;
#[cfg(test)]
const BPF_H: u8 = 0x08;
#[cfg(test)]
const BPF_B: u8 = 0x10;
#[cfg(test)]
const BPF_DW: u8 = 0x18;
#[cfg(test)]
const BPF_IMM: u8 = 0x00;
#[cfg(test)]
const BPF_MEM: u8 = 0x60;
#[cfg(test)]
const BPF_K: u8 = 0x00;
#[cfg(test)]
const BPF_X: u8 = 0x08;
#[cfg(test)]
const BPF_ADD: u8 = 0x00;
#[cfg(test)]
const BPF_AND: u8 = 0x50;
#[cfg(test)]
const BPF_MOV: u8 = 0xb0;
#[cfg(test)]
const BPF_END: u8 = 0xd0;
#[cfg(test)]
const BPF_TO_BE: u8 = 0x08;
#[cfg(test)]
const BPF_JA: u8 = 0x00;
#[cfg(test)]
const BPF_JEQ: u8 = 0x10;
#[cfg(test)]
const BPF_JGT: u8 = 0x20;
#[cfg(test)]
const BPF_JNE: u8 = 0x50;
#[cfg(test)]
const BPF_JLT: u8 = 0xa0;
#[cfg(test)]
const BPF_JLE: u8 = 0xb0;
#[cfg(test)]
const BPF_CALL: u8 = 0x80;
#[cfg(test)]
const BPF_EXIT: u8 = 0x90;

// Ethernet types in native-endian word order matching `*(u16 *)(pkt + 12)`.
const ETH_P_IPV4_NE: i32 = u16::from_ne_bytes([0x08, 0x00]) as i32;
const ETH_P_ARP_NE: i32 = u16::from_ne_bytes([0x08, 0x06]) as i32;
const ETH_P_IPV6_NE: i32 = u16::from_ne_bytes([0x86, 0xdd]) as i32;

// Unconditional cloud IMDS (`169.254.0.0/16`) & IPv6 link-local (`fe80::/10`) constants.
const IMDS_MASK_NE: i32 = ipv4_prefix_mask_ne(16).cast_signed();
const IMDS_NET_NE: i32 = ipv4_to_ne_word(Ipv4Addr::new(169, 254, 0, 0)).cast_signed();
const IPV6_LINK_LOCAL_MASK_NE: i32 = u16::from_ne_bytes([0xff, 0xc0]) as i32;
const IPV6_LINK_LOCAL_NET_NE: i32 = u16::from_ne_bytes([0xfe, 0x80]) as i32;

// Private / non-routable IPv4 ranges blocked whenever `allow_private_ips == 0`.
const PRIVATE_IPV4_CIDRS: [(i32, i32); 5] = [
    (
        ipv4_to_ne_word(Ipv4Addr::new(10, 0, 0, 0)).cast_signed(),
        ipv4_prefix_mask_ne(8).cast_signed(),
    ),
    (
        ipv4_to_ne_word(Ipv4Addr::new(172, 16, 0, 0)).cast_signed(),
        ipv4_prefix_mask_ne(12).cast_signed(),
    ),
    (
        ipv4_to_ne_word(Ipv4Addr::new(192, 168, 0, 0)).cast_signed(),
        ipv4_prefix_mask_ne(16).cast_signed(),
    ),
    (
        ipv4_to_ne_word(Ipv4Addr::new(127, 0, 0, 0)).cast_signed(),
        ipv4_prefix_mask_ne(8).cast_signed(),
    ),
    (
        ipv4_to_ne_word(Ipv4Addr::new(100, 64, 0, 0)).cast_signed(),
        ipv4_prefix_mask_ne(10).cast_signed(),
    ),
];

// `EbpfSlotPolicy` field byte offsets (checked by compile-time assertions).
const POL_OFF_FENCED: i16 = 0;
const POL_OFF_DEFAULT_ALLOW: i16 = 1;
const POL_OFF_ALLOW_PRIVATE: i16 = 2;
const POL_OFF_RULE_COUNT: i16 = 3;
const POL_OFF_SANDBOX_IP: i16 = 4;
const POL_OFF_HOST_IP: i16 = 8;
const POL_OFF_PROXY_PORT: i16 = 12;
const POL_OFF_DNS_PORT: i16 = 14;
const POL_OFF_RULES_BASE: i16 = 16;
const RULE_STRIDE: i16 = 16;

// Frame-pointer stack slots (`r10 - N`).
const STACK_OFF_IFINDEX: i16 = -4;
const STACK_OFF_DPORT: i16 = -8;
const STACK_OFF_TCP_FLAGS: i16 = -6;

struct BpfAssembler {
    insns: Vec<BpfInsn>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, usize)>,
}

impl BpfAssembler {
    fn new() -> Self {
        Self {
            insns: Vec::with_capacity(420),
            labels: Vec::new(),
            fixups: Vec::new(),
        }
    }

    fn new_label(&mut self) -> usize {
        let id = self.labels.len();
        self.labels.push(None);
        id
    }

    fn bind_label(&mut self, label: usize) {
        self.labels[label] = Some(self.insns.len());
    }

    fn emit(&mut self, insn: BpfInsn) {
        self.insns.push(insn);
    }

    fn emit_jmp(&mut self, code: u8, dst: u8, src: u8, imm: i32, label: usize) {
        let idx = self.insns.len();
        self.insns.push(BpfInsn::new(code, dst, src, 0, imm));
        self.fixups.push((idx, label));
    }

    fn finish(mut self) -> Vec<BpfInsn> {
        for (idx, label) in self.fixups {
            if let Some(target) = self.labels[label] {
                let delta =
                    i16::try_from(target.cast_signed() - idx.cast_signed() - 1).unwrap_or(0);
                self.insns[idx].off = delta;
            }
        }
        self.insns
    }

    fn mov64_reg(&mut self, dst: u8, src: u8) {
        self.emit(BpfInsn::new(OP_MOV64_REG, dst, src, 0, 0));
    }

    fn mov64_imm(&mut self, dst: u8, imm: i32) {
        self.emit(BpfInsn::new(OP_MOV64_IMM, dst, 0, 0, imm));
    }

    fn add64_imm(&mut self, dst: u8, imm: i32) {
        self.emit(BpfInsn::new(OP_ADD64_IMM, dst, 0, 0, imm));
    }

    fn and32_imm(&mut self, dst: u8, imm: i32) {
        self.emit(BpfInsn::new(OP_AND32_IMM, dst, 0, 0, imm));
    }

    fn and32_reg(&mut self, dst: u8, src: u8) {
        self.emit(BpfInsn::new(OP_AND32_REG, dst, src, 0, 0));
    }

    fn bswap16_from_be(&mut self, dst: u8) {
        self.emit(BpfInsn::new(OP_END_TO_BE, dst, 0, 0, 16));
    }

    fn ldx_mem(&mut self, op: u8, dst: u8, src: u8, off: i16) {
        self.emit(BpfInsn::new(op, dst, src, off, 0));
    }

    fn stx_mem(&mut self, op: u8, dst: u8, src: u8, off: i16) {
        self.emit(BpfInsn::new(op, dst, src, off, 0));
    }

    fn ld_map_fd(&mut self, dst: u8, map_fd: i32) {
        self.emit(BpfInsn::new(OP_LD_IMM64, dst, BPF_PSEUDO_MAP_FD, 0, map_fd));
        self.emit(BpfInsn::new(0, 0, 0, 0, 0));
    }

    fn call_helper(&mut self, func_id: i32) {
        self.emit(BpfInsn::new(OP_CALL, 0, 0, 0, func_id));
    }

    fn ja(&mut self, label: usize) {
        self.emit_jmp(OP_JA, 0, 0, 0, label);
    }

    fn jeq_imm(&mut self, dst: u8, imm: i32, label: usize) {
        self.emit_jmp(OP_JEQ_IMM, dst, 0, imm, label);
    }

    fn jne_imm(&mut self, dst: u8, imm: i32, label: usize) {
        self.emit_jmp(OP_JNE_IMM, dst, 0, imm, label);
    }

    fn jle_imm(&mut self, dst: u8, imm: i32, label: usize) {
        self.emit_jmp(OP_JLE_IMM, dst, 0, imm, label);
    }

    fn jeq_reg(&mut self, dst: u8, src: u8, label: usize) {
        self.emit_jmp(OP_JEQ_REG, dst, src, 0, label);
    }

    fn jne_reg(&mut self, dst: u8, src: u8, label: usize) {
        self.emit_jmp(OP_JNE_REG, dst, src, 0, label);
    }

    fn jgt_reg(&mut self, dst: u8, src: u8, label: usize) {
        self.emit_jmp(OP_JGT_REG, dst, src, 0, label);
    }

    fn jlt_reg(&mut self, dst: u8, src: u8, label: usize) {
        self.emit_jmp(OP_JLT_REG, dst, src, 0, label);
    }

    fn exit(&mut self) {
        self.emit(BpfInsn::new(OP_EXIT, 0, 0, 0, 0));
    }
}

/// Emits the immutable host-veth `BPF_TCX_INGRESS` (`sandbox -> host`) firewall
/// program referencing `slot_policy_map_fd`.
///
/// Enforces in strict order:
/// 1. Unconditional cloud IMDS (`169.254.0.0/16`) & IPv6 link-local (`fe80::/10`)
///    drop before and regardless of any policy map state.
/// 2. O(1) `BPF_MAP_TYPE_HASH` lookup keyed by `skb->ifindex` (missing => fail-closed drop).
/// 3. Atomic O(1) egress fence (`policy.fenced != 0` => immediate drop of all traffic).
/// 4. ARP pass (when unfenced), anti-spoofing (`saddr == sandbox_ip`), host proxy/DNS
///    & established host->sandbox `DirectTcp` ACK pass.
/// 5. Private/RFC1918/loopback/CGNAT drop when `!allow_private_ips`.
/// 6. Loop-free ordered L3/L4 egress rule matching (`0..MAX_EBPF_SLOT_RULES`).
/// 7. `default_egress_allow` fallback verdict.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn build_tc_ingress_firewall_prog(slot_policy_map_fd: i32) -> Vec<BpfInsn> {
    let mut a = BpfAssembler::new();
    let lbl_drop = a.new_label();
    let lbl_pass = a.new_label();
    let lbl_check_ipv6_imds = a.new_label();
    let lbl_map_lookup = a.new_label();
    let lbl_not_ipv4 = a.new_label();
    let lbl_after_antispoof = a.new_label();
    let lbl_skip_l4 = a.new_label();
    let lbl_after_host_bypass = a.new_label();
    let lbl_check_host_dns = a.new_label();
    let lbl_check_host_dns_port = a.new_label();
    let lbl_check_host_ack = a.new_label();
    let lbl_check_rules = a.new_label();
    let lbl_check_default = a.new_label();

    // Save ctx (`struct __sk_buff *`) into callee-saved `r6`.
    a.mov64_reg(6, 1);

    // 1) UNCONDITIONAL IMDS & IPv6 LINK-LOCAL DROP (before map lookup).
    a.ldx_mem(OP_LDX_MEM_W, 2, 6, SKB_OFF_DATA);
    a.ldx_mem(OP_LDX_MEM_W, 3, 6, SKB_OFF_DATA_END);
    a.mov64_reg(4, 2);
    a.add64_imm(4, 14);
    a.jgt_reg(4, 3, lbl_drop);

    a.ldx_mem(OP_LDX_MEM_H, 1, 2, 12);
    a.jne_imm(1, ETH_P_IPV4_NE, lbl_check_ipv6_imds);
    a.mov64_reg(4, 2);
    a.add64_imm(4, 34);
    a.jgt_reg(4, 3, lbl_drop);
    a.ldx_mem(OP_LDX_MEM_W, 4, 2, 30);
    a.and32_imm(4, IMDS_MASK_NE);
    a.jeq_imm(4, IMDS_NET_NE, lbl_drop);
    a.ja(lbl_map_lookup);

    a.bind_label(lbl_check_ipv6_imds);
    a.jne_imm(1, ETH_P_IPV6_NE, lbl_map_lookup);
    a.mov64_reg(4, 2);
    a.add64_imm(4, 54);
    a.jgt_reg(4, 3, lbl_drop);
    a.ldx_mem(OP_LDX_MEM_H, 4, 2, 38);
    a.and32_imm(4, IPV6_LINK_LOCAL_MASK_NE);
    a.jeq_imm(4, IPV6_LINK_LOCAL_NET_NE, lbl_drop);

    // 2) O(1) BPF_MAP_TYPE_HASH lookup by `skb->ifindex` (fail-closed if absent).
    a.bind_label(lbl_map_lookup);
    a.ldx_mem(OP_LDX_MEM_W, 1, 6, SKB_OFF_IFINDEX);
    a.stx_mem(OP_STX_MEM_W, 10, 1, STACK_OFF_IFINDEX);
    a.ld_map_fd(1, slot_policy_map_fd);
    a.mov64_reg(2, 10);
    a.add64_imm(2, i32::from(STACK_OFF_IFINDEX));
    a.call_helper(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jeq_imm(0, 0, lbl_drop);
    a.mov64_reg(7, 0);

    // 3) ATOMIC O(1) FAIL-CLOSED EGRESS FENCE (`policy->fenced != 0` => immediate drop).
    a.ldx_mem(OP_LDX_MEM_B, 1, 7, POL_OFF_FENCED);
    a.jne_imm(1, 0, lbl_drop);

    // 4) Reload packet bounds after helper call.
    a.ldx_mem(OP_LDX_MEM_W, 2, 6, SKB_OFF_DATA);
    a.ldx_mem(OP_LDX_MEM_W, 3, 6, SKB_OFF_DATA_END);
    a.mov64_reg(4, 2);
    a.add64_imm(4, 14);
    a.jgt_reg(4, 3, lbl_drop);

    a.ldx_mem(OP_LDX_MEM_H, 1, 2, 12);
    a.jeq_imm(1, ETH_P_ARP_NE, lbl_pass);
    a.jne_imm(1, ETH_P_IPV4_NE, lbl_not_ipv4);

    // IPv4 bounds check (14 eth + 20 IPv4 = 34).
    a.mov64_reg(4, 2);
    a.add64_imm(4, 34);
    a.jgt_reg(4, 3, lbl_drop);

    // Anti-spoofing: if `sandbox_ip_ne != 0`, require `saddr == sandbox_ip_ne`.
    a.ldx_mem(OP_LDX_MEM_W, 4, 7, POL_OFF_SANDBOX_IP);
    a.jeq_imm(4, 0, lbl_after_antispoof);
    a.ldx_mem(OP_LDX_MEM_W, 5, 2, 26);
    a.jne_reg(5, 4, lbl_drop);
    a.bind_label(lbl_after_antispoof);

    // Cache `daddr` (`r8`) and IPv4 `protocol` (`r9`), zero stack L4 scratch (`fp - 8`).
    a.ldx_mem(OP_LDX_MEM_W, 8, 2, 30);
    a.ldx_mem(OP_LDX_MEM_B, 9, 2, 23);
    a.mov64_imm(1, 0);
    a.stx_mem(OP_STX_MEM_W, 10, 1, STACK_OFF_DPORT);

    // Parse TCP/UDP `dport` (host byte order) and TCP flags when `IHL == 5`.
    a.ldx_mem(OP_LDX_MEM_B, 1, 2, 14);
    a.and32_imm(1, 0x0f);
    a.jne_imm(1, 5, lbl_skip_l4);
    let lbl_parse_l4 = a.new_label();
    a.jeq_imm(9, 6, lbl_parse_l4);
    a.jne_imm(9, 17, lbl_skip_l4);
    a.bind_label(lbl_parse_l4);
    a.mov64_reg(4, 2);
    a.add64_imm(4, 38);
    a.jgt_reg(4, 3, lbl_skip_l4);
    a.ldx_mem(OP_LDX_MEM_H, 1, 2, 36);
    a.bswap16_from_be(1);
    a.stx_mem(OP_STX_MEM_H, 10, 1, STACK_OFF_DPORT);
    a.jne_imm(9, 6, lbl_skip_l4);
    a.mov64_reg(4, 2);
    a.add64_imm(4, 48);
    a.jgt_reg(4, 3, lbl_skip_l4);
    a.ldx_mem(OP_LDX_MEM_B, 1, 2, 47);
    a.stx_mem(OP_STX_MEM_B, 10, 1, STACK_OFF_TCP_FLAGS);
    a.bind_label(lbl_skip_l4);

    // 5) Host gateway bypasses (egress proxy TCP, host DNS UDP/TCP, established DirectTcp ACK).
    a.ldx_mem(OP_LDX_MEM_W, 4, 7, POL_OFF_HOST_IP);
    a.jeq_imm(4, 0, lbl_after_host_bypass);
    a.jne_reg(8, 4, lbl_after_host_bypass);
    a.ldx_mem(OP_LDX_MEM_H, 5, 10, STACK_OFF_DPORT);

    // Host proxy port (TCP only).
    a.ldx_mem(OP_LDX_MEM_H, 1, 7, POL_OFF_PROXY_PORT);
    a.jeq_imm(1, 0, lbl_check_host_dns);
    a.jne_imm(9, 6, lbl_check_host_dns);
    a.jeq_reg(5, 1, lbl_pass);

    // Host DNS port (UDP or TCP).
    a.bind_label(lbl_check_host_dns);
    a.ldx_mem(OP_LDX_MEM_H, 1, 7, POL_OFF_DNS_PORT);
    a.jeq_imm(1, 0, lbl_check_host_ack);
    a.jeq_imm(9, 17, lbl_check_host_dns_port);
    a.jne_imm(9, 6, lbl_check_host_ack);
    a.bind_label(lbl_check_host_dns_port);
    a.jeq_reg(5, 1, lbl_pass);

    // Established TCP reply to host (`ACK` set, `SYN` clear) for host -> sandbox DirectTcp.
    a.bind_label(lbl_check_host_ack);
    a.jne_imm(9, 6, lbl_after_host_bypass);
    a.ldx_mem(OP_LDX_MEM_B, 1, 10, STACK_OFF_TCP_FLAGS);
    a.and32_imm(1, 0x12);
    a.jeq_imm(1, 0x10, lbl_pass);
    a.bind_label(lbl_after_host_bypass);

    // 6) Private / RFC1918 / loopback / CGNAT drop when `allow_private_ips == 0`.
    a.ldx_mem(OP_LDX_MEM_B, 1, 7, POL_OFF_ALLOW_PRIVATE);
    a.jne_imm(1, 0, lbl_check_rules);
    for (net_ne, mask_ne) in PRIVATE_IPV4_CIDRS {
        a.mov64_reg(1, 8);
        a.and32_imm(1, mask_ne);
        a.jeq_imm(1, net_ne, lbl_drop);
    }

    // 7) Loop-free unrolled L3/L4 rule matching (`0..MAX_EBPF_SLOT_RULES`).
    a.bind_label(lbl_check_rules);
    a.ldx_mem(OP_LDX_MEM_B, 0, 7, POL_OFF_RULE_COUNT);
    a.ldx_mem(OP_LDX_MEM_H, 5, 10, STACK_OFF_DPORT);

    for idx in 0..MAX_EBPF_SLOT_RULES {
        let lbl_next_rule = a.new_label();
        let lbl_rule_action = a.new_label();
        let lbl_check_port_end = a.new_label();
        let idx_i32 = i32::try_from(idx).unwrap_or(0);
        let base = POL_OFF_RULES_BASE + i16::try_from(idx).unwrap_or(0) * RULE_STRIDE;

        a.jle_imm(0, idx_i32, lbl_check_default);

        // CIDR match: `(daddr & rule.mask_ne) == rule.network_ne`.
        a.ldx_mem(OP_LDX_MEM_W, 1, 7, base + 4);
        a.mov64_reg(2, 8);
        a.and32_reg(2, 1);
        a.ldx_mem(OP_LDX_MEM_W, 3, 7, base);
        a.jne_reg(2, 3, lbl_next_rule);

        // Protocol match (`0` = any).
        a.ldx_mem(OP_LDX_MEM_B, 1, 7, base + 12);
        a.jeq_imm(1, 0, lbl_rule_action);
        a.jne_reg(1, 9, lbl_next_rule);

        // Port range match (`port_start == 0` => any port; `port_end == 0` => exact `port_start`).
        a.ldx_mem(OP_LDX_MEM_H, 2, 7, base + 8);
        a.jeq_imm(2, 0, lbl_rule_action);
        a.jlt_reg(5, 2, lbl_next_rule);
        a.ldx_mem(OP_LDX_MEM_H, 3, 7, base + 10);
        a.jne_imm(3, 0, lbl_check_port_end);
        a.jne_reg(5, 2, lbl_next_rule);
        a.ja(lbl_rule_action);
        a.bind_label(lbl_check_port_end);
        a.jgt_reg(5, 3, lbl_next_rule);

        // Apply matched rule verdict (`1` = allow, `0` = deny).
        a.bind_label(lbl_rule_action);
        a.ldx_mem(OP_LDX_MEM_B, 1, 7, base + 13);
        a.jne_imm(1, 0, lbl_pass);
        a.ja(lbl_drop);

        a.bind_label(lbl_next_rule);
    }

    // 8) Default egress policy verdict (also used for non-link-local IPv6).
    a.bind_label(lbl_not_ipv4);
    a.bind_label(lbl_check_default);
    a.ldx_mem(OP_LDX_MEM_B, 1, 7, POL_OFF_DEFAULT_ALLOW);
    a.jne_imm(1, 0, lbl_pass);

    a.bind_label(lbl_drop);
    a.mov64_imm(0, TCX_DROP);
    a.exit();

    a.bind_label(lbl_pass);
    a.mov64_imm(0, TCX_PASS);
    a.exit();

    a.finish()
}

/// Emits the tiny immutable host-veth `BPF_TCX_EGRESS` (`host -> sandbox`) fence
/// program sharing `slot_policy_map_fd`.
///
/// Drops every packet destined for a slot whose map entry is missing or has
/// `fenced != 0`, ensuring a single `BPF_MAP_UPDATE_ELEM` achieves atomic
/// bidirectional fail-closed fencing.
#[must_use]
pub fn build_tc_egress_fence_prog(slot_policy_map_fd: i32) -> Vec<BpfInsn> {
    let mut a = BpfAssembler::new();
    let lbl_drop = a.new_label();

    a.ldx_mem(OP_LDX_MEM_W, 1, 1, SKB_OFF_IFINDEX);
    a.stx_mem(OP_STX_MEM_W, 10, 1, STACK_OFF_IFINDEX);
    a.ld_map_fd(1, slot_policy_map_fd);
    a.mov64_reg(2, 10);
    a.add64_imm(2, i32::from(STACK_OFF_IFINDEX));
    a.call_helper(BPF_FUNC_MAP_LOOKUP_ELEM);
    a.jeq_imm(0, 0, lbl_drop);
    a.ldx_mem(OP_LDX_MEM_B, 1, 0, POL_OFF_FENCED);
    a.jne_imm(1, 0, lbl_drop);
    a.mov64_imm(0, TCX_PASS);
    a.exit();

    a.bind_label(lbl_drop);
    a.mov64_imm(0, TCX_DROP);
    a.exit();

    a.finish()
}

#[cfg(test)]
pub(crate) mod test_vm {
    use std::collections::BTreeMap;

    use super::{
        BPF_ADD, BPF_ALU, BPF_ALU64, BPF_AND, BPF_B, BPF_CALL, BPF_DW, BPF_END, BPF_EXIT, BPF_H,
        BPF_IMM, BPF_JA, BPF_JEQ, BPF_JGT, BPF_JLE, BPF_JLT, BPF_JMP, BPF_JNE, BPF_K, BPF_LD,
        BPF_LDX, BPF_MEM, BPF_MOV, BPF_PSEUDO_MAP_FD, BPF_STX, BPF_TO_BE, BPF_W, BPF_X,
    };
    use crate::abi::{
        BPF_FUNC_MAP_LOOKUP_ELEM, BpfInsn, EbpfSlotPolicy, SKB_OFF_DATA, SKB_OFF_DATA_END,
        SKB_OFF_IFINDEX,
    };

    const ADDR_CTX: u64 = 0x1000_0000;
    const ADDR_PKT: u64 = 0x2000_0000;
    const ADDR_STACK_BASE: u64 = 0x3000_0000;
    const STACK_SIZE: usize = 512;
    const ADDR_MAP_VAL: u64 = 0x4000_0000;

    fn policy_to_bytes(p: &EbpfSlotPolicy) -> Vec<u8> {
        let mut out = Vec::with_capacity(std::mem::size_of::<EbpfSlotPolicy>());
        out.push(p.fenced);
        out.push(p.default_egress_allow);
        out.push(p.allow_private_ips);
        out.push(p.rule_count);
        out.extend_from_slice(&p.sandbox_ip_ne.to_ne_bytes());
        out.extend_from_slice(&p.host_ip_ne.to_ne_bytes());
        out.extend_from_slice(&p.proxy_port.to_ne_bytes());
        out.extend_from_slice(&p.dns_port.to_ne_bytes());
        for r in &p.rules {
            out.extend_from_slice(&r.network_ne.to_ne_bytes());
            out.extend_from_slice(&r.mask_ne.to_ne_bytes());
            out.extend_from_slice(&r.port_start.to_ne_bytes());
            out.extend_from_slice(&r.port_end.to_ne_bytes());
            out.push(r.proto);
            out.push(r.action);
            out.extend_from_slice(&r.reserved.to_ne_bytes());
        }
        assert_eq!(out.len(), std::mem::size_of::<EbpfSlotPolicy>());
        out
    }

    #[allow(clippy::too_many_lines, clippy::cast_possible_truncation)]
    pub(crate) fn eval_tc_program(
        prog: &[BpfInsn],
        expected_map_fd: i32,
        ifindex: u32,
        packet: &[u8],
        map: &BTreeMap<u32, EbpfSlotPolicy>,
    ) -> i32 {
        let mut regs = [0_u64; 11];
        regs[1] = ADDR_CTX;
        regs[10] = ADDR_STACK_BASE + STACK_SIZE as u64;
        let mut stack = [0_u8; STACK_SIZE];
        let mut active_val: Option<Vec<u8>> = None;

        let read_mem =
            |addr: u64, size: usize, stack: &[u8], active_val: &Option<Vec<u8>>| -> u64 {
                let slice = if (ADDR_CTX..ADDR_CTX + 128).contains(&addr) {
                    let off = (addr - ADDR_CTX) as i16;
                    assert_eq!(size, 4, "ctx reads must be 32-bit");
                    return match off {
                        SKB_OFF_IFINDEX => u64::from(ifindex),
                        SKB_OFF_DATA => ADDR_PKT,
                        SKB_OFF_DATA_END => ADDR_PKT + packet.len() as u64,
                        other => panic!("unexpected ctx read offset {other}"),
                    };
                } else if addr >= ADDR_PKT && addr + size as u64 <= ADDR_PKT + packet.len() as u64 {
                    let off = (addr - ADDR_PKT) as usize;
                    &packet[off..off + size]
                } else if addr >= ADDR_STACK_BASE
                    && addr + size as u64 <= ADDR_STACK_BASE + STACK_SIZE as u64
                {
                    let off = (addr - ADDR_STACK_BASE) as usize;
                    &stack[off..off + size]
                } else if let Some(val) = active_val
                    && addr >= ADDR_MAP_VAL
                    && addr + size as u64 <= ADDR_MAP_VAL + val.len() as u64
                {
                    let off = (addr - ADDR_MAP_VAL) as usize;
                    &val[off..off + size]
                } else {
                    panic!("out-of-bounds eBPF load addr=0x{addr:x} size={size}");
                };
                match size {
                    1 => u64::from(slice[0]),
                    2 => u64::from(u16::from_ne_bytes(slice.try_into().unwrap())),
                    4 => u64::from(u32::from_ne_bytes(slice.try_into().unwrap())),
                    8 => u64::from_ne_bytes(slice.try_into().unwrap()),
                    _ => unreachable!(),
                }
            };

        let mut pc: usize = 0;
        let mut steps: usize = 0;
        while pc < prog.len() {
            steps += 1;
            assert!(steps < 10_000, "eBPF program exceeded step bound");
            let insn = prog[pc];
            let dst = usize::from(insn.dst_reg());
            let src = usize::from(insn.src_reg());
            pc += 1;

            match insn.code {
                c if c == (BPF_LD | BPF_DW | BPF_IMM) => {
                    assert_eq!(insn.src_reg(), BPF_PSEUDO_MAP_FD);
                    assert_eq!(insn.imm, expected_map_fd);
                    regs[dst] = u64::from(insn.imm.cast_unsigned());
                    pc += 1; // skip 2nd slot of LD_IMM64
                }
                c if c == (BPF_LDX | BPF_MEM | BPF_B) => {
                    let addr = regs[src].wrapping_add(i64::from(insn.off).cast_unsigned());
                    regs[dst] = read_mem(addr, 1, &stack, &active_val);
                }
                c if c == (BPF_LDX | BPF_MEM | BPF_H) => {
                    let addr = regs[src].wrapping_add(i64::from(insn.off).cast_unsigned());
                    regs[dst] = read_mem(addr, 2, &stack, &active_val);
                }
                c if c == (BPF_LDX | BPF_MEM | BPF_W) => {
                    let addr = regs[src].wrapping_add(i64::from(insn.off).cast_unsigned());
                    regs[dst] = read_mem(addr, 4, &stack, &active_val);
                }
                c if c == (BPF_STX | BPF_MEM | BPF_B) => {
                    let addr = regs[dst].wrapping_add(i64::from(insn.off).cast_unsigned());
                    let off = (addr - ADDR_STACK_BASE) as usize;
                    stack[off] = (regs[src] & 0xff) as u8;
                }
                c if c == (BPF_STX | BPF_MEM | BPF_H) => {
                    let addr = regs[dst].wrapping_add(i64::from(insn.off).cast_unsigned());
                    let off = (addr - ADDR_STACK_BASE) as usize;
                    stack[off..off + 2]
                        .copy_from_slice(&((regs[src] & 0xffff) as u16).to_ne_bytes());
                }
                c if c == (BPF_STX | BPF_MEM | BPF_W) => {
                    let addr = regs[dst].wrapping_add(i64::from(insn.off).cast_unsigned());
                    let off = (addr - ADDR_STACK_BASE) as usize;
                    stack[off..off + 4].copy_from_slice(&(regs[src] as u32).to_ne_bytes());
                }
                c if c == (BPF_ALU64 | BPF_MOV | BPF_X) => regs[dst] = regs[src],
                c if c == (BPF_ALU64 | BPF_MOV | BPF_K) => {
                    regs[dst] = i64::from(insn.imm).cast_unsigned();
                }
                c if c == (BPF_ALU64 | BPF_ADD | BPF_K) => {
                    regs[dst] = regs[dst].wrapping_add(i64::from(insn.imm).cast_unsigned());
                }
                c if c == (BPF_ALU | BPF_AND | BPF_K) => {
                    regs[dst] = u64::from((regs[dst] as u32) & insn.imm.cast_unsigned());
                }
                c if c == (BPF_ALU | BPF_AND | BPF_X) => {
                    regs[dst] = u64::from((regs[dst] as u32) & (regs[src] as u32));
                }
                c if c == (BPF_ALU | BPF_END | BPF_TO_BE) => {
                    assert_eq!(insn.imm, 16);
                    regs[dst] = u64::from((regs[dst] as u16).to_be());
                }
                c if c == (BPF_JMP | BPF_JA) => {
                    pc = (pc.cast_signed() + isize::from(insn.off)).cast_unsigned();
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    if regs[dst] == i64::from(insn.imm).cast_unsigned() {
                        pc = (pc.cast_signed() + isize::from(insn.off)).cast_unsigned();
                    }
                }
                c if c == (BPF_JMP | BPF_JNE | BPF_K) => {
                    if regs[dst] != i64::from(insn.imm).cast_unsigned() {
                        pc = (pc.cast_signed() + isize::from(insn.off)).cast_unsigned();
                    }
                }
                c if c == (BPF_JMP | BPF_JLE | BPF_K) => {
                    if regs[dst] <= i64::from(insn.imm).cast_unsigned() {
                        pc = (pc.cast_signed() + isize::from(insn.off)).cast_unsigned();
                    }
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_X) => {
                    if regs[dst] == regs[src] {
                        pc = (pc.cast_signed() + isize::from(insn.off)).cast_unsigned();
                    }
                }
                c if c == (BPF_JMP | BPF_JNE | BPF_X) => {
                    if regs[dst] != regs[src] {
                        pc = (pc.cast_signed() + isize::from(insn.off)).cast_unsigned();
                    }
                }
                c if c == (BPF_JMP | BPF_JGT | BPF_X) => {
                    if regs[dst] > regs[src] {
                        pc = (pc.cast_signed() + isize::from(insn.off)).cast_unsigned();
                    }
                }
                c if c == (BPF_JMP | BPF_JLT | BPF_X) => {
                    if regs[dst] < regs[src] {
                        pc = (pc.cast_signed() + isize::from(insn.off)).cast_unsigned();
                    }
                }
                c if c == (BPF_JMP | BPF_CALL) => {
                    assert_eq!(insn.imm, BPF_FUNC_MAP_LOOKUP_ELEM);
                    assert_eq!(regs[1], u64::from(expected_map_fd.cast_unsigned()));
                    let key_off = (regs[2] - ADDR_STACK_BASE) as usize;
                    let key = u32::from_ne_bytes(stack[key_off..key_off + 4].try_into().unwrap());
                    if let Some(pol) = map.get(&key) {
                        active_val = Some(policy_to_bytes(pol));
                        regs[0] = ADDR_MAP_VAL;
                    } else {
                        active_val = None;
                        regs[0] = 0;
                    }
                    // Clobber caller-saved r1..=r5 matching kernel eBPF ABI!
                    for r in &mut regs[1..=5] {
                        *r = 0xDEAD_BEEF_DEAD_BEEF;
                    }
                }
                c if c == (BPF_JMP | BPF_EXIT) => {
                    return regs[0] as i32;
                }
                other => panic!("unsupported eBPF opcode 0x{other:02x}"),
            }
        }
        panic!("eBPF program fell off end without BPF_EXIT");
    }
}
