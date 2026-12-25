//! Linux `bpf(2)` syscall loader & `TCX` (`BPF_LINK_CREATE`) attachment plane
//! with O(1) `BPF_MAP_UPDATE_ELEM` slot policy/fence updates (Issue #105).
//!
//! All `unsafe` kernel syscall wrappers live strictly inside `#[cfg(target_os = "linux")]`
//! with `#![deny(unsafe_op_in_unsafe_fn)]`, keeping `mabox-node` 100% `unsafe_code = "forbid"`.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use mabox_control::NetworkPolicy;

use crate::abi::{
    EbpfFirewallCapabilities, EbpfSlotPolicy, FirewallBackendMode, compile_slot_policy,
    probe_ebpf_firewall_capabilities,
};

/// Live telemetry counters for an [`EbpfFirewallPlane`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EbpfFirewallStats {
    pub backend_mode: FirewallBackendMode,
    pub attached_interfaces: usize,
    pub policy_updates: u64,
    pub fence_updates: u64,
    pub unfence_updates: u64,
    pub release_resets: u64,
}

/// Returns `(log_level, log_buf_bytes)` for `bpf(BPF_PROG_LOAD)`:
/// - fast path (`diagnostic_retry = false`): `(0, 0)` so the Linux kernel
///   verifier never fails a valid program with `-ENOSPC` due to a truncated
///   verbose log buffer;
/// - diagnostic retry (`diagnostic_retry = true`): `(1, 256 * 1024)` to capture
///   the verifier rejection trace only after the fast-path load failed.
#[must_use]
pub const fn prog_load_verifier_log_config(diagnostic_retry: bool) -> (u32, usize) {
    if diagnostic_retry {
        (1, 256 * 1024)
    } else {
        (0, 0)
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux_bpf {
    use std::ffi::CString;
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::ptr;

    use crate::abi::{
        BPF_ANY, BPF_LINK_CREATE, BPF_MAP_CREATE, BPF_MAP_DELETE_ELEM, BPF_MAP_TYPE_HASH,
        BPF_MAP_UPDATE_ELEM, BPF_PROG_LOAD, BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_EGRESS,
        BPF_TCX_INGRESS, BpfInsn, DEFAULT_EBPF_MAP_MAX_ENTRIES, EbpfSlotPolicy,
    };
    use crate::bytecode::{build_tc_egress_fence_prog, build_tc_ingress_firewall_prog};

    /// Subset of Linux `union bpf_attr` sized generously (144 bytes) to cover
    /// `map_create`, `map_elem`, `prog_load`, and `link_create` (`tcx`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfAttrRaw([u8; 144]);

    impl Default for BpfAttrRaw {
        fn default() -> Self {
            Self([0_u8; 144])
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct BpfAttrMapCreate {
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        map_flags: u32,
        inner_map_fd: u32,
        numa_node: u32,
        map_name: [u8; 16],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct BpfAttrMapElem {
        map_fd: u32,
        _pad: u32,
        key: u64,
        value_or_next_key: u64,
        flags: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct BpfAttrProgLoad {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct BpfAttrLinkCreateTcx {
        prog_fd: u32,
        target_ifindex: u32,
        attach_type: u32,
        flags: u32,
        relative_fd: u32,
        _pad: u32,
        expected_revision: u64,
    }

    #[cfg_attr(mutants, mutants::skip)]
    fn sys_bpf<T: Copy>(cmd: u32, attr: &T) -> io::Result<i32> {
        let mut raw = BpfAttrRaw::default();
        let attr_len = size_of::<T>();
        assert!(attr_len <= size_of::<BpfAttrRaw>());
        // SAFETY: `attr` is a valid `#[repr(C)]` prefix of `union bpf_attr` and
        // `raw` is zero-initialized with size `>= attr_len`.
        unsafe {
            ptr::copy_nonoverlapping(
                ptr::from_ref(attr).cast::<u8>(),
                raw.0.as_mut_ptr(),
                attr_len,
            );
            let rc = libc::syscall(
                libc::SYS_bpf,
                cmd,
                raw.0.as_ptr().cast::<libc::c_void>(),
                attr_len,
            );
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else {
                i32::try_from(rc).map_err(|_| io::Error::other("bpf syscall fd overflow"))
            }
        }
    }

    #[cfg_attr(mutants, mutants::skip)]
    fn copy_bpf_name(name: &str) -> [u8; 16] {
        let mut out = [0_u8; 16];
        let bytes = name.as_bytes();
        let len = bytes.len().min(15);
        out[..len].copy_from_slice(&bytes[..len]);
        out
    }

    #[cfg_attr(mutants, mutants::skip)]
    fn load_sched_cls_prog(
        name: &str,
        insns: &[BpfInsn],
        expected_attach_type: u32,
    ) -> Result<OwnedFd, String> {
        let license = b"Apache-2.0\0";
        let insn_cnt = u32::try_from(insns.len()).map_err(|_| "eBPF prog too large".to_owned())?;
        let prog_name = copy_bpf_name(name);
        let (fast_log_level, _) = super::prog_load_verifier_log_config(false);
        let fast_attr = BpfAttrProgLoad {
            prog_type: BPF_PROG_TYPE_SCHED_CLS,
            insn_cnt,
            insns: insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            log_level: fast_log_level,
            log_size: 0,
            log_buf: 0,
            kern_version: 0,
            prog_flags: 0,
            prog_name,
            prog_ifindex: 0,
            expected_attach_type,
        };
        match sys_bpf(BPF_PROG_LOAD, &fast_attr) {
            Ok(fd) => {
                // SAFETY: `sys_bpf(BPF_PROG_LOAD)` returned a freshly allocated fd.
                Ok(unsafe { OwnedFd::from_raw_fd(fd) })
            }
            Err(err) => {
                let (diag_log_level, diag_buf_len) = super::prog_load_verifier_log_config(true);
                let mut log_buf = vec![0_u8; diag_buf_len];
                let diag_attr = BpfAttrProgLoad {
                    log_level: diag_log_level,
                    log_size: u32::try_from(log_buf.len()).unwrap_or(0),
                    log_buf: log_buf.as_mut_ptr() as u64,
                    ..fast_attr
                };
                let _ = sys_bpf(BPF_PROG_LOAD, &diag_attr);
                let nul = log_buf
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(log_buf.len());
                let verifier_log = String::from_utf8_lossy(&log_buf[..nul]);
                Err(format!(
                    "bpf(BPF_PROG_LOAD, {name}) failed: {err}; verifier={verifier_log}"
                ))
            }
        }
    }

    /// Resolves a Linux host network interface name (e.g. `"mbxc1h"`) to its
    /// kernel `ifindex` via `if_nametoindex(3)`.
    #[cfg_attr(mutants, mutants::skip)]
    pub(super) fn resolve_ifindex(iface: &str) -> Result<u32, String> {
        let c_iface = CString::new(iface).map_err(|_| format!("invalid iface name: {iface}"))?;
        // SAFETY: `c_iface` is a valid NUL-terminated C string.
        let idx = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
        if idx == 0 {
            Err(format!(
                "if_nametoindex({iface}) failed: {}",
                io::Error::last_os_error()
            ))
        } else {
            Ok(idx)
        }
    }

    /// Holds live kernel BPF objects for one host firewall plane:
    /// one `BPF_MAP_TYPE_HASH` + two immutable `BPF_PROG_TYPE_SCHED_CLS` programs.
    #[allow(clippy::struct_field_names)]
    pub(super) struct KernelEbpfPlane {
        policy_map_fd: OwnedFd,
        ingress_prog_fd: OwnedFd,
        egress_prog_fd: OwnedFd,
    }

    /// Holds the two kernel `BPF_LINK` file descriptors (`TCX_INGRESS` + `TCX_EGRESS`)
    /// attached to one host veth interface. Dropping this struct cleanly detaches both.
    pub(super) struct AttachedTcxLinks {
        pub(super) ifindex: u32,
        _ingress_link: OwnedFd,
        _egress_link: OwnedFd,
    }

    impl KernelEbpfPlane {
        #[cfg_attr(mutants, mutants::skip)]
        pub(super) fn load(label: &str) -> Result<Self, String> {
            let map_attr = BpfAttrMapCreate {
                map_type: BPF_MAP_TYPE_HASH,
                key_size: u32::try_from(size_of::<u32>()).unwrap_or(4),
                value_size: u32::try_from(size_of::<EbpfSlotPolicy>()).unwrap_or(272),
                max_entries: DEFAULT_EBPF_MAP_MAX_ENTRIES,
                map_flags: 0,
                inner_map_fd: 0,
                numa_node: 0,
                map_name: copy_bpf_name(&format!("mbx_{label}_pol")),
            };
            let raw_map_fd = sys_bpf(BPF_MAP_CREATE, &map_attr)
                .map_err(|err| format!("bpf(BPF_MAP_CREATE) failed: {err}"))?;
            // SAFETY: `BPF_MAP_CREATE` returned a fresh fd.
            let policy_map_fd = unsafe { OwnedFd::from_raw_fd(raw_map_fd) };

            let ingress_insns = build_tc_ingress_firewall_prog(policy_map_fd.as_raw_fd());
            let ingress_prog_fd =
                load_sched_cls_prog(&format!("mbx_{label}_in"), &ingress_insns, BPF_TCX_INGRESS)?;

            let egress_insns = build_tc_egress_fence_prog(policy_map_fd.as_raw_fd());
            let egress_prog_fd =
                load_sched_cls_prog(&format!("mbx_{label}_eg"), &egress_insns, BPF_TCX_EGRESS)?;

            Ok(Self {
                policy_map_fd,
                ingress_prog_fd,
                egress_prog_fd,
            })
        }

        #[cfg_attr(mutants, mutants::skip)]
        pub(super) fn attach_ifindex(&self, ifindex: u32) -> Result<AttachedTcxLinks, String> {
            // Install fail-closed fenced entry BEFORE attaching TCX links so no
            // packet can ever observe an uninitialized map entry.
            self.update_policy(ifindex, &EbpfSlotPolicy::fenced_default())?;

            let in_attr = BpfAttrLinkCreateTcx {
                prog_fd: u32::try_from(self.ingress_prog_fd.as_raw_fd()).unwrap_or(0),
                target_ifindex: ifindex,
                attach_type: BPF_TCX_INGRESS,
                flags: 0,
                relative_fd: 0,
                _pad: 0,
                expected_revision: 0,
            };
            let in_fd = sys_bpf(BPF_LINK_CREATE, &in_attr).map_err(|err| {
                format!("bpf(BPF_LINK_CREATE, BPF_TCX_INGRESS, ifindex={ifindex}) failed: {err}")
            })?;
            // SAFETY: `BPF_LINK_CREATE` returned a valid link fd.
            let ingress_link = unsafe { OwnedFd::from_raw_fd(in_fd) };

            let eg_attr = BpfAttrLinkCreateTcx {
                prog_fd: u32::try_from(self.egress_prog_fd.as_raw_fd()).unwrap_or(0),
                target_ifindex: ifindex,
                attach_type: BPF_TCX_EGRESS,
                flags: 0,
                relative_fd: 0,
                _pad: 0,
                expected_revision: 0,
            };
            let eg_fd = sys_bpf(BPF_LINK_CREATE, &eg_attr).map_err(|err| {
                format!("bpf(BPF_LINK_CREATE, BPF_TCX_EGRESS, ifindex={ifindex}) failed: {err}")
            })?;
            // SAFETY: `BPF_LINK_CREATE` returned a valid link fd.
            let egress_link = unsafe { OwnedFd::from_raw_fd(eg_fd) };

            Ok(AttachedTcxLinks {
                ifindex,
                _ingress_link: ingress_link,
                _egress_link: egress_link,
            })
        }

        #[cfg_attr(mutants, mutants::skip)]
        pub(super) fn update_policy(
            &self,
            ifindex: u32,
            policy: &EbpfSlotPolicy,
        ) -> Result<(), String> {
            let attr = BpfAttrMapElem {
                map_fd: u32::try_from(self.policy_map_fd.as_raw_fd()).unwrap_or(0),
                _pad: 0,
                key: ptr::from_ref(&ifindex) as u64,
                value_or_next_key: ptr::from_ref(policy) as u64,
                flags: BPF_ANY,
            };
            sys_bpf(BPF_MAP_UPDATE_ELEM, &attr)
                .map(|_| ())
                .map_err(|err| format!("bpf(BPF_MAP_UPDATE_ELEM, ifindex={ifindex}) failed: {err}"))
        }

        #[cfg_attr(mutants, mutants::skip)]
        pub(super) fn delete_policy(&self, ifindex: u32) -> Result<(), String> {
            let attr = BpfAttrMapElem {
                map_fd: u32::try_from(self.policy_map_fd.as_raw_fd()).unwrap_or(0),
                _pad: 0,
                key: ptr::from_ref(&ifindex) as u64,
                value_or_next_key: 0,
                flags: 0,
            };
            // Suppress `ENOENT` when deleting an already-absent map key.
            match sys_bpf(BPF_MAP_DELETE_ELEM, &attr) {
                Ok(_) => Ok(()),
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(()),
                Err(err) => Err(format!(
                    "bpf(BPF_MAP_DELETE_ELEM, ifindex={ifindex}) failed: {err}"
                )),
            }
        }

        #[cfg_attr(mutants, mutants::skip)]
        pub(super) fn lookup_policy(&self, ifindex: u32) -> Result<Option<EbpfSlotPolicy>, String> {
            // SAFETY: `EbpfSlotPolicy` is plain-old-data `#[repr(C)]`.
            let mut value: EbpfSlotPolicy = unsafe { zeroed() };
            let attr = BpfAttrMapElem {
                map_fd: u32::try_from(self.policy_map_fd.as_raw_fd()).unwrap_or(0),
                _pad: 0,
                key: ptr::from_ref(&ifindex) as u64,
                value_or_next_key: ptr::from_mut(&mut value) as u64,
                flags: 0,
            };
            match sys_bpf(crate::abi::BPF_MAP_LOOKUP_ELEM, &attr) {
                Ok(_) => Ok(Some(value)),
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(None),
                Err(err) => Err(format!(
                    "bpf(BPF_MAP_LOOKUP_ELEM, ifindex={ifindex}) failed: {err}"
                )),
            }
        }
    }
}

struct AttachedSlotRecord {
    policy: EbpfSlotPolicy,
    #[cfg(target_os = "linux")]
    links: Option<linux_bpf::AttachedTcxLinks>,
}

/// Host-wide static eBPF `TCX` firewall plane for a `mabox-node` network slot pool.
///
/// Auto-negotiates [`FirewallBackendMode::EbpfTc`] on Linux 6.6+ with BTF and
/// `CAP_NET_ADMIN` + `CAP_BPF`/`CAP_SYS_ADMIN`, loading the immutable `TCX`
/// ingress/egress programs once at startup. Falls back transparently to
/// [`FirewallBackendMode::Nftables`] on older kernels, unprivileged hosts,
/// non-Linux platforms, or when `MABOX_EBPF_FIREWALL_DISABLE=1`.
pub struct EbpfFirewallPlane {
    capabilities: EbpfFirewallCapabilities,
    #[cfg(target_os = "linux")]
    kernel: Option<linux_bpf::KernelEbpfPlane>,
    slots: Mutex<BTreeMap<String, AttachedSlotRecord>>,
    policy_updates: AtomicU64,
    fence_updates: AtomicU64,
    unfence_updates: AtomicU64,
    release_resets: AtomicU64,
}

impl std::fmt::Debug for EbpfFirewallPlane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EbpfFirewallPlane")
            .field("mode", &self.capabilities.selected_mode)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl EbpfFirewallPlane {
    /// Auto-probes host capabilities and, when supported on Linux 6.6+, loads
    /// the static eBPF `TCX` programs + `BPF_MAP_TYPE_HASH` once.
    ///
    /// Never fails startup: if loading fails for any kernel/LSM/policy reason,
    /// gracefully downgrades to [`FirewallBackendMode::Nftables`].
    #[cfg_attr(mutants, mutants::skip)]
    #[must_use]
    pub fn new_auto(label: &str) -> Self {
        #[allow(unused_mut)]
        let mut capabilities = probe_ebpf_firewall_capabilities();
        #[cfg(target_os = "linux")]
        let kernel = if capabilities.selected_mode == FirewallBackendMode::EbpfTc {
            match linux_bpf::KernelEbpfPlane::load(label) {
                Ok(plane) => Some(plane),
                Err(err) => {
                    tracing::warn!(
                        label,
                        error = %err,
                        "eBPF TCX program load failed; transparently falling back to nftables"
                    );
                    capabilities.selected_mode = FirewallBackendMode::Nftables;
                    capabilities.detail = format!("eBPF load fallback to nftables: {err}");
                    None
                }
            }
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let _ = label;

        Self {
            capabilities,
            #[cfg(target_os = "linux")]
            kernel,
            slots: Mutex::new(BTreeMap::new()),
            policy_updates: AtomicU64::new(0),
            fence_updates: AtomicU64::new(0),
            unfence_updates: AtomicU64::new(0),
            release_resets: AtomicU64::new(0),
        }
    }

    /// Creates an in-memory dry-run plane modeling O(1) BPF `HashMap` policy &
    /// fence updates without invoking privileged Linux `bpf(2)` syscalls.
    #[must_use]
    pub fn new_dry_run(mode: FirewallBackendMode) -> Self {
        Self {
            capabilities: EbpfFirewallCapabilities {
                selected_mode: mode,
                detail: format!("dry-run ({})", mode.as_str()),
            },
            #[cfg(target_os = "linux")]
            kernel: None,
            slots: Mutex::new(BTreeMap::new()),
            policy_updates: AtomicU64::new(0),
            fence_updates: AtomicU64::new(0),
            unfence_updates: AtomicU64::new(0),
            release_resets: AtomicU64::new(0),
        }
    }

    /// Returns the active negotiated [`FirewallBackendMode`].
    #[must_use]
    pub const fn mode(&self) -> FirewallBackendMode {
        self.capabilities.selected_mode
    }

    /// Returns `true` when eBPF `TCX` enforcement is active.
    #[must_use]
    pub fn is_ebpf_active(&self) -> bool {
        self.capabilities.selected_mode == FirewallBackendMode::EbpfTc
    }

    /// Returns the full host capability probe report.
    #[must_use]
    pub const fn capabilities(&self) -> &EbpfFirewallCapabilities {
        &self.capabilities
    }

    /// Returns live O(1) BPF map update & attachment telemetry.
    #[must_use]
    pub fn stats(&self) -> EbpfFirewallStats {
        let attached_interfaces = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        EbpfFirewallStats {
            backend_mode: self.capabilities.selected_mode,
            attached_interfaces,
            policy_updates: self.policy_updates.load(Ordering::Relaxed),
            fence_updates: self.fence_updates.load(Ordering::Relaxed),
            unfence_updates: self.unfence_updates.load(Ordering::Relaxed),
            release_resets: self.release_resets.load(Ordering::Relaxed),
        }
    }

    /// Returns the last installed [`EbpfSlotPolicy`] for `iface`, if attached.
    #[must_use]
    pub fn cached_policy(&self, iface: &str) -> Option<EbpfSlotPolicy> {
        self.slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(iface)
            .map(|r| r.policy)
    }

    /// Pure helper checking whether an existing kernel `TCX` link matches `ifindex`.
    #[cfg(any(target_os = "linux", test))]
    #[must_use]
    pub(crate) const fn kernel_link_matches_ifindex(existing: Option<u32>, current: u32) -> bool {
        matches!(existing, Some(idx) if idx == current)
    }

    #[cfg(target_os = "linux")]
    #[cfg_attr(mutants, mutants::skip)]
    fn ensure_kernel_interface_attached(
        &self,
        kernel: &linux_bpf::KernelEbpfPlane,
        iface: &str,
    ) -> Result<(), String> {
        let ifindex = linux_bpf::resolve_ifindex(iface)?;
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let existing_ifindex = slots
            .get(iface)
            .and_then(|rec| rec.links.as_ref().map(|l| l.ifindex));
        if Self::kernel_link_matches_ifindex(existing_ifindex, ifindex) {
            return Ok(());
        }
        let links = kernel.attach_ifindex(ifindex)?;
        slots.insert(
            iface.to_owned(),
            AttachedSlotRecord {
                policy: EbpfSlotPolicy::fenced_default(),
                links: Some(links),
            },
        );
        Ok(())
    }

    /// Attaches the immutable `TCX_INGRESS` + `TCX_EGRESS` BPF links to `iface`
    /// once and installs a fail-closed `fenced = 1` map entry.
    ///
    /// Idempotent if `iface` is already attached with matching `ifindex`.
    ///
    /// # Errors
    ///
    /// Returns an error if `iface` cannot be resolved or `BPF_LINK_CREATE` fails.
    pub fn ensure_interface_attached(&self, iface: &str) -> Result<(), String> {
        if !self.is_ebpf_active() {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if let Some(kernel) = &self.kernel {
            return self.ensure_kernel_interface_attached(kernel, iface);
        }

        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots
            .entry(iface.to_owned())
            .or_insert_with(|| AttachedSlotRecord {
                policy: EbpfSlotPolicy::fenced_default(),
                #[cfg(target_os = "linux")]
                links: None,
            });
        Ok(())
    }

    /// Applies `policy` to `iface` via a single O(1) `BPF_MAP_UPDATE_ELEM`
    /// syscall (`fenced = 0`), attaching `TCX` links automatically if needed.
    ///
    /// # Errors
    ///
    /// Returns an error if `policy` cannot be compiled for the eBPF map (e.g.
    /// exceeds [`crate::MAX_EBPF_SLOT_RULES`]) or if the kernel map update fails.
    pub fn apply_slot_policy(
        &self,
        iface: &str,
        policy: &NetworkPolicy,
        sandbox_ip: Ipv4Addr,
        host_ip: Ipv4Addr,
        proxy_port: Option<u16>,
        dns_port: Option<u16>,
    ) -> Result<EbpfSlotPolicy, String> {
        let compiled = compile_slot_policy(policy, sandbox_ip, host_ip, proxy_port, dns_port)
            .map_err(|e| e.to_string())?;
        if !self.is_ebpf_active() {
            return Ok(compiled);
        }
        self.ensure_interface_attached(iface)?;
        self.write_compiled_policy(iface, &compiled)?;
        self.policy_updates.fetch_add(1, Ordering::Relaxed);
        Ok(compiled)
    }

    /// Atomically fences `iface` (`fenced = 1`) via a single O(1) BPF `HashMap`
    /// update with zero netlink rule reloads.
    ///
    /// # Errors
    ///
    /// Returns an error if the kernel BPF map update fails.
    pub fn fence_interface(&self, iface: &str) -> Result<(), String> {
        if !self.is_ebpf_active() {
            return Ok(());
        }
        self.ensure_interface_attached(iface)?;
        let fenced_policy = self
            .cached_policy(iface)
            .unwrap_or_else(EbpfSlotPolicy::fenced_default)
            .with_fenced(true);
        self.write_compiled_policy(iface, &fenced_policy)?;
        self.fence_updates.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Atomically lifts a previous fence (`fenced = 0`) via a single O(1) BPF
    /// `HashMap` update with zero netlink rule reloads.
    ///
    /// # Errors
    ///
    /// Returns an error if the kernel BPF map update fails.
    pub fn unfence_interface(&self, iface: &str) -> Result<(), String> {
        if !self.is_ebpf_active() {
            return Ok(());
        }
        self.ensure_interface_attached(iface)?;
        let unfenced_policy = self
            .cached_policy(iface)
            .unwrap_or_else(EbpfSlotPolicy::fenced_default)
            .with_fenced(false);
        self.write_compiled_policy(iface, &unfenced_policy)?;
        self.unfence_updates.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Resets `iface` to fail-closed [`EbpfSlotPolicy::fenced_default()`] in O(1)
    /// when a sandbox stops and its slot returns to the warm pool.
    ///
    /// # Errors
    ///
    /// Returns an error if the kernel BPF map update fails.
    pub fn reset_interface_fail_closed(&self, iface: &str) -> Result<(), String> {
        if !self.is_ebpf_active() {
            return Ok(());
        }
        let has_entry = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(iface);
        if !has_entry {
            return Ok(());
        }
        self.write_compiled_policy(iface, &EbpfSlotPolicy::fenced_default())?;
        self.release_resets.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Convenience wrapper returning `true` iff eBPF `TCX` is active and `iface`
    /// was fenced in O(1) via `BPF_MAP_UPDATE_ELEM`.
    #[must_use]
    pub fn try_fence_interface(&self, iface: &str) -> bool {
        self.is_ebpf_active() && self.fence_interface(iface).is_ok()
    }

    /// Convenience wrapper returning `true` iff eBPF `TCX` is active and `iface`
    /// was unfenced in O(1) via `BPF_MAP_UPDATE_ELEM`.
    #[must_use]
    pub fn try_unfence_interface(&self, iface: &str) -> bool {
        self.is_ebpf_active() && self.unfence_interface(iface).is_ok()
    }

    /// Convenience wrapper returning `true` iff eBPF `TCX` is active and `iface`
    /// was reset to fail-closed in O(1) via `BPF_MAP_UPDATE_ELEM`.
    #[must_use]
    pub fn try_reset_interface_fail_closed(&self, iface: &str) -> bool {
        self.is_ebpf_active() && self.reset_interface_fail_closed(iface).is_ok()
    }

    /// Detaches the `TCX` links and removes the BPF `HashMap` entry for `iface`
    /// when a host veth is permanently torn down.
    pub fn detach_interface(&self, iface: &str) {
        let removed = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(iface);
        #[cfg(target_os = "linux")]
        if let (Some(kernel), Some(rec)) = (&self.kernel, removed)
            && let Some(links) = rec.links
        {
            let _ = kernel.delete_policy(links.ifindex);
            drop(links);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = removed;
    }

    /// Directly reads the live kernel BPF `HashMap` value for `iface` (Linux diagnostics/tests).
    ///
    /// # Errors
    ///
    /// Returns an error if resolving `ifindex` or querying the kernel BPF map fails.
    #[cfg(target_os = "linux")]
    #[cfg_attr(mutants, mutants::skip)]
    pub fn lookup_kernel_policy(&self, iface: &str) -> Result<Option<EbpfSlotPolicy>, String> {
        let Some(kernel) = &self.kernel else {
            return Ok(self.cached_policy(iface));
        };
        let ifindex = linux_bpf::resolve_ifindex(iface)?;
        kernel.lookup_policy(ifindex)
    }

    fn write_compiled_policy(&self, iface: &str, policy: &EbpfSlotPolicy) -> Result<(), String> {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rec = slots
            .get_mut(iface)
            .ok_or_else(|| format!("interface {iface} is not attached to eBPF firewall plane"))?;
        #[cfg(target_os = "linux")]
        if let (Some(kernel), Some(links)) = (&self.kernel, &rec.links) {
            kernel.update_policy(links.ifindex, policy)?;
        }
        rec.policy = *policy;
        Ok(())
    }
}
